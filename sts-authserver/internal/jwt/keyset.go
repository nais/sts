package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/nais/sts/internal/jwk"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/sync/singleflight"
)

// RefreshConfig controls when a RemoteKeySet fetches its keys.
type RefreshConfig struct {
	// Interval between background fetches. A failed fetch keeps the current keys.
	Interval time.Duration
	// MinInterval is the minimum time after any fetch before a token with an
	// unknown key triggers another fetch.
	MinInterval time.Duration
}

var DefaultRefresh = RefreshConfig{Interval: time.Hour, MinInterval: 10 * time.Second}

// RemoteKeySet verifies signatures with keys from a JWKS URL. It replaces
// rp.NewRemoteKeySet, whose key matching does not support ML-DSA.
// Keys are fetched in the background, and again when the cached keys can't
// verify a token.
type RemoteKeySet struct {
	client      *http.Client
	url         string
	minInterval time.Duration
	keys        atomic.Pointer[jwk.KeySet]
	fetch       singleflight.Group

	mu        sync.Mutex
	lastFetch time.Time
}

var _ oidc.KeySet = (*RemoteKeySet)(nil)

// NewRemoteKeySet fetches keys in the background until ctx is cancelled,
// starting right away without blocking the caller.
func NewRemoteKeySet(ctx context.Context, client *http.Client, url string, refresh RefreshConfig) *RemoteKeySet {
	r := &RemoteKeySet{client: client, url: url, minInterval: refresh.MinInterval}
	r.keys.Store(&jwk.KeySet{})
	go r.run(ctx, refresh.Interval)
	return r
}

func (r *RemoteKeySet) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := r.refresh(ctx, true); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "refresh JWKS", "url", r.url, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *RemoteKeySet) VerifySignature(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	payload, retry, err := r.verifyWithCachedKeys(jws)
	if !retry {
		return payload, err
	}

	// The issuer may have rotated its keys.
	if err := r.refresh(ctx, false); err != nil {
		return nil, err
	}
	payload, _, err = r.verifyWithCachedKeys(jws)
	return payload, err
}

// verifyWithCachedKeys verifies jws with the cached keys. retry reports whether
// fetching the keys again might help: no key matched, or the matched key was a
// guess because the token or the key has no kid.
func (r *RemoteKeySet) verifyWithCachedKeys(jws *jose.JSONWebSignature) (payload []byte, retry bool, err error) {
	key, err := r.keys.Load().FindKey(jws)
	if err != nil {
		return nil, true, fmt.Errorf("find verification key: %w", err)
	}
	payload, err = key.Verify(jws)
	if err != nil {
		keyID, _ := oidc.GetKeyIDAndAlg(jws)
		exactMatch := keyID != "" && key.KeyID == keyID
		return nil, !exactMatch, err
	}
	return payload, false, nil
}

// refresh fetches and stores the keys. Unless force is set, it does nothing
// if the last fetch finished less than minInterval ago. Concurrent callers,
// including the background refresh, share one fetch. The fetch is not
// canceled with ctx because other callers may wait for it.
func (r *RemoteKeySet) refresh(ctx context.Context, force bool) error {
	result := r.fetch.DoChan("", func() (any, error) {
		r.mu.Lock()
		recent := time.Since(r.lastFetch) < r.minInterval
		r.mu.Unlock()
		if recent && !force {
			return nil, nil
		}

		keys, err := r.fetchKeys(context.WithoutCancel(ctx))
		if err == nil {
			r.keys.Store(&keys)
		}
		// Set after storing the keys, so a caller that skips the fetch sees them.
		r.mu.Lock()
		r.lastFetch = time.Now()
		r.mu.Unlock()
		return nil, err
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-result:
		return res.Err
	}
}

func (r *RemoteKeySet) fetchKeys(ctx context.Context) (jwk.KeySet, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	found, err := getJSON(ctx, r.client, r.url, &set)
	if err != nil {
		return jwk.KeySet{}, err
	}
	if !found {
		return jwk.KeySet{}, fmt.Errorf("fetch %q: not found", r.url)
	}
	// Skip key types go-jose does not support, so one unknown key does not
	// make the whole set unusable.
	keys := jwk.KeySet{Keys: make([]jose.JSONWebKey, 0, len(set.Keys))}
	for i, raw := range set.Keys {
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON(raw); err != nil {
			if errors.Is(err, jose.ErrUnsupportedKeyType) {
				continue
			}
			return jwk.KeySet{}, fmt.Errorf("decode %q key %d: %w", r.url, i, err)
		}
		keys.Keys = append(keys.Keys, key)
	}
	return keys, nil
}
