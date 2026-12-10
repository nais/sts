package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/nais/sts/internal/cache"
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
	snapshot    *cache.Snapshot[jwk.KeySet]
	fetch       singleflight.Group

	mu        sync.Mutex
	lastFetch time.Time
}

var _ oidc.KeySet = (*RemoteKeySet)(nil)

// NewRemoteKeySet fetches keys in the background until ctx is cancelled,
// starting right away without blocking the caller.
func NewRemoteKeySet(ctx context.Context, client *http.Client, url string, refresh RefreshConfig) *RemoteKeySet {
	r := &RemoteKeySet{client: client, url: url, minInterval: refresh.MinInterval}
	r.snapshot, _ = cache.NewSnapshot(r.fetchKeys) // only fails for a nil loader
	r.snapshot.Trigger()
	go func() {
		err := r.snapshot.RunPeriodic(ctx, refresh.Interval, func(err error) {
			slog.WarnContext(ctx, "refresh JWKS", "url", url, "error", err)
		})
		if err != nil {
			slog.ErrorContext(ctx, "run JWKS refresh", "url", url, "error", err)
		}
	}()
	return r
}

func (r *RemoteKeySet) VerifySignature(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	cached, _ := r.snapshot.Current()
	if key, err := cached.FindKey(jws); err == nil {
		payload, err := key.Verify(jws)
		if err == nil {
			return payload, nil
		}
		// A key with the token's kid is the issuer's key for it; refetching won't help.
		// Without a kid, the issuer may have replaced its only key.
		if keyID, _ := oidc.GetKeyIDAndAlg(jws); keyID != "" && key.KeyID == keyID {
			return nil, err
		}
	}

	// The issuer may have rotated its keys.
	if err := r.refresh(ctx); err != nil {
		return nil, err
	}
	keys, _ := r.snapshot.Current()
	key, err := keys.FindKey(jws)
	if err != nil {
		return nil, fmt.Errorf("find verification key: %w", err)
	}
	return key.Verify(jws)
}

// refresh fetches the keys unless the last fetch was less than minInterval ago.
// Concurrent callers share one fetch, which is not canceled with ctx because
// other callers may wait for it.
func (r *RemoteKeySet) refresh(ctx context.Context) error {
	result := r.fetch.DoChan("", func() (any, error) {
		r.mu.Lock()
		recent := time.Since(r.lastFetch) < r.minInterval
		r.mu.Unlock()
		if recent {
			return nil, nil
		}
		return nil, r.snapshot.Refresh(context.WithoutCancel(ctx))
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-result:
		return res.Err
	}
}

func (r *RemoteKeySet) fetchKeys(ctx context.Context) (jwk.KeySet, error) {
	// Record the end of the fetch, so a token that misses while a fetch is
	// running waits for it and fetches again, instead of being rejected.
	defer func() {
		r.mu.Lock()
		r.lastFetch = time.Now()
		r.mu.Unlock()
	}()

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
