package jwt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/go-jose/go-jose/v4"
	"github.com/nais/sts/internal/jwk"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/sync/singleflight"
)

// RemoteKeySet verifies signatures with keys from a JWKS URL. It replaces
// rp.NewRemoteKeySet, whose key matching does not support ML-DSA.
// Keys are cached and fetched again when the cached keys can't verify a token.
type RemoteKeySet struct {
	client *http.Client
	url    string

	mu    sync.RWMutex
	keys  jwk.KeySet
	fetch singleflight.Group
}

var _ oidc.KeySet = (*RemoteKeySet)(nil)

func NewRemoteKeySet(client *http.Client, url string) *RemoteKeySet {
	return &RemoteKeySet{client: client, url: url}
}

func (r *RemoteKeySet) VerifySignature(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	r.mu.RLock()
	cached := r.keys
	r.mu.RUnlock()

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
	keys, err := r.refresh(ctx)
	if err != nil {
		return nil, err
	}
	key, err := keys.FindKey(jws)
	if err != nil {
		return nil, fmt.Errorf("find verification key: %w", err)
	}
	return key.Verify(jws)
}

// refresh fetches the keys once for all concurrent callers. The fetch is not
// canceled with ctx, because other callers may wait for it.
func (r *RemoteKeySet) refresh(ctx context.Context) (jwk.KeySet, error) {
	result := r.fetch.DoChan("", func() (any, error) {
		keys, err := r.fetchKeys(context.WithoutCancel(ctx))
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		r.keys = keys
		r.mu.Unlock()
		return keys, nil
	})
	select {
	case <-ctx.Done():
		return jwk.KeySet{}, ctx.Err()
	case res := <-result:
		if res.Err != nil {
			return jwk.KeySet{}, res.Err
		}
		return res.Val.(jwk.KeySet), nil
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
