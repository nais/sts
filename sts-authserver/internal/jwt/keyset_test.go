package jwt_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/nais/sts/internal/jwk"
	"github.com/nais/sts/internal/jwt"
	"github.com/stretchr/testify/require"
)

func TestRemoteKeySet(t *testing.T) {
	newSigner := func(alg jose.SignatureAlgorithm, keyID bool) *jwk.Signer {
		key, err := jwk.Generate(alg)
		require.NoError(t, err)
		if !keyID {
			key.KeyID = ""
		}
		signer, err := key.Signer()
		require.NoError(t, err)
		return signer
	}
	jwks := func(signer *jwk.Signer) string {
		data, err := json.Marshal(signer.PublicKeySet())
		require.NoError(t, err)
		return string(data)
	}
	es256, mldsa := newSigner(jose.ES256, true), newSigner(jose.MLDSA44, true)
	noKid, rotatedNoKid := newSigner(jose.ES256, false), newSigner(jose.ES256, false)
	es256Key, err := json.Marshal(es256.PublicKeySet().Keys[0])
	require.NoError(t, err)

	// Without MinInterval, every unknown key triggers a fetch.
	noWait := jwt.RefreshConfig{Interval: time.Hour}
	for name, test := range map[string]struct {
		refresh jwt.RefreshConfig
		cached  *jwk.Signer // verified first, so its key is cached
		served  string      // JWKS served afterwards
		signer  *jwk.Signer
		wantErr bool
	}{
		"uses cached key":                   {refresh: noWait, cached: es256, served: jwks(mldsa), signer: es256},
		"refetches unknown kid":             {refresh: noWait, cached: es256, served: jwks(mldsa), signer: mldsa},
		"refetches rotated key without kid": {refresh: noWait, cached: noKid, served: jwks(rotatedNoKid), signer: rotatedNoKid},
		"skips unsupported key types":       {refresh: noWait, served: `{"keys":[{"kty":"unknown","kid":"other"},` + string(es256Key) + `]}`, signer: es256},
		"rejects unknown key":               {refresh: noWait, served: jwks(es256), signer: mldsa, wantErr: true},
		"waits before refetching":           {refresh: jwt.RefreshConfig{Interval: time.Hour, MinInterval: time.Hour}, cached: es256, served: jwks(mldsa), signer: mldsa, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			var body atomic.Value
			if test.cached != nil {
				body.Store(jwks(test.cached))
			} else {
				body.Store(test.served)
			}
			keySet := startJWKSServer(t, &body, test.refresh)

			if test.cached != nil {
				_, err := keySet.VerifySignature(t.Context(), signJWS(t, test.cached))
				require.NoError(t, err)
			}
			body.Store(test.served)

			_, err := keySet.VerifySignature(t.Context(), signJWS(t, test.signer))
			if test.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}

	t.Run("refreshes in background", func(t *testing.T) {
		var body atomic.Value
		body.Store(jwks(es256))
		keySet := startJWKSServer(t, &body, jwt.RefreshConfig{Interval: 10 * time.Millisecond, MinInterval: time.Hour})
		_, err := keySet.VerifySignature(t.Context(), signJWS(t, es256))
		require.NoError(t, err)

		// MinInterval keeps unknown keys from triggering a fetch, so only the background refresh can load mldsa.
		body.Store(jwks(mldsa))
		require.Eventually(t, func() bool {
			_, err := keySet.VerifySignature(t.Context(), signJWS(t, mldsa))
			return err == nil
		}, time.Second, 10*time.Millisecond)
	})
}

func TestRemoteKeySetSharesFetch(t *testing.T) {
	signer, err := jwk.GenerateSigner(jose.ES256)
	require.NoError(t, err)
	var requests atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		<-release
		_ = json.NewEncoder(w).Encode(signer.PublicKeySet())
	}))
	t.Cleanup(server.Close)
	keySet := jwt.NewRemoteKeySet(t.Context(), server.Client(), server.URL, jwt.RefreshConfig{Interval: time.Hour, MinInterval: time.Hour})
	require.Eventually(t, func() bool { return requests.Load() == 1 }, time.Second, time.Millisecond)

	// Both callers miss while the startup fetch is blocked and must wait for it.
	cancelCtx, cancel := context.WithCancel(t.Context())
	canceled, verified := make(chan error, 1), make(chan error, 1)
	jws := signJWS(t, signer)
	go func() {
		_, err := keySet.VerifySignature(cancelCtx, jws)
		canceled <- err
	}()
	go func() {
		_, err := keySet.VerifySignature(t.Context(), jws)
		verified <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	require.ErrorIs(t, <-canceled, context.Canceled)
	close(release)

	require.NoError(t, <-verified)
	require.EqualValues(t, 1, requests.Load())
}

func startJWKSServer(t *testing.T, body *atomic.Value, refresh jwt.RefreshConfig) *jwt.RemoteKeySet {
	t.Helper()
	started := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(server.Close)
	keySet := jwt.NewRemoteKeySet(t.Context(), server.Client(), server.URL, refresh)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("startup JWKS request did not begin")
	}
	return keySet
}

func signJWS(t *testing.T, signer *jwk.Signer) *jose.JSONWebSignature {
	t.Helper()
	token, err := signer.SignJWT(map[string]string{"sub": "subject"})
	require.NoError(t, err)
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.MLDSA44})
	require.NoError(t, err)
	return jws
}
