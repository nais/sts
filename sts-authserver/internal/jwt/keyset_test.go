package jwt_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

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

	for name, test := range map[string]struct {
		cached  *jwk.Signer // verified first, so its key is cached
		served  string      // JWKS served afterwards
		signer  *jwk.Signer
		wantErr bool
	}{
		"uses cached key":                   {cached: es256, served: jwks(mldsa), signer: es256},
		"refetches unknown kid":             {cached: es256, served: jwks(mldsa), signer: mldsa},
		"refetches rotated key without kid": {cached: noKid, served: jwks(rotatedNoKid), signer: rotatedNoKid},
		"skips unsupported key types":       {served: `{"keys":[{"kty":"unknown","kid":"other"},` + string(es256Key) + `]}`, signer: es256},
		"rejects unknown key":               {served: jwks(es256), signer: mldsa, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			var body atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(body.Load().(string)))
			}))
			t.Cleanup(server.Close)
			keySet := jwt.NewRemoteKeySet(server.Client(), server.URL)

			if test.cached != nil {
				body.Store(jwks(test.cached))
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
}

func signJWS(t *testing.T, signer *jwk.Signer) *jose.JSONWebSignature {
	t.Helper()
	token, err := signer.SignJWT(map[string]string{"sub": "subject"})
	require.NoError(t, err)
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.MLDSA44})
	require.NoError(t, err)
	return jws
}
