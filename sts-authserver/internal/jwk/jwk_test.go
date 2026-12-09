package jwk

import (
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignerPublicKeySetIsPublic(t *testing.T) {
	signer, err := GenerateSigner(jose.ES256)
	require.NoError(t, err)

	for _, key := range signer.PublicKeySet().Keys {
		assert.True(t, key.IsPublic())
	}
}

func TestKeySetFindKeyVerifies(t *testing.T) {
	es256, err := GenerateSigner(jose.ES256)
	require.NoError(t, err)
	mldsa, err := GenerateSigner(jose.MLDSA44)
	require.NoError(t, err)
	unknown, err := GenerateSigner(jose.MLDSA44)
	require.NoError(t, err)

	set := KeySet{Keys: append(es256.PublicKeySet().Keys, mldsa.PublicKeySet().Keys...)}
	for _, signer := range []*Signer{es256, mldsa} {
		t.Run(signer.Algorithm(), func(t *testing.T) {
			jws := signTestJWS(t, signer)
			key, err := set.FindKey(jws)
			require.NoError(t, err)
			_, err = key.Verify(jws)
			require.NoError(t, err)
		})
	}

	_, err = set.FindKey(signTestJWS(t, unknown))
	require.Error(t, err)
}

func signTestJWS(t *testing.T, signer *Signer) *jose.JSONWebSignature {
	t.Helper()
	token, err := signer.SignJWT(map[string]string{"sub": "test"})
	require.NoError(t, err)
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.MLDSA44})
	require.NoError(t, err)
	return jws
}
