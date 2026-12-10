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

func TestFindMatchingKey(t *testing.T) {
	es256, err := Generate(jose.ES256)
	require.NoError(t, err)
	es256NoAlg := es256.Public()
	es256NoAlg.Algorithm = ""
	mldsa, err := Generate(jose.MLDSA44)
	require.NoError(t, err)
	keys := []jose.JSONWebKey{es256NoAlg.JSONWebKey, mldsa.Public().JSONWebKey}

	for name, test := range map[string]struct {
		keyID, alg string
		want       string
	}{
		"ES256 key without alg": {keyID: es256.KeyID, alg: "ES256", want: es256.KeyID},
		"ML-DSA by kid and alg": {keyID: mldsa.KeyID, alg: "ML-DSA-44", want: mldsa.KeyID},
		"ML-DSA without kid":    {alg: "ML-DSA-44", want: mldsa.KeyID},
		"ML-DSA wrong alg":      {keyID: mldsa.KeyID, alg: "ML-DSA-65"},
		"ML-DSA unknown kid":    {keyID: "unknown", alg: "ML-DSA-44"},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := FindMatchingKey(test.keyID, test.alg, keys...)
			if test.want == "" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, key.KeyID)
		})
	}
}
