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
