package keystore

import (
	"crypto/cipher"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/nais/sts/internal/database/sqlgen"
	"github.com/nais/sts/internal/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"
)

func TestSigningKeysFromRow(t *testing.T) {
	keys, err := generateSigningKeys(jose.MLDSA44)
	require.NoError(t, err)
	aead, err := chacha20poly1305.NewX(make([]byte, chacha20poly1305.KeySize))
	require.NoError(t, err)

	previous := encryptTestKey(t, aead, keys.previous)
	current := encryptTestKey(t, aead, keys.current)
	next := encryptTestKey(t, aead, keys.next)
	tampered := append([]byte(nil), current...)
	tampered[len(tampered)-1] ^= 1

	withoutKeyID := keys.next
	withoutKeyID.KeyID = ""

	for name, test := range map[string]struct {
		row     sqlgen.RotatableSigningKey
		wantErr string
	}{
		"valid": {
			row: sqlgen.RotatableSigningKey{PreviousKey: previous, CurrentKey: current, NextKey: next},
		},
		"malformed key": {
			row:     sqlgen.RotatableSigningKey{PreviousKey: previous, CurrentKey: encrypt(aead, []byte("{")), NextKey: next},
			wantErr: "unmarshal current key",
		},
		"plaintext key rejected": {
			row:     sqlgen.RotatableSigningKey{PreviousKey: previous, CurrentKey: marshalKey(t, keys.current), NextKey: next},
			wantErr: "decrypt current key",
		},
		"short ciphertext": {
			row:     sqlgen.RotatableSigningKey{PreviousKey: previous, CurrentKey: []byte("short"), NextKey: next},
			wantErr: "ciphertext is too short",
		},
		"tampered ciphertext": {
			row:     sqlgen.RotatableSigningKey{PreviousKey: previous, CurrentKey: tampered, NextKey: next},
			wantErr: "authentication failed",
		},
		"missing key ID": {
			row:     sqlgen.RotatableSigningKey{PreviousKey: previous, CurrentKey: current, NextKey: encryptTestKey(t, aead, withoutKeyID)},
			wantErr: "next signing key has no key ID",
		},
		"duplicate key ID": {
			row:     sqlgen.RotatableSigningKey{PreviousKey: previous, CurrentKey: previous, NextKey: next},
			wantErr: "signing keys must have distinct key IDs",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := signingKeysFromRow(test.row, aead)
			if test.wantErr != "" {
				assert.ErrorContains(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, keys.current.KeyID, got.current.KeyID)
		})
	}
}

func TestRotateSwitchesAlgorithm(t *testing.T) {
	keys, err := generateSigningKeys(jose.ES256)
	require.NoError(t, err)

	rotated, err := keys.rotate(jose.MLDSA44)
	require.NoError(t, err)
	assert.Equal(t, keys.current.KeyID, rotated.previous.KeyID)
	assert.Equal(t, keys.next.KeyID, rotated.current.KeyID)
	assert.Equal(t, string(jose.MLDSA44), rotated.next.Algorithm)

	rotated, err = rotated.rotate(jose.MLDSA44)
	require.NoError(t, err)
	assert.Equal(t, string(jose.MLDSA44), rotated.current.Algorithm)
}

func TestNewRejectsWrongKeyLengthBeforeDatabaseAccess(t *testing.T) {
	_, err := New(t.Context(), nil, jose.ES256, time.Minute, []byte("too short"))
	require.ErrorContains(t, err, "create signing key encryptor")
}

func encryptTestKey(t *testing.T, aead cipher.AEAD, key jwk.Key) []byte {
	t.Helper()
	return encrypt(aead, marshalKey(t, key))
}

func marshalKey(t *testing.T, key jwk.Key) []byte {
	t.Helper()
	data, err := key.MarshalJSON()
	require.NoError(t, err)
	return data
}
