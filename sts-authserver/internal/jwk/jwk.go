package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"slices"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/crypto"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// SupportedAlgorithms lists the algorithms STS can use to sign its own tokens.
var SupportedAlgorithms = []string{string(jose.ES256), string(jose.MLDSA44)}

func ValidateAlgorithm(alg jose.SignatureAlgorithm) error {
	if !slices.Contains(SupportedAlgorithms, string(alg)) {
		return fmt.Errorf("unsupported signing algorithm %q", alg)
	}
	return nil
}

var _ jose.Signer = (*Signer)(nil)

type Key struct {
	jose.JSONWebKey
}

func Generate(alg jose.SignatureAlgorithm) (Key, error) {
	key := Key{
		KeyID:     uuid.New().String(),
		Algorithm: string(alg),
		Use:       oidc.KeyUseSignature,
	}
	var err error
	switch alg {
	case jose.ES256:
		key.Key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return Key{}, fmt.Errorf("generate signing key: %w", err)
		}
	case jose.MLDSA44:
		key.Key, err = mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			return Key{}, fmt.Errorf("generate signing key: %w", err)
		}
	default:
		return Key{}, ValidateAlgorithm(alg)
	}

	return key, nil
}

func (k Key) Public() Key {
	return Key{JSONWebKey: k.JSONWebKey.Public()}
}

func (k Key) Signer() (*Signer, error) {
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(k.Algorithm),
		Key:       &k.JSONWebKey,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("create signer: %w", err)
	}

	return &Signer{
		Signer:    signer,
		publicKey: k.Public(),
	}, nil
}

func (k Key) Verify(jws *jose.JSONWebSignature) ([]byte, error) {
	payload, err := jws.Verify(&k.JSONWebKey)
	if err != nil {
		return nil, fmt.Errorf("invalid signature: %w", err)
	}
	return payload, nil
}

type Signer struct {
	jose.Signer
	publicKey Key
}

func GenerateSigner(alg jose.SignatureAlgorithm) (*Signer, error) {
	key, err := Generate(alg)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return key.Signer()
}

func (s *Signer) Algorithm() string {
	return s.publicKey.Algorithm
}

func (s *Signer) PublicKeySet() KeySet {
	return KeySet{Keys: []jose.JSONWebKey{s.publicKey.JSONWebKey}}
}

func (s *Signer) SignJWT(claims any) (string, error) {
	return crypto.Sign(claims, s.Signer)
}

type KeySet jose.JSONWebKeySet

// FindKey returns the key with the token's key ID and algorithm. It does not use
// oidc.FindMatchingKey, which only knows RSA, ECDSA and EdDSA keys.
func (s KeySet) FindKey(jws *jose.JSONWebSignature) (*Key, error) {
	keyID, alg := oidc.GetKeyIDAndAlg(jws)
	for _, key := range s.Keys {
		if key.KeyID == keyID && key.Algorithm == alg && (key.Use == oidc.KeyUseSignature || key.Use == "") {
			return &Key{JSONWebKey: key}, nil
		}
	}
	return nil, oidc.ErrKeyNone
}
