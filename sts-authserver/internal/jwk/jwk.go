package jwk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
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
	case jose.MLDSA44:
		key.Key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	default:
		return Key{}, ValidateAlgorithm(alg)
	}
	if err != nil {
		return Key{}, fmt.Errorf("generate signing key: %w", err)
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

// FindMatchingKey finds the key for a token's key ID and algorithm.
// ML-DSA keys always carry alg (RFC 9964) and must match it exactly;
// oidc.FindMatchingKey does not know them. Other keys use
// oidc.FindMatchingKey, which accepts keys without alg or kid.
func FindMatchingKey(keyID, alg string, keys ...jose.JSONWebKey) (jose.JSONWebKey, error) {
	if !strings.HasPrefix(alg, "ML-DSA-") {
		return oidc.FindMatchingKey(keyID, oidc.KeyUseSignature, alg, keys...)
	}
	var candidates []jose.JSONWebKey
	for _, key := range keys {
		if key.Algorithm != alg || (key.Use != oidc.KeyUseSignature && key.Use != "") {
			continue
		}
		if key.KeyID == keyID && keyID != "" {
			return key, nil
		}
		if key.KeyID == "" || keyID == "" {
			candidates = append(candidates, key)
		}
	}
	switch len(candidates) {
	case 0:
		return jose.JSONWebKey{}, oidc.ErrKeyNone
	case 1:
		return candidates[0], nil
	default:
		return jose.JSONWebKey{}, oidc.ErrKeyMultiple
	}
}

func (s KeySet) FindKey(jws *jose.JSONWebSignature) (*Key, error) {
	keyID, alg := oidc.GetKeyIDAndAlg(jws)
	key, err := FindMatchingKey(keyID, alg, s.Keys...)
	if err != nil {
		return nil, err
	}
	return &Key{JSONWebKey: key}, nil
}
