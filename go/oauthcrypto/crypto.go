// Package oauthcrypto implements the shared cryptographic encodings used by
// the OAuth, identity, and backend-for-frontend packages.
package oauthcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// SealKey seals independent values under a purpose-specific AES-256-GCM key.
type SealKey struct{ aead cipher.AEAD }

// DeriveSealKey derives a sealing key from a high-entropy secret and a unique
// purpose label using HKDF-SHA-256. Use the same label to reopen a value.
func DeriveSealKey(secret []byte, info string) (*SealKey, error) {
	key, err := hkdf.Key(sha256.New, secret, nil, info, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &SealKey{aead: aead}, nil
}

// Seal returns the unpadded base64url encoding of the random 96-bit nonce,
// ciphertext, and authentication tag. Limit each key to 2^32 sealed values.
func (k *SealKey) Seal(plaintext []byte) string {
	return base64.RawURLEncoding.EncodeToString(k.aead.Seal(nil, nil, plaintext, nil))
}

// Open authenticates and decrypts a sealed value. All invalid inputs have the same error.
func (k *SealKey) Open(sealed string) ([]byte, error) {
	invalid := errors.New("invalid sealed value")
	if strings.ContainsAny(sealed, "\r\n") {
		return nil, invalid
	}
	encoding := base64.RawURLEncoding
	if strings.HasSuffix(sealed, "=") {
		encoding = base64.URLEncoding
	}
	packed, err := encoding.DecodeString(sealed)
	if err != nil {
		return nil, invalid
	}
	plain, err := k.aead.Open(nil, nil, packed, nil)
	if err != nil {
		return nil, invalid
	}
	return plain, nil
}

// PasswordHash derives the 32-byte PBKDF2-HMAC-SHA-256 password hash. Salt
// contains the stored UTF-8 string. Iterations must come from trusted parameters.
func PasswordHash(password, salt string, iterations int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, []byte(salt), iterations, 32)
}

// JWKThumbprint computes the RFC 7638 SHA-256 digest of a public key's
// required members. AKP keys use the member set from RFC 9964. Thumbprints
// identify keys; importing a key for cryptographic use also requires validation.
func JWKThumbprint(jwk json.RawMessage) (string, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(jwk, &fields); err != nil {
		return "", err
	}
	var kty string
	if err := json.Unmarshal(fields["kty"], &kty); err != nil {
		return "", errors.New("JWK requires a key type")
	}
	var names []string
	switch kty {
	case "AKP":
		names = []string{"alg", "kty", "pub"}
	case "EC":
		names = []string{"crv", "kty", "x", "y"}
	case "OKP":
		names = []string{"crv", "kty", "x"}
	case "RSA":
		names = []string{"e", "kty", "n"}
	default:
		return "", fmt.Errorf("unsupported JWK type %q", kty)
	}
	public := make(map[string]string, len(names))
	for _, name := range names {
		var v *string
		if err := json.Unmarshal(fields[name], &v); err != nil || v == nil {
			return "", fmt.Errorf("JWK member %q must be a string", name)
		}
		public[name] = *v
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(public); err != nil {
		return "", err
	}
	digest := sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}))
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}
