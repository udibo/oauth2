package oauthcrypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// DecodeBase64URL accepts padded or unpadded URL-safe base64 and rejects
// whitespace, non-canonical trailing bits and characters from other alphabets.
func DecodeBase64URL(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("invalid base64url encoding")
	}
	if strings.HasSuffix(s, "=") {
		return base64.URLEncoding.Strict().DecodeString(s)
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// RandomToken returns unpadded base64url of size random bytes. Zero uses 32.
func RandomToken(size int) (string, error) {
	if size == 0 {
		size = 32
	}
	if size < 1 || size > 65536 {
		return "", errors.New("invalid random token size")
	}
	raw := make([]byte, size)
	rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// SealJSON serializes and encrypts a JSON value.
func (k *SealKey) SealJSON(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return k.Seal(raw), nil
}

// OpenJSON returns verified JSON bytes suitable for decoding into a host type.
func (k *SealKey) OpenJSON(sealed string) (json.RawMessage, error) {
	raw, err := k.Open(sealed)
	if err != nil {
		return nil, err
	}
	if !json.Valid(raw) {
		return nil, errors.New("sealed value contains invalid JSON")
	}
	return raw, nil
}
