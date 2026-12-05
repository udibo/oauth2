package oauthcrypto

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
)

// SignRS256 signs a compact JWT with an RSA key, including keys held by a
// crypto.Signer. A RawMessage payload retains its JSON member order.
func SignRS256(key crypto.Signer, typ, kid string, claims json.RawMessage) (string, error) {
	if key == nil {
		return "", errors.New("missing RSA signer")
	}
	public, ok := key.Public().(*rsa.PublicKey)
	if !ok || public == nil || public.N == nil || public.N.BitLen() < 2048 {
		return "", errors.New("RS256 requires a 2048-bit or larger RSA key")
	}
	claims = bytes.TrimSpace(claims)
	if len(claims) == 0 || claims[0] != '{' || !json.Valid(claims) {
		return "", errors.New("JWT claims must be a JSON object")
	}
	var payload bytes.Buffer
	if err := json.Compact(&payload, claims); err != nil {
		return "", err
	}
	header, err := json.Marshal(struct {
		Alg   string `json:"alg"`
		Type  string `json:"typ,omitempty"`
		KeyID string `json:"kid,omitempty"`
	}{"RS256", typ, kid})
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode(header) + "." + encode(payload.Bytes())
	digest := sha256.Sum256([]byte(input))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", err
	}
	return input + "." + encode(signature), nil
}
