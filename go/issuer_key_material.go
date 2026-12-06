package oauth2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
)

// SigningAlgorithms returns the issuer algorithms supported by this Go toolchain.
func SigningAlgorithms() []string {
	return append([]string{"ES256", "RS256"}, mlDSAAlgorithms()...)
}

// GenerateSigningKey creates an issuer private key with a fresh random key ID.
// An empty algorithm selects ES256. Encode the result with json.Marshal to
// persist the private JWK in a secret store.
func GenerateSigningKey(algorithm string) (jose.JSONWebKey, error) {
	if algorithm == "" {
		algorithm = "ES256"
	}
	var key any
	var err error
	switch algorithm {
	case "ES256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RS256":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		key, err = generateMLDSAKey(algorithm)
	}
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	return jose.JSONWebKey{Key: key, KeyID: randomCredential(), Algorithm: algorithm, Use: "sig"}, nil
}

// ImportSigningKey imports an asymmetric private JWK. A missing key ID is
// derived from its public thumbprint. The public key must verify a signature
// from the supplied private material.
func ImportSigningKey(raw []byte) (jose.JSONWebKey, error) {
	f, err := readMembers(raw)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	filtered := map[string]json.RawMessage{}
	for _, name := range []string{"kty", "alg", "kid", "use", "crv", "n", "e", "d", "p", "q", "dp", "dq", "qi", "oth", "x", "y", "pub", "priv"} {
		if v := f[name]; v != nil {
			filtered[name] = v
		}
	}
	alg := memberString(f, "alg")
	if f["alg"] == nil {
		switch memberString(f, "kty") {
		case "RSA":
			alg = "RS256"
		case "EC":
			alg = "ES256"
		}
	}
	if !slices.Contains(SigningAlgorithms(), alg) || f["kid"] != nil && memberString(f, "kid") == "" || f["use"] != nil && memberString(f, "use") != "sig" {
		return jose.JSONWebKey{}, errors.New("invalid issuer key metadata")
	}
	if f["key_ops"] != nil {
		var ops []string
		if json.Unmarshal(f["key_ops"], &ops) != nil || !slices.Contains(ops, "sign") {
			return jose.JSONWebKey{}, errors.New("issuer key does not permit signing")
		}
	}
	data, err := json.Marshal(filtered)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	var key jose.JSONWebKey
	if err = json.Unmarshal(data, &key); err != nil || key.IsPublic() || !key.Valid() {
		return jose.JSONWebKey{}, errors.New("invalid private issuer JWK")
	}
	key.Algorithm = alg
	public := key.Public()
	if !matchesJWK(&public, alg) {
		return jose.JSONWebKey{}, errors.New("issuer key does not match its declared algorithm")
	}
	if key.KeyID == "" {
		digest, err := public.Thumbprint(crypto.SHA256)
		if err != nil {
			return jose.JSONWebKey{}, err
		}
		key.KeyID = base64.RawURLEncoding.EncodeToString(digest)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key.Key}, nil)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	proof, err := signer.Sign([]byte("issuer key consistency"))
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	if _, err = proof.Verify(public.Key); err != nil {
		return jose.JSONWebKey{}, errors.New("issuer key pair failed its signature check")
	}
	return key, nil
}
