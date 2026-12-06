package oauth2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

func TestSigningKeyRotation(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	current := jose.JSONWebKey{Key: ec, KeyID: "new", Algorithm: "ES256"}
	previous := jose.JSONWebKey{Key: rsaKey, KeyID: "old", Algorithm: "RS256"}
	keys, err := NewRotatingSigningKeys([]jose.JSONWebKey{current}, []jose.JSONWebKey{previous})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.sign("RS256", "JWT", nil); err == nil {
		t.Fatal("signed using a retired key")
	}
	if len(keys.algorithms) != 1 || keys.algorithms[0] != "ES256" {
		t.Fatal(keys.algorithms)
	}
	signed, err := keys.sign("", "JWT", map[string]any{"sub": "user"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := jose.ParseSignedCompact(signed, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if token.Signatures[0].Protected.KeyID != current.KeyID {
		t.Fatal("did not sign with current key")
	}
	if _, err := token.Verify(current.Public().Key); err != nil {
		t.Fatal(err)
	}
	duplicateAlg := current
	duplicateAlg.KeyID = "different"
	duplicateID := previous
	duplicateID.KeyID = current.KeyID
	for _, active := range [][]jose.JSONWebKey{nil, {current.Public()}, {current, duplicateAlg}, {current, duplicateID}} {
		if _, err := NewSigningKeys(active...); err == nil {
			t.Fatal("accepted invalid current keys")
		}
	}
	previous.Use = "enc"
	if _, err := NewRotatingSigningKeys([]jose.JSONWebKey{current}, []jose.JSONWebKey{previous}); err == nil {
		t.Fatal("accepted encryption key for verification")
	}
}
