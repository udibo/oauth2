package oauthcrypto_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go/oauthcrypto"
)

func sealKey(t *testing.T) *oauthcrypto.SealKey {
	t.Helper()
	key, err := oauthcrypto.DeriveSealKey([]byte("0123456789abcdef0123456789abcdef"), "oauthcrypto test")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestOpenRefusesEveryInvalidValueWithOneError(t *testing.T) {
	key := sealKey(t)
	sealed := key.Seal([]byte("value"))
	other, err := oauthcrypto.DeriveSealKey([]byte("0123456789abcdef0123456789abcdef"), "another purpose")
	if err != nil {
		t.Fatal(err)
	}
	var first error
	for _, input := range []string{"not base64!", sealed[:len(sealed)-2] + "AA", ""} {
		_, err := key.Open(input)
		if err == nil {
			t.Fatalf("Open(%q) succeeded", input)
		}
		if first == nil {
			first = err
		} else if err.Error() != first.Error() {
			t.Fatalf("Open(%q) = %v, want %v", input, err, first)
		}
	}
	if _, err := other.Open(sealed); err == nil || err.Error() != first.Error() {
		t.Fatalf("a key for another purpose opened the value: %v", err)
	}
}

func TestSealJSONRoundTripsAndRefusesWhatIsNotJSON(t *testing.T) {
	key := sealKey(t)
	sealed, err := key.SealJSON(map[string]int{"n": 1})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := key.OpenJSON(sealed)
	if err != nil || string(raw) != `{"n":1}` {
		t.Fatalf("OpenJSON = %s, %v", raw, err)
	}
	if _, err := key.SealJSON(make(chan int)); err == nil {
		t.Fatal("SealJSON accepted a value JSON cannot encode")
	}
	if _, err := key.OpenJSON("garbage"); err == nil {
		t.Fatal("OpenJSON accepted an invalid sealed value")
	}
	if _, err := key.OpenJSON(key.Seal([]byte("{not json"))); err == nil {
		t.Fatal("OpenJSON accepted a sealed value that is not JSON")
	}
}

func TestDecodeBase64URLAcceptsPaddingAndRefusesLineBreaks(t *testing.T) {
	for _, input := range []string{"YQ", "YQ=="} {
		if got, err := oauthcrypto.DecodeBase64URL(input); err != nil || string(got) != "a" {
			t.Fatalf("DecodeBase64URL(%q) = %q, %v", input, got, err)
		}
	}
	for _, input := range []string{"YQ\n", "Y\rQ", "YR", "YR==", "Y+", "YQ="} {
		if _, err := oauthcrypto.DecodeBase64URL(input); err == nil {
			t.Fatalf("DecodeBase64URL(%q) succeeded", input)
		}
	}
}

func TestRandomTokenSizes(t *testing.T) {
	token, err := oauthcrypto.RandomToken(0)
	if err != nil || len(token) != 43 {
		t.Fatalf("RandomToken(0) = %q, %v", token, err)
	}
	token, err = oauthcrypto.RandomToken(1)
	if err != nil || len(token) != 2 {
		t.Fatalf("RandomToken(1) = %q, %v", token, err)
	}
	for _, size := range []int{-1, 65537} {
		if _, err := oauthcrypto.RandomToken(size); err == nil {
			t.Fatalf("RandomToken(%d) succeeded", size)
		}
	}
}

func TestJWKThumbprintRefusesMalformedKeys(t *testing.T) {
	for name, jwk := range map[string]string{
		"not JSON":            `{`,
		"no key type":         `{"crv":"Ed25519","x":"AA"}`,
		"key type not text":   `{"kty":1}`,
		"unsupported type":    `{"kty":"oct","k":"AA"}`,
		"member missing":      `{"kty":"OKP","crv":"Ed25519"}`,
		"member not a string": `{"kty":"RSA","e":"AQAB","n":5}`,
		"member null":         `{"kty":"EC","crv":"P-256","x":"AA","y":null}`,
	} {
		if _, err := oauthcrypto.JWKThumbprint(json.RawMessage(jwk)); err == nil {
			t.Errorf("%s: JWKThumbprint(%s) succeeded", name, jwk)
		}
	}
}

func TestJWKThumbprintUsesTheAKPMembers(t *testing.T) {
	a, err := oauthcrypto.JWKThumbprint(json.RawMessage(`{"kty":"AKP","alg":"ML-DSA-44","pub":"AA","priv":"BB"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := oauthcrypto.JWKThumbprint(json.RawMessage(`{"pub":"AA","alg":"ML-DSA-44","kty":"AKP"}`))
	if err != nil || a != b {
		t.Fatalf("thumbprints differ: %s %s %v", a, b, err)
	}
}

type failingSigner struct{ crypto.Signer }

func (f failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("hardware key unavailable")
}

func TestSignRS256RefusesBadKeysAndClaims(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claims := json.RawMessage(`{"sub":"a"}`)
	for name, key := range map[string]crypto.Signer{"nil": nil, "1024-bit": small, "EC": ecKey} {
		if _, err := oauthcrypto.SignRS256(key, "JWT", "k", claims); err == nil {
			t.Errorf("%s key: SignRS256 succeeded", name)
		}
	}
	for _, bad := range []string{"", "[1]", `{"a":`, "  "} {
		if _, err := oauthcrypto.SignRS256(rsaKey, "JWT", "k", json.RawMessage(bad)); err == nil {
			t.Errorf("claims %q: SignRS256 succeeded", bad)
		}
	}
	if _, err := oauthcrypto.SignRS256(failingSigner{rsaKey}, "JWT", "k", claims); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("a signer failure was not returned: %v", err)
	}
	token, err := oauthcrypto.SignRS256(rsaKey, "", "", json.RawMessage(" {\n \"sub\": \"a\" } "))
	if err != nil || strings.Count(token, ".") != 2 || !strings.HasPrefix(token, "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.") {
		t.Fatalf("SignRS256 = %q, %v", token, err)
	}
}
