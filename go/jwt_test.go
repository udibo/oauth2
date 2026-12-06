package oauth2_test

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

func TestStandaloneJWT(t *testing.T) {
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	o := oauth2.JWTVerificationOptions{Clock: func() time.Time { return time.Unix(1000, 999999999) }}
	for _, tc := range []struct {
		typ    string
		claims map[string]any
		ok     bool
	}{
		{"JWT", map[string]any{"test": true}, true}, {"at+jwt", map[string]any{"sub": "test"}, false},
		{"JWT", map[string]any{"exp": 1000}, false}, {"JWT", map[string]any{"exp": 1001}, true}, {"JWT", map[string]any{"exp": nil}, false},
	} {
		v, err := signer.SignJWT("", tc.typ, tc.claims)
		if err != nil {
			t.Fatal(err)
		}
		got, err := oauth2.VerifyJWT(v, key.Public(), o)
		if err != nil || (got != nil) != tc.ok {
			t.Fatal(tc.typ, tc.claims, err)
		}
	}
}
func TestEncodedCredentials(t *testing.T) {
	token, err := oauthcrypto.RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := oauthcrypto.DecodeBase64URL(token)
	if err != nil || len(decoded) != 32 {
		t.Fatal(err)
	}
	for _, v := range []string{"*", "ab\r\ncd", "+w", "a"} {
		if _, err := oauthcrypto.DecodeBase64URL(v); err == nil {
			t.Fatal("invalid encoding")
		}
	}
	k, err := oauthcrypto.DeriveSealKey([]byte("fixture"), "json test")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := k.SealJSON(map[string]int{"v": 1})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.OpenJSON(sealed)
	if err != nil || string(raw) != `{"v":1}` {
		t.Fatal(err)
	}
	if _, err := k.OpenJSON(k.Seal([]byte("bad json"))); err == nil {
		t.Fatal("accepted malformed JSON")
	}
}
