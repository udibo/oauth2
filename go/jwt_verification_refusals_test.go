package oauth2_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func TestVerifyJWTInfersTheAlgorithmAndRefusesMalformedInput(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	opts := oauth2.JWTVerificationOptions{Clock: clock}
	claims := map[string]any{"sub": "user", "exp": 2000}
	for _, alg := range []string{"ES256", "RS256"} {
		key, err := oauth2.GenerateSigningKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := oauth2.NewSigningKeys(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keys.SignJWT(alg, "", nil); err == nil {
			t.Fatal("signed a JWT without claims")
		}
		compact, err := keys.SignJWT(alg, "", claims)
		if err != nil {
			t.Fatal(err)
		}
		header, _ := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[0])
		if !strings.Contains(string(header), `"typ":"JWT"`) {
			t.Fatal("empty typ did not default to JWT", string(header))
		}
		public := key.Public()
		public.Algorithm = ""
		if got, err := oauth2.VerifyJWT(compact, public, opts); err != nil || got == nil {
			t.Fatal(alg, "key without alg was not inferred", err)
		}
		other := public
		other.KeyID = "another-key"
		if got, err := oauth2.VerifyJWT(compact, other, opts); err != nil || got != nil {
			t.Fatal(alg, "token accepted under a different key id", err)
		}
	}

	key, _ := oauth2.GenerateSigningKey("ES256")
	keys, _ := oauth2.NewSigningKeys(key)
	compact, _ := keys.SignJWT("ES256", "JWT", claims)
	public := key.Public()
	if _, err := oauth2.VerifyJWT(compact, public, oauth2.JWTVerificationOptions{}); err == nil {
		t.Fatal("verified without a clock")
	}
	if _, err := oauth2.VerifyJWT(compact, jose.JSONWebKey{Key: []byte("shared-secret-value"), Algorithm: "HS256"}, opts); err == nil {
		t.Fatal("symmetric key accepted")
	}
	parts := strings.Split(compact, ".")
	crit, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": public.KeyID, "crit": []string{"exp"}})
	for name, token := range map[string]string{
		"line break":       parts[0] + ".\n" + parts[1] + "." + parts[2],
		"four segments":    compact + ".x",
		"oversized":        compact + strings.Repeat("A", 65536),
		"header not b64":   "!!." + parts[1] + "." + parts[2],
		"critical header":  base64.RawURLEncoding.EncodeToString(crit) + "." + parts[1] + "." + parts[2],
		"signature broken": parts[0] + "." + parts[1] + ".AAAA",
	} {
		if got, err := oauth2.VerifyJWT(token, public, opts); err != nil || got != nil {
			t.Fatal(name, "accepted or errored", err)
		}
	}
}
