//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

type signingClient string

func (c signingClient) ClientID() string { return string(c) }

func TestIssuerSigningAcrossLanguages(t *testing.T) {
	for _, alg := range oauth2.SigningAlgorithms() {
		t.Run(alg, func(t *testing.T) {
			local, err := oauth2.GenerateSigningKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			claims := map[string]any{"iss": "https://issuer.example", "sub": "app", "aud": "resource", "client_id": "app", "jti": "sample", "iat": 1000, "exp": 2000}
			keysToSign, err := oauth2.NewSigningKeys(local)
			if err != nil {
				t.Fatal(err)
			}
			compact, err := keysToSign.SignJWT(alg, "at+jwt", claims)
			if err != nil {
				t.Fatal(err)
			}
			input, err := json.Marshal(map[string]any{"key": local.Public(), "compact": compact, "claims": claims})
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "node", "signing.mjs")
			cmd.Stdin = bytes.NewReader(input)
			cmd.Stderr = os.Stderr
			reply, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			var ts struct {
				Key     json.RawMessage
				Compact string
			}
			if err = json.Unmarshal(reply, &ts); err != nil {
				t.Fatal(err)
			}
			var jwk jose.JSONWebKey
			if err := json.Unmarshal(ts.Key, &jwk); err != nil {
				t.Fatal(err)
			}
			checked, err := oauth2.VerifyJWT(ts.Compact, jwk, oauth2.JWTVerificationOptions{Clock: func() time.Time { return time.Unix(1000, 0) }, Type: "at+jwt", RequireExpiry: true})
			if err != nil || string(checked["sub"]) != `"app"` {
				t.Fatal("portable JWT check", err)
			}
			keys := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"keys": []json.RawMessage{ts.Key}})
			}))
			defer keys.Close()
			reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{Clock: func() time.Time { return time.Unix(1000, 0) }, Issuer: "https://issuer.example", Audience: "resource", JWKSURL: keys.URL, HTTPClient: keys.Client(), Algorithms: []string{alg}, Lookup: oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return signingClient(id), nil }}})
			if err != nil {
				t.Fatal(err)
			}
			token, err := reader.GetToken(t.Context(), ts.Compact)
			if err != nil || token == nil || token.Client.ClientID() != "app" {
				t.Fatal("TypeScript access token refused", err)
			}
		})
	}
}
