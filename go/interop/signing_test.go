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
			raw, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: local.Key}, new(jose.SignerOptions).WithType("at+jwt").WithHeader("kid", local.KeyID))
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign(raw)
			if err != nil {
				t.Fatal(err)
			}
			compact, err := signed.CompactSerialize()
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
