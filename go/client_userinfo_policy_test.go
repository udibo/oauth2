package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func TestUserInfoAudiencePolicy(t *testing.T) {
	data, err := os.ReadFile("../conformance/fixtures/userinfo-audience.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string
		Aud    []string
		Azp    string
		Accept bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", KeyID: "k", Algorithm: "ES256"}}})
	})
	var calls atomic.Int32
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": "user"})
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", Clock: func() time.Time { return time.Unix(1000, 0) }, AllowLoopbackHTTP: true, IDTokenKeys: &oauth2.IDTokenKeySet{URL: srv.URL + "/jwks"}, UserInfoEndpoint: srv.URL + "/profile"})
	if err != nil {
		t.Fatal(err)
	}
	tok := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("access"), TokenType: "Bearer"}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			claims := map[string]any{"iss": srv.URL, "aud": tc.Aud, "sub": "user", "iat": 999, "exp": 1900, "nonce": "saved"}
			if tc.Azp != "" {
				claims["azp"] = tc.Azp
			}
			tok.IDToken = oauth2.MustSecret(signIDToken(t, key, "JWT", claims))
			before := calls.Load()
			if _, err := c.UserInfo(t.Context(), tok, "saved"); !errors.Is(err, oauth2.ErrInvalidIDToken) {
				t.Fatalf("strict: %v", err)
			}
			info, err := c.UserInfoWithAudiencePolicy(t.Context(), tok, "saved", oauth2.ConditionalAuthorizedParty)
			if tc.Accept {
				if err != nil || string(info["sub"]) != `"user"` || calls.Load() != before+1 {
					t.Fatalf("expected verified subject: %v %v", info, err)
				}
			} else if !errors.Is(err, oauth2.ErrInvalidIDToken) || info != nil || calls.Load() != before {
				t.Fatalf("expected refusal before UserInfo: %v %v", info, err)
			}
		})
	}
	for _, policy := range []oauth2.IDTokenAudiencePolicy{oauth2.AudienceOnly, 99} {
		if _, err := c.UserInfoWithAudiencePolicy(t.Context(), tok, "saved", policy); err == nil || !strings.Contains(err.Error(), "azp") {
			t.Fatalf("policy %d: %v", policy, err)
		}
	}
}
