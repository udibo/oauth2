package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func TestVerifyIDToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", KeyID: "k", Algorithm: "ES256"}}})
	})
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "web", Clock: func() time.Time { return time.UnixMilli(1000999) }, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("access"))
	for _, tc := range []struct {
		name, key      string
		value          any
		typ            string
		wrongKey, want bool
	}{
		{name: "valid", want: true}, {name: "audience array", key: "aud", value: []string{"web"}, want: true},
		{name: "bound access", key: "at_hash", value: base64.RawURLEncoding.EncodeToString(hash[:16]), want: true},
		{name: "fractional expiry", key: "exp", value: 1000.5, want: true},
		{name: "issuer", key: "iss", value: "https://other.example"}, {name: "audience", key: "aud", value: "other"},
		{name: "extra audience", key: "aud", value: []string{"web", "other"}}, {name: "party", key: "azp", value: "other"},
		{name: "subject", key: "sub", value: ""}, {name: "expired by the tolerance", key: "exp", value: 880}, {name: "absent exp", key: "exp"},
		{name: "expired within the tolerance", key: "exp", value: 881, want: true},
		{name: "missing iat", key: "iat"}, {name: "issued ahead beyond the tolerance", key: "iat", value: 1121}, {name: "not yet valid beyond the tolerance", key: "nbf", value: 1121},
		{name: "issued ahead within the tolerance", key: "iat", value: 1120, want: true}, {name: "valid from within the tolerance", key: "nbf", value: 1120, want: true},
		{name: "missing nonce", key: "nonce"}, {name: "wrong nonce", key: "nonce", value: "another"},
		{name: "wrong access binding", key: "at_hash", value: "wrong"}, {name: "access token type", typ: "at+jwt"}, {name: "foreign signature", wrongKey: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"iss": srv.URL, "aud": "web", "sub": "user", "iat": 800, "exp": 1200, "nonce": "expected"}
			if tc.key != "" {
				if tc.value == nil {
					delete(claims, tc.key)
				} else {
					claims[tc.key] = tc.value
				}
			}
			typ := tc.typ
			if typ == "" {
				typ = "JWT"
			}
			signingKey := key
			if tc.wrongKey {
				signingKey = other
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signingKey}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "k"))
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign(b)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.VerifyIDToken(t.Context(), &oauth2.ClientToken{IDToken: oauth2.MustSecret(raw), AccessToken: oauth2.MustSecret("access")}, "expected")
			if (err == nil) != tc.want || (got != nil) != tc.want {
				t.Fatal("ID token acceptance", err)
			}
		})
	}
}

func TestIDTokenClaimsAtTokenEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	upstream := httptest.NewServer(mux)
	defer upstream.Close()
	issued := make(chan string, 1)
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"token_type": "Bearer", "access_token": "access", "refresh_token": "next", "id_token": <-issued})
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: upstream.URL, TokenEndpoint: upstream.URL + "/token", ClientID: "web", ClientSecret: oauth2.MustSecret("secret"), AllowLoopbackHTTP: true, Clock: func() time.Time { return time.UnixMilli(1000999) }})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		iss   string
		aud   any
		exp   any
		valid bool
	}{
		{"valid", upstream.URL, "web", 1001, true},
		{"multiple audiences", upstream.URL, []string{"api", "web"}, 1001, true},
		{"fractional expiry", upstream.URL, "web", 1000.5, true},
		{"wrong issuer", "https://other.test", "web", 1001, false},
		{"wrong audience", upstream.URL, []string{"api"}, 1001, false},
		{"expired by the tolerance", upstream.URL, "web", 880, false},
		{"expired within the tolerance", upstream.URL, "web", 881, true},
		{"missing exp", upstream.URL, "web", nil, false},
		{"invalid exp", upstream.URL, "web", "1001", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"iss": tc.iss, "aud": tc.aud}
			if tc.exp != nil {
				claims["exp"] = tc.exp
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			// These transport-level tests exercise claim checks independently of
			// the signature checks in TestVerifyIDToken.
			raw := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
			for _, exchange := range []func() (*oauth2.ClientToken, error){
				func() (*oauth2.ClientToken, error) { return c.ClientCredentialsToken(t.Context(), oauth2.Scope{}) },
				func() (*oauth2.ClientToken, error) { return c.Refresh(t.Context(), "original") },
			} {
				issued <- raw
				token, err := exchange()
				if tc.valid {
					if err != nil || token == nil || token.IDToken.Expose() != raw {
						t.Fatal("valid response refused", err)
					}
					continue
				}
				e, ok := err.(*oauth2.Error)
				if token != nil || !ok || !e.IsUpstream() || !errors.Is(err, oauth2.ErrInvalidIDToken) {
					t.Fatal("invalid ID token released credentials or lost its cause", err)
				}
			}
		})
	}
}
