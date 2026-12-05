package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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
		{name: "subject", key: "sub", value: ""}, {name: "expired at equality", key: "exp", value: 1000}, {name: "absent exp", key: "exp"},
		{name: "missing iat", key: "iat"}, {name: "future issuance", key: "iat", value: 1001}, {name: "not yet valid", key: "nbf", value: 1001},
		{name: "missing nonce", key: "nonce"}, {name: "wrong nonce", key: "nonce", value: "another"},
		{name: "wrong access binding", key: "at_hash", value: "wrong"}, {name: "access token type", typ: "at+jwt"}, {name: "foreign signature", wrongKey: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"iss": srv.URL, "aud": "web", "sub": "user", "iat": 999, "exp": 1100, "nonce": "expected"}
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
			got, err := client.VerifyIDToken(t.Context(), &oauth2.ClientToken{IDToken: raw, AccessToken: "access"}, "expected")
			if (err == nil) != tc.want || (got != nil) != tc.want {
				t.Fatal("ID token acceptance", err)
			}
		})
	}
}
