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
	"strings"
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
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	upstream := httptest.NewServer(mux)
	defer upstream.Close()
	issued := make(chan string, 1)
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"token_type": "Bearer", "access_token": "access", "refresh_token": "next", "id_token": <-issued})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", KeyID: "k", Algorithm: "ES256"}}})
	})
	clock := func() time.Time { return time.UnixMilli(1000999) }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: upstream.URL, TokenEndpoint: upstream.URL + "/token", IDTokenKeys: &oauth2.IDTokenKeySet{URL: upstream.URL + "/jwks"}, ClientID: "web", ClientSecret: oauth2.MustSecret("secret"), AllowLoopbackHTTP: true, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(t *testing.T, signingKey *ecdsa.PrivateKey, claims map[string]any) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signingKey}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, tc := range []struct {
		name     string
		iss      string
		aud      any
		exp      any
		wrongKey bool
		unsigned bool
		valid    bool
	}{
		{name: "valid", iss: upstream.URL, aud: "web", exp: 1001, valid: true},
		{name: "multiple audiences", iss: upstream.URL, aud: []string{"api", "web"}, exp: 1001, valid: true},
		{name: "fractional expiry", iss: upstream.URL, aud: "web", exp: 1000.5, valid: true},
		{name: "wrong issuer", iss: "https://other.test", aud: "web", exp: 1001},
		{name: "wrong audience", iss: upstream.URL, aud: []string{"api"}, exp: 1001},
		{name: "expired by the tolerance", iss: upstream.URL, aud: "web", exp: 880},
		{name: "expired within the tolerance", iss: upstream.URL, aud: "web", exp: 881, valid: true},
		{name: "missing exp", iss: upstream.URL, aud: "web"},
		{name: "invalid exp", iss: upstream.URL, aud: "web", exp: "1001"},
		{name: "foreign signature", iss: upstream.URL, aud: "web", exp: 1001, wrongKey: true},
		{name: "unsigned", iss: upstream.URL, aud: "web", exp: 1001, unsigned: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"iss": tc.iss, "aud": tc.aud}
			if tc.exp != nil {
				claims["exp"] = tc.exp
			}
			signingKey := key
			if tc.wrongKey {
				signingKey = other
			}
			raw := sign(t, signingKey, claims)
			if tc.unsigned {
				payload, err := json.Marshal(claims)
				if err != nil {
					t.Fatal(err)
				}
				raw = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"k"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
			}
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
	t.Run("a client without an issuer refuses an ID token", func(t *testing.T) {
		bare, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: upstream.URL + "/token", ClientID: "web", ClientSecret: oauth2.MustSecret("secret"), AllowLoopbackHTTP: true, Clock: clock})
		if err != nil {
			t.Fatal(err)
		}
		issued <- sign(t, key, map[string]any{"iss": upstream.URL, "aud": "web", "exp": 1001})
		if token, err := bare.ClientCredentialsToken(t.Context(), oauth2.Scope{}); token != nil || !errors.Is(err, oauth2.ErrInvalidIDToken) {
			t.Fatal("unverifiable ID token accepted", err)
		}
	})
}

func TestFixedSignInEndpointsNeedIDTokenKeys(t *testing.T) {
	for _, o := range []oauth2.DirectClientOptions{
		{Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", ClientID: "web", Clock: time.Now},
		{Issuer: "https://issuer.example", DeviceAuthorizationEndpoint: "https://issuer.example/device", TokenEndpoint: "https://issuer.example/token", ClientID: "web", Clock: time.Now},
		{DeviceAuthorizationEndpoint: "https://issuer.example/device", TokenEndpoint: "https://issuer.example/token", ClientID: "web", Clock: time.Now},
	} {
		if _, err := oauth2.NewDirectClient(o); err == nil || !strings.Contains(err.Error(), "IDTokenKeys") {
			t.Fatal("a sign-in client without ID token keys was built", err)
		}
	}
	if _, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", IDTokenKeys: &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks"}, ClientID: "web", Clock: time.Now}); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshedIDTokenKeepsTheOriginalSubject(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	upstream := httptest.NewServer(mux)
	defer upstream.Close()
	issued := make(chan map[string]string, 1)
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(<-issued)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", KeyID: "k", Algorithm: "ES256"}}})
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: upstream.URL, TokenEndpoint: upstream.URL + "/token", IDTokenKeys: &oauth2.IDTokenKeySet{URL: upstream.URL + "/jwks"}, ClientID: "web", ClientSecret: oauth2.MustSecret("secret"), AllowLoopbackHTTP: true, Clock: func() time.Time { return time.UnixMilli(1000999) }})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(sub string) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
		if err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(map[string]any{"iss": upstream.URL, "aud": "web", "sub": sub, "exp": 1200})
		signed, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := signed.CompactSerialize()
		return raw
	}
	original := oauth2.MustSecret(sign("user-1"))
	response := func(idToken string) map[string]string {
		r := map[string]string{"token_type": "Bearer", "access_token": "access", "refresh_token": "next"}
		if idToken != "" {
			r["id_token"] = idToken
		}
		return r
	}
	for _, tc := range []struct {
		name    string
		idToken string
		ok      bool
	}{
		{"same subject", sign("user-1"), true},
		{"no new ID token", "", true},
		{"another subject", sign("user-2"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issued <- response(tc.idToken)
			got, err := c.RefreshWithOptions(t.Context(), "refresh", oauth2.RefreshExchangeOptions{IDToken: original})
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, oauth2.ErrInvalidIDToken)) || tc.ok != (got != nil) {
				t.Fatal("refresh with the original ID token", err)
			}
		})
	}
	t.Run("an unreadable original refuses the new ID token", func(t *testing.T) {
		issued <- response(sign("user-1"))
		if _, err := c.RefreshWithOptions(t.Context(), "refresh", oauth2.RefreshExchangeOptions{IDToken: oauth2.MustSecret("not-a-jwt")}); !errors.Is(err, oauth2.ErrInvalidIDToken) {
			t.Fatal(err)
		}
	})
}
