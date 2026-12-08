package oauth2_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func TestStoredExchangeResultAndAuthenticationAge(t *testing.T) {
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1000, 0) }
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
	})
	var ageClaim any
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		claims := map[string]any{"iss": srv.URL, "sub": "user", "aud": "app", "iat": 999, "exp": 1100}
		if ageClaim != nil {
			claims["auth_time"] = ageClaim
		}
		id, err := keys.SignJWT("ES256", "JWT", claims)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": id, "custom": map[string]bool{"x": true}})
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", HTTPClient: srv.Client(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	store, err := oauth2.NewMemoryAuthRequestStorage(clock, 128)
	if err != nil {
		t.Fatal(err)
	}
	const redirect = "https://app.example/callback"
	for _, tc := range []struct {
		claim any
		limit uint64
		want  bool
	}{{int64(875), 65, true}, {int64(874), 65, false}, {int64(1060), 0, true}, {int64(1061), 0, false}, {int64(340), 0, true}, {int64(339), 0, false}, {nil, 0, false}, {"1000", 30, false}} {
		ageClaim = tc.claim
		target, err := c.AuthorizeStoredWithOptions(t.Context(), store, "browser", redirect, oauth2.StoredAuthorizationOptions{Scope: testScope(t, "openid"), MaxAge: oauth2.MaxAgeSeconds(tc.limit), ReturnTo: "/dashboard", ReplacesSession: oauth2.MustSecret("previous"), ScopeForwarded: new(false)})
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(target)
		if !u.Query().Has("max_age") {
			t.Fatal("missing max_age")
		}
		callback := redirect + "?" + url.Values{"state": {u.Query().Get("state")}, "code": {"code"}, "return_to": {"foreign"}}.Encode()
		got, err := c.CallbackStoredResult(t.Context(), store, "browser", redirect, callback)
		if tc.want != (err == nil && got != nil) || err != nil && got != nil {
			t.Fatal(tc, err)
		}
		if !tc.want {
			continue
		}
		if got.Token.AccessToken.Expose() != "access" || got.ReturnTo != "/dashboard" || got.ReplacesSession.Expose() != "previous" || got.ScopeForwarded == nil || *got.ScopeForwarded || string(got.Raw["custom"]) != `{"x":true}` {
			t.Fatal("callback result discarded request controls")
		}
		if n, ok := got.MaxAge.Seconds(); !ok || n != tc.limit {
			t.Fatal("age lost")
		}
		if _, err := c.CallbackStoredResult(t.Context(), store, "browser", redirect, callback); err == nil {
			t.Fatal("replayed callback")
		}
	}
	r, err := c.RefreshResult(t.Context(), "old-refresh", oauth2.Scope{})
	if err != nil || r.Token.RefreshToken.Expose() != "old-refresh" || r.Raw["refresh_token"] != nil {
		t.Fatal("raw refresh response", err)
	}
}
