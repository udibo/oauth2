package oauth2_test

import (
	"context"
	"encoding/json"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFixedClientEndpointsAndUserInfo(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	verifier := oauth2.DPoPVerifier{Clock: clock, Replay: oauth2.NewMemoryDPoPReplayStore(clock), Nonce: func(_ context.Context, v string) (bool, string, error) { return v == "required", "required", nil }}
	var profiles, unexpected atomic.Int32
	var base string
	mux := http.NewServeMux()
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		profiles.Add(1)
		if r.Header.Get("Authorization") != "DPoP access" {
			t.Error("missing bound token")
			w.WriteHeader(403)
			return
		}
		_, err := verifier.Verify(r.Context(), r.Header.Get("DPoP"), r.Method, base+"/profile", "access", proof.Thumbprint())
		if err != nil {
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			w.Header().Set("DPoP-Nonce", "required")
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": "user", "name": "Ada"})
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.FormValue("token") != "access" {
			t.Error("revocation input")
		}
		w.WriteHeader(200)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { unexpected.Add(1); http.NotFound(w, r) })
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	base = server.URL
	o := oauth2.DirectClientOptions{Issuer: "https://identity.example", ClientID: "app", Clock: clock, HTTPClient: server.Client(), DPoPKey: proof, IDTokenKeys: &oauth2.IDTokenKeySet{URL: base + "/keys"}, AuthorizationEndpoint: base + "/authorize", UserInfoEndpoint: base + "/profile", RevocationEndpoint: base + "/revoke", EndSessionEndpoint: base + "/logout"}
	c, err := oauth2.NewDirectClient(o)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(subject string) string {
		t.Helper()
		token, err := keys.SignJWT("", "JWT", map[string]any{"iss": o.Issuer, "sub": subject, "aud": "app", "exp": 1900, "iat": 999, "nonce": "saved"})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	tok := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("access"), TokenType: "DPoP", IDToken: oauth2.MustSecret(sign("user"))}
	info, err := c.UserInfo(t.Context(), tok, "saved")
	if err != nil || string(info["name"]) != `"Ada"` || profiles.Load() != 2 {
		t.Fatal(info, err, profiles.Load())
	}
	if result, err := c.UserInfo(t.Context(), tok, "wrong"); err == nil || result != nil || profiles.Load() != 2 {
		t.Fatal("nonce did not stop request")
	}
	tok.IDToken = oauth2.MustSecret(sign("other"))
	if result, err := c.UserInfo(t.Context(), tok, "saved"); err == nil || result != nil {
		t.Fatal("mismatched UserInfo subject")
	}
	auth, err := c.Authorize(t.Context(), "https://app.example/cb", oauth2.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(auth.URL)
	if !strings.HasPrefix(auth.URL, base+"/authorize?") {
		t.Fatal(auth.URL)
	}
	if _, err := auth.Callback(t.Context(), "https://app.example/cb?code=test&state="+u.Query().Get("state")); err == nil {
		t.Fatal("accepted missing issuer")
	}
	if target, err := c.EndSessionURL(t.Context(), "https://app.example/bye", "hint"); err != nil || !strings.HasPrefix(target, base+"/logout?") {
		t.Fatal(target, err)
	}
	if err := c.Revoke(t.Context(), "access", "access_token"); err != nil {
		t.Fatal(err)
	}
	if unexpected.Load() != 0 {
		t.Fatal("unexpected endpoint or discovery request", unexpected.Load())
	}
	o.UserInfoEndpoint = "http://profile.example/me"
	if _, err := oauth2.NewDirectClient(o); err == nil {
		t.Fatal("accepted insecure UserInfo endpoint")
	}
}
