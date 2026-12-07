package oauth2_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestIssuerEndpointRoutingAndProofTarget(t *testing.T) {
	store, sub, clock := memoryFixture(t)
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://issuer.example"
	const info = "https://profile.example/people/me"
	paths := map[oauth2.ServerEndpoint]string{oauth2.EndpointToken: "/custom/token", oauth2.EndpointUserInfo: info}
	o := oauth2.AuthorizationServerOptions{Issuer: issuer, SigningKeys: keys, Services: oauth2.ServerServices{Clients: &authRegistry{}, Tokens: store, Clock: clock}, Endpoints: paths, Replay: oauth2.NewMemoryDPoPReplayStore(clock)}
	s, err := oauth2.NewAuthorizationServer(o)
	if err != nil {
		t.Fatal(err)
	}
	paths[oauth2.EndpointToken] = "/modified"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	var metadata map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &metadata); err != nil || metadata["token_endpoint"] != issuer+"/custom/token" || metadata["userinfo_endpoint"] != info {
		t.Fatal("metadata", err)
	}
	for _, path := range []string{"/token", "/modified", "/custom/%74oken"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 {
			t.Fatal(path, w.Code)
		}
	}
	r := httptest.NewRequest("GET", "/custom/token", nil)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatal(w.Code, w.Header())
	}
	sub.Scope = testScope(t, "openid")
	dpop, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	const access = "access"
	token := oauth2.Token{AccessToken: oauth2.MustSecret(access), AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, Resource: info, Confirmation: &oauth2.Confirmation{Thumbprint: dpop.Thumbprint()}}}
	if err := store.Save(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		want   int
	}{{info, 200}, {issuer + "/people/me", 401}} {
		proof, err := dpop.Proof(clock, "GET", tc.target, access, "")
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", issuer+"/people/me", nil)
		r.Header.Set("Authorization", "DPoP "+access)
		r.Header.Set("DPoP", proof)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
	for _, p := range []string{"/jwks", "https://host.example/x?x=1", "/custom/../jwks", "//host.example/x"} {
		o.Endpoints = map[oauth2.ServerEndpoint]string{oauth2.EndpointToken: p}
		if _, err := oauth2.NewAuthorizationServer(o); err == nil {
			t.Fatal("accepted ambiguous route", p)
		}
	}
	if len(oauth2.ServerEndpoints()) != 10 || len(oauth2.BuiltInGrantTypes()) != 6 || s.EndpointURL(oauth2.EndpointJWKS) != issuer+"/jwks" {
		t.Fatal("issuer inventory")
	}
	// The custom token route reaches the standard authentication boundary.
	r = httptest.NewRequest("POST", "/custom/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code, w.Body.String())
	}
}
