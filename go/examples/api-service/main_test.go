package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestRoutesEnforceEachScope(t *testing.T) {
	ctx := t.Context()
	issuer, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{Clock: time.Now, Scopes: []string{"read", "write", "admin"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ id, secret string }{{"api-service", "api-secret"}, {"worker", "worker-secret"}} {
		registration := oauth2.RegisteredClient{Client: client(c.id), GrantTypes: []oauth2.GrantType{oauth2.ClientCredentialsGrantType}}
		if err := issuer.Directory.AddClient(ctx, oauthtest.ClientFixture{Registration: registration, Secret: c.secret}); err != nil {
			t.Fatal(err)
		}
	}
	tokens, err := newTokenReader(config{AuthServerURL: "https://issuer.example", ClientID: "api-service", ClientSecret: oauth2.MustSecret("api-secret")}, issuer.HTTPClient)
	if err != nil {
		t.Fatal(err)
	}
	api, err := routes("https://api.example", tokens)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "worker", ClientSecret: oauth2.MustSecret("worker-secret"), HTTPClient: issuer.HTTPClient, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := oauth2.NewScope("read", "write")
	if err != nil {
		t.Fatal(err)
	}
	token, err := worker.ClientCredentialsToken(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, authorization string
		want                int
	}{
		{"/api/public", "", 200},
		{"/api/private", "", 401},
		{"/api/private", "Bearer not-a-token", 401},
		{"/api/private", "Bearer " + token.AccessToken.Expose(), 200},
		{"/api/write", "Bearer " + token.AccessToken.Expose(), 200},
		{"/api/admin", "Bearer " + token.AccessToken.Expose(), 403},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://api.example"+tc.path, nil)
		if tc.authorization != "" {
			r.Header.Set("Authorization", tc.authorization)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(tc.path, tc.authorization != "", w.Code, w.Body)
		}
	}
}

func TestConfigRefusesBadValues(t *testing.T) {
	env := func(values map[string]string) func(string) (string, bool) {
		return func(name string) (string, bool) { v, ok := values[name]; return v, ok }
	}
	c, err := configFromEnv(env(nil))
	if err != nil || c.Addr != "127.0.0.1:8002" || c.AuthServerURL != "http://127.0.0.1:9000" {
		t.Fatal(c, err)
	}
	for _, bad := range []map[string]string{{"PORT": "x"}, {"HOST": "example.com"}, {"AUTH_SERVER_URL": "/relative"}, {"CLIENT_SECRET": ""}} {
		if _, err := configFromEnv(env(bad)); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
