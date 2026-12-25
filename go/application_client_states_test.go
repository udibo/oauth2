package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type seededCredentials struct {
	token *oauth2.ClientToken
	load  error
}

func (s *seededCredentials) Acquire(context.Context, oauth2.ClientCredentialKey) (oauth2.ClientCredentialLease, error) {
	return s, nil
}
func (s *seededCredentials) Load(context.Context) (*oauth2.ClientToken, error) {
	return s.token, s.load
}
func (s *seededCredentials) Replace(_ context.Context, t *oauth2.ClientToken) error {
	s.token = t
	return nil
}
func (s *seededCredentials) Release() {}

func applicationIssuer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer live" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sub":"user-1","name":"Ada"}`))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, _ *http.Request) {})
	return srv
}

func applicationClient(t *testing.T, srv *httptest.Server, o oauth2.DirectClientOptions, token *oauth2.ClientToken) *oauth2.DirectApplicationClient {
	t.Helper()
	o.ClientID, o.HTTPClient = "app", srv.Client()
	if o.Clock == nil {
		o.Clock = func() time.Time { return time.Unix(1000, 0) }
	}
	if o.TokenEndpoint == "" {
		o.TokenEndpoint = srv.URL + "/token"
	}
	c, err := oauth2.NewDirectClient(o)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.OpenSession(t.Context(), &seededCredentials{token: token}, "browser")
	if err != nil {
		t.Fatal(err)
	}
	app, err := s.ApplicationClient(oauth2.LoginOptions{RedirectURI: "https://app.example/cb"}, "https://api.example")
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func TestApplicationClientRefusesUnsafeBindings(t *testing.T) {
	var none *oauth2.ClientSession
	if _, err := none.ApplicationClient(oauth2.LoginOptions{RedirectURI: "https://app.example/cb"}, "https://api.example"); err == nil {
		t.Error("nil session accepted")
	}
	c, _ := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: time.Now})
	s := c.NewSession()
	for name, tc := range map[string]struct {
		login  oauth2.LoginOptions
		origin string
	}{
		"http redirect":     {oauth2.LoginOptions{RedirectURI: "http://app.example/cb"}, "https://api.example"},
		"origin with path":  {oauth2.LoginOptions{RedirectURI: "https://app.example/cb"}, "https://api.example/v1"},
		"http origin":       {oauth2.LoginOptions{RedirectURI: "https://app.example/cb"}, "http://api.example"},
		"reserved login":    {oauth2.LoginOptions{RedirectURI: "https://app.example/cb", Extra: map[string]string{"state": "x"}}, "https://api.example"},
		"unparsable origin": {oauth2.LoginOptions{RedirectURI: "https://app.example/cb"}, "https://%zz"},
	} {
		if _, err := s.ApplicationClient(tc.login, tc.origin); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestApplicationSessionStates(t *testing.T) {
	srv := applicationIssuer(t)
	clock := func() time.Time { return time.Unix(1000, 0) }
	past, future := clock().Add(-time.Minute), clock().Add(time.Minute)
	openid, _ := oauth2.ParseScope("openid")
	plain := oauth2.DirectClientOptions{}
	withUserInfo := oauth2.DirectClientOptions{UserInfoEndpoint: srv.URL + "/userinfo"}
	for name, tc := range map[string]struct {
		o        oauth2.DirectClientOptions
		token    *oauth2.ClientToken
		signedIn bool
		expires  *float64
		user     string
	}{
		"no credentials":           {plain, nil, false, nil, ""},
		"empty credentials":        {plain, &oauth2.ClientToken{}, false, nil, ""},
		"refresh token only":       {plain, &oauth2.ClientToken{RefreshToken: oauth2.MustSecret("r")}, true, new(0.0), ""},
		"expired, refreshable":     {plain, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), RefreshToken: oauth2.MustSecret("r"), ExpiresAt: &past}, true, new(0.0), ""},
		"expired, not refreshable": {plain, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), ExpiresAt: &past}, false, nil, ""},
		"live without user source": {plain, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), ExpiresAt: &future, Scope: openid}, true, new(60.0), ""},
		"live with UserInfo":       {withUserInfo, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("live"), TokenType: "Bearer"}, true, nil, "user-1"},
	} {
		app := applicationClient(t, srv, tc.o, tc.token)
		state, err := app.GetSession(t.Context())
		if err != nil {
			t.Error(name, err)
			continue
		}
		var sub string
		_ = json.Unmarshal(state.User["sub"], &sub)
		if state.IsAuthenticated != tc.signedIn || sub != tc.user || (tc.expires == nil) != (state.SessionExpiresIn == nil) || tc.expires != nil && *tc.expires != *state.SessionExpiresIn {
			t.Error(name, state.IsAuthenticated, sub, state.SessionExpiresIn)
		}
	}
	failing := map[string]*oauth2.DirectApplicationClient{
		"UserInfo refused":   applicationClient(t, srv, withUserInfo, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("stale"), TokenType: "Bearer"}),
		"malformed ID token": applicationClient(t, srv, plain, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), IDToken: oauth2.MustSecret("not.a.jwt")}),
		"refresh refused":    applicationClient(t, srv, plain, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), RefreshToken: oauth2.MustSecret("r")}),
	}
	for name, app := range failing {
		var err error
		if name == "refresh refused" {
			_, err = app.RenewSession(t.Context())
		} else {
			_, err = app.GetUser(t.Context())
		}
		if err == nil {
			t.Error(name, "succeeded")
		}
	}
	app := applicationClient(t, srv, plain, nil)
	if state, err := app.RenewSession(t.Context()); err != nil || state.IsAuthenticated {
		t.Fatal("renew without credentials", state, err)
	}
	broken := &seededCredentials{token: &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), RefreshToken: oauth2.MustSecret("r")}}
	c, _ := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: srv.URL + "/token", ClientID: "app", Clock: clock, HTTPClient: srv.Client()})
	s, err := c.OpenSession(t.Context(), broken, "browser")
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.ApplicationClient(oauth2.LoginOptions{RedirectURI: "https://app.example/cb"}, "https://api.example")
	if err != nil {
		t.Fatal(err)
	}
	broken.load = errors.New("store down")
	if _, err := a.RenewSession(t.Context()); err == nil {
		t.Error("renew with a failing store")
	}
}

func TestApplicationLogoutStaysOnTheApplicationOrigin(t *testing.T) {
	srv := applicationIssuer(t)
	app := applicationClient(t, srv, oauth2.DirectClientOptions{RevocationEndpoint: srv.URL + "/revoke"}, &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), RefreshToken: oauth2.MustSecret("r")})
	for name, returnTo := range map[string]string{
		"other origin": "https://evil.example/",
		"backslash":    `/\evil.example`,
		"user info":    "https://u@app.example/",
		"http":         "http://app.example/",
	} {
		if _, err := app.BeginLogout(t.Context(), returnTo); err == nil {
			t.Error(name, "accepted")
		}
	}
	if target, err := app.BeginLogout(t.Context(), ""); err != nil || target != "" {
		t.Fatal("logout without an issuer", target, err)
	}
	if state, _ := app.GetSession(t.Context()); state.IsAuthenticated {
		t.Fatal("logout kept the session")
	}
}
