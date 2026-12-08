package main

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

const origin = "https://app.example"

type hosts map[string]http.RoundTripper

func (h hosts) RoundTrip(r *http.Request) (*http.Response, error) {
	if next, ok := h[r.URL.Host]; ok {
		return next.RoundTrip(r)
	}
	return nil, http.ErrNotSupported
}

type handlerTransport struct{ http.Handler }

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result(), nil
}

type browser struct {
	t   *testing.T
	app http.Handler
	jar *cookiejar.Jar
}

func (b browser) call(method, target string, csrf bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for _, cookie := range b.jar.Cookies(r.URL) {
		r.AddCookie(cookie)
	}
	if csrf {
		r.Header.Set("X-CSRF", "1")
	}
	w := httptest.NewRecorder()
	b.app.ServeHTTP(w, r)
	b.jar.SetCookies(r.URL, w.Result().Cookies())
	return w
}

func TestSignedInBrowserReachesEachRouteByScope(t *testing.T) {
	ctx := t.Context()
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Clock: time.Now, SigningKeys: keys, Scopes: []string{"openid", "profile", "email", "offline_access", "read", "write", "admin"},
		Users: []oauthtest.UserFixture{{User: user("alice")}},
		Clients: []oauthtest.ClientFixture{{Secret: "web-app-secret", Registration: oauth2.RegisteredClient{
			Client:       webApp("web-app"),
			GrantTypes:   []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType},
			RedirectURIs: []string{origin + "/auth/callback"},
		}}},
		Approve: func(_ context.Context, _ *http.Request, prompt oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			granted, err := oauth2.NewScope("openid", "read", "write")
			return oauth2.AuthorizationApproval{User: user("alice"), Scope: granted}, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var forwarded *http.Request
	remote := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = r
		_, _ = io.WriteString(w, "remote ok")
	})
	transport := hosts{"issuer.example": issuer.HTTPClient.Transport, "api.example": handlerTransport{remote}}
	app, err := newApp(config{
		Origin: origin, Issuer: "https://issuer.example", ClientID: "web-app",
		ClientSecret: oauth2.MustSecret("web-app-secret"), RemoteAPI: "https://api.example/api",
	}, &http.Client{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	b := browser{t, app, jar}

	if got := b.call(http.MethodGet, origin+"/api/me", true).Code; got != http.StatusUnauthorized {
		t.Fatalf("before sign-in: got %d, want 401", got)
	}
	login := b.call(http.MethodGet, origin+"/auth/login", false)
	approval := httptest.NewRecorder()
	issuer.ServeHTTP(approval, httptest.NewRequest(http.MethodGet, login.Header().Get("Location"), nil))
	callback, err := approval.Result().Location()
	if err != nil {
		t.Fatal(err)
	}
	if got := b.call(http.MethodGet, callback.String(), false).Code; got != http.StatusSeeOther && got != http.StatusFound {
		t.Fatalf("callback: got %d %s (location %s)", got, b.call(http.MethodGet, callback.String(), false).Body, callback)
	}

	for _, tc := range []struct {
		path string
		csrf bool
		want int
	}{
		{"/api/me", true, 200},
		{"/api/write", true, 200},
		{"/api/admin", true, 403},
		{"/api/me", false, 403},
		{"/remote-api/items", true, 200},
		{"/remote-api/items", false, 403},
	} {
		got := b.call(http.MethodGet, origin+tc.path, tc.csrf)
		if got.Code != tc.want {
			t.Errorf("%s (csrf %v): got %d %s, want %d", tc.path, tc.csrf, got.Code, got.Body, tc.want)
		}
	}
	post := httptest.NewRequest(http.MethodPost, origin+"/remote-api/items", nil)
	post.Header.Set("Origin", origin)
	for _, cookie := range b.jar.Cookies(post.URL) {
		post.AddCookie(cookie)
	}
	refused := httptest.NewRecorder()
	app.ServeHTTP(refused, post)
	if refused.Code != http.StatusForbidden {
		t.Errorf("proxied POST without X-CSRF: got %d, want 403", refused.Code)
	}
	if me := b.call(http.MethodGet, origin+"/api/me", true).Body.String(); !strings.Contains(me, `"user":"alice"`) {
		t.Errorf("/api/me body = %s", me)
	}
	if forwarded == nil || forwarded.URL.Path != "/api/items" || !strings.HasPrefix(forwarded.Header.Get("Authorization"), "Bearer ") {
		t.Errorf("proxy did not forward with a bearer token: %+v", forwarded)
	}
	if forwarded != nil && forwarded.Header.Get("Cookie") != "" {
		t.Error("proxy forwarded the session cookie")
	}
}

func TestConfigRefusesAnEmptySecret(t *testing.T) {
	env := map[string]string{"CLIENT_SECRET": ""}
	if _, err := configFromEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok }); err == nil {
		t.Fatal("empty CLIENT_SECRET accepted")
	}
}

type webApp string

func (c webApp) ClientID() string { return string(c) }
