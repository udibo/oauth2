package bff_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func TestBrowserCookieAndCallbackOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	c, e := oauth2.NewDirectClient(oauth2.DirectClientOptions{AuthRequestTTL: 20 * time.Minute, Issuer: "https://issuer.example", ClientID: "app", AuthorizationEndpoint: "https://issuer.example/authorize", IDTokenKeys: &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks"}, TokenEndpoint: "https://issuer.example/token", Clock: clock})
	if e != nil {
		t.Fatal(e)
	}
	sessions, _ := bff.NewMemorySessionStore(clock, time.Hour)
	requests, _ := oauth2.NewMemoryAuthRequestStorage(clock, 10)
	var stores int
	var failure bff.CallbackError
	const origin = "https://app.example.org"
	opts := bff.Options{Origin: origin, Client: c, Clock: clock, Sessions: sessions, Cookie: bff.BrowserCookieOptions{Name: "app_session", Path: "/auth", Domain: "example.org", Ephemeral: true},
		ResolveAuthRequests: func(context.Context, *http.Request) (oauth2.AuthRequestStorage, error) {
			stores++
			return requests, nil
		},
		LoginOptions: func(context.Context, *http.Request) (oauth2.StoredAuthorizationOptions, error) {
			return oauth2.StoredAuthorizationOptions{Extra: map[string]string{"prompt": "login"}}, nil
		},
		OnCallbackError: func(w http.ResponseWriter, _ *http.Request, err bff.CallbackError) { failure = err; w.WriteHeader(422) }}
	h, e := bff.New(opts)
	if e != nil {
		t.Fatal(e)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/auth/login", nil))
	auth, e := url.Parse(w.Header().Get("Location"))
	if e != nil || w.Code != 302 || auth.Query().Get("prompt") != "login" {
		t.Fatal(w.Code, w.Body.String(), e)
	}
	pending := w.Result().Cookies()
	if len(pending) != 1 || pending[0].MaxAge != 1200 || pending[0].Name != "oauth2_login_state" || pending[0].Domain != "example.org" || pending[0].Path != "/auth" || !pending[0].HttpOnly || !pending[0].Secure {
		t.Fatal(pending)
	}
	q := url.Values{"state": {auth.Query().Get("state")}, "error": {"access_denied"}, "error_description": {"untrusted text"}, "iss": {"https://issuer.example"}}
	for _, code := range []string{"access_denied", "invalid_request"} {
		w = httptest.NewRecorder()
		r := httptest.NewRequest("GET", origin+"/auth/callback?"+q.Encode(), nil)
		r.AddCookie(pending[0])
		h.ServeHTTP(w, r)
		if w.Code != 422 || failure.Code != code || strings.Contains(failure.Description, "untrusted") || w.Header().Get("Set-Cookie") != "" {
			t.Fatal(w.Code, failure)
		}
	}
	if stores != 3 {
		t.Fatal(stores)
	}
	for _, bad := range []bff.BrowserCookieOptions{{Name: "__hOsT-custom", Path: "/app"}, {Domain: "org"}, {Domain: "another.example"}, {Path: "/path;bad"}, {Name: "__Host-oauth2_login_state"}} {
		opts.Cookie = bad
		if _, e := bff.New(opts); e == nil {
			t.Fatal("accepted", bad)
		}
	}
}

func TestBrowserCookieSizeError(t *testing.T) {
	clock := func() time.Time { return time.Unix(100, 0) }
	keys, e := bff.NewCookieKeys([][]byte{[]byte(strings.Repeat("x", 32))}, "", clock)
	if e != nil {
		t.Fatal(e)
	}
	var lastSize int
	for n := 2620; n < 3500; n++ {
		v, e := keys.SealSession(bff.Session{Tokens: bff.TokenBundle{TokenType: "Bearer", AccessToken: oauth2.MustSecret(strings.Repeat("x", n))}})
		if e == nil {
			lastSize = len("__Host-oauth2_session=") + len(v)
			continue
		}
		var large *bff.SessionCookieTooLargeError
		if !errors.As(e, &large) || large.Size <= 4096 || large.Limit != 4096 || lastSize < 4094 || lastSize > 4096 {
			t.Fatal(lastSize, e)
		}
		return
	}
	t.Fatal("missing cookie limit")
}
