package bff_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func tokenIssuingHandler(t *testing.T, change func(*bff.Options)) *bff.Handler {
	t.Helper()
	mux := http.NewServeMux()
	issuer := httptest.NewServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 300})
	})
	clock := func() time.Time { return time.Unix(1000, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer.URL, ClientID: "app", Clock: clock, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := bff.NewMemorySessionStore(clock, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	o := bff.Options{Origin: browserOrigin, Client: client, Clock: clock, Sessions: store}
	if change != nil {
		change(&o)
	}
	h, err := bff.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func completeLogin(t *testing.T, h http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	state, cookies := startLogin(t, h)
	r := httptest.NewRequest("GET", browserOrigin+"/auth/callback?"+url.Values{"state": {state}, "code": {"code"}}.Encode(), nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return serve(h, r)
}

func sessionCookieFrom(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "__Host-oauth2_session" && c.Value != "" {
			return c
		}
	}
	return nil
}

func TestEphemeralSessionCookieOmitsMaxAge(t *testing.T) {
	persistent := sessionCookieFrom(completeLogin(t, tokenIssuingHandler(t, nil)))
	if persistent == nil || persistent.MaxAge <= 0 {
		t.Fatal("default session cookie should carry Max-Age", persistent)
	}
	ephemeral := sessionCookieFrom(completeLogin(t, tokenIssuingHandler(t, func(o *bff.Options) { o.Cookie.Ephemeral = true })))
	if ephemeral == nil || ephemeral.MaxAge != 0 || !ephemeral.Expires.IsZero() {
		t.Fatal("ephemeral session cookie kept a lifetime", ephemeral)
	}
}

func TestCallbackCreatesNoSessionWhenResolveUserFails(t *testing.T) {
	h := tokenIssuingHandler(t, func(o *bff.Options) {
		o.ResolveUser = func(context.Context, *oauth2.ClientToken) (map[string]json.RawMessage, error) {
			return nil, errors.New("directory unavailable")
		}
	})
	w := completeLogin(t, h)
	if w.Code < 500 || sessionCookieFrom(w) != nil {
		t.Fatal("failed user lookup still signed in", w.Code, w.Body.String())
	}
}
