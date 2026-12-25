package bff_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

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
	persistent := sessionCookieFrom(completeLogin(t, flowHandler(t, nil)))
	if persistent == nil || persistent.MaxAge <= 0 {
		t.Fatal("default session cookie should carry Max-Age", persistent)
	}
	ephemeral := sessionCookieFrom(completeLogin(t, flowHandler(t, func(o *bff.Options) { o.Cookie.Ephemeral = true })))
	if ephemeral == nil || ephemeral.MaxAge != 0 || !ephemeral.Expires.IsZero() {
		t.Fatal("ephemeral session cookie kept a lifetime", ephemeral)
	}
}

func TestCallbackCreatesNoSessionWhenResolveUserFails(t *testing.T) {
	h := flowHandler(t, func(o *bff.Options) {
		o.ResolveUser = func(context.Context, *oauth2.ClientToken) (map[string]json.RawMessage, error) {
			return nil, errors.New("directory unavailable")
		}
	})
	w := completeLogin(t, h)
	if w.Code < 500 || sessionCookieFrom(w) != nil {
		t.Fatal("failed user lookup still signed in", w.Code, w.Body.String())
	}
}
