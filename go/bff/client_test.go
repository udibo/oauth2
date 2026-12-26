package bff_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/bff/bfftest"
)

func TestNativeBFFClient(t *testing.T) {
	var app http.Handler
	var target string
	var probe bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/protected":
			if r.Header.Get("CSRF-Token") != "logged-in" || r.Header.Get("Origin") != target {
				t.Error("missing CSRF or origin")
			}
			http.Redirect(w, r, "https://different.example/", http.StatusFound)
		case "/expired":
			w.WriteHeader(401)
		default:
			if probe {
				_, _ = w.Write([]byte(`{"isAuthenticated":true,"isAuthenticated":false}`))
				return
			}
			app.ServeHTTP(w, r)
		}
	}))
	defer server.Close()
	target = server.URL
	now := func() time.Time { return time.Unix(500, 0) }
	store, err := bff.NewMemorySessionStore(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	paths := bff.Paths{Login: "/user/start", Session: "/user/me", Logout: "/user/end"}
	csrf := bff.CSRFOptions{Header: "CSRF-Token", Value: "logged-in"}
	h, err := bff.New(bff.Options{Origin: target, Client: &oauth2.DirectClient{}, Sessions: store, Clock: now, Paths: paths, CSRF: csrf})
	if err != nil {
		t.Fatal(err)
	}
	app = h
	f := bfftest.TestSessions{Handler: h}
	cookie, err := f.Create(t.Context(), bff.Session{User: map[string]json.RawMessage{"sub": json.RawMessage(`"user"`)}})
	if err != nil {
		t.Fatal(err)
	}
	// Establish the test user's cookie using a normal server response.
	app = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/seed" {
			http.SetCookie(w, cookie)
			return
		}
		h.ServeHTTP(w, r)
	})
	var loggedOut int
	c, err := bff.NewClient(bff.ClientOptions{Origin: target, HTTPClient: server.Client(), Paths: paths, CSRF: csrf, AuthorizeEndpoint: "/authorize", OnEvent: func(_ context.Context, e oauth2.ClientEvent) {
		if e.Kind == oauth2.ClientLoggedOut {
			loggedOut++
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, target+path, nil)
		resp, err := c.Do(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	if send("GET", "/seed").StatusCode != 200 {
		t.Fatal("seed cookie")
	}
	state, err := c.Session(t.Context())
	if err != nil || !state.IsAuthenticated || string(state.User["sub"]) != `"user"` || state.SessionExpiresIn == nil || *state.SessionExpiresIn != 3600 || state.LogoutURL != "/user/end" {
		t.Fatal(state, err)
	}
	req, _ := http.NewRequest("GET", target+"/user/me", nil)
	req.AddCookie(cookie)
	req.Header.Set("X-CSRF", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("old CSRF header authorized the custom endpoint")
	}
	if send("POST", "/protected").StatusCode != 302 || send("GET", "/expired").StatusCode != 401 || loggedOut != 1 {
		t.Fatal("redirect or expiry handling")
	}
	req, _ = http.NewRequest("GET", "https://different.example/", nil)
	if _, err := c.Do(t.Context(), req); err == nil {
		t.Fatal("accepted foreign origin")
	}
	probe = true
	if state, err := c.Session(t.Context()); err == nil || state.IsAuthenticated {
		t.Fatal("trusted ambiguous session")
	}
	u, _ := url.Parse(c.LoginURL("/return?a=b"))
	if u.Path != "/user/start" || u.Query().Get("return_to") != "/return?a=b" || !strings.HasPrefix(c.LogoutURL(""), target+"/user/end") || c.LoginContinuation("/authorize?a=1") != "/authorize?a=1" {
		t.Fatal("navigation", u)
	}
	for _, opts := range []bff.ClientOptions{{Origin: target, Paths: bff.Paths{Login: "//foreign.example"}}, {Origin: target, Paths: bff.Paths{Login: "/auth/session"}}, {Origin: target, CSRF: bff.CSRFOptions{Header: "Content-Type"}}} {
		if _, err := bff.NewClient(opts); err == nil {
			t.Fatal("accepted unsafe configuration")
		}
	}
}
