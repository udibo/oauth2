package bff_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/bff/bfftest"
)

func TestProxyPolicy(t *testing.T) {
	clock := func() time.Time { return time.Unix(1, 0) }
	observed := make(chan *http.Request, 1)
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed <- r.Clone(r.Context())
		w.Header().Set("Content-Location", "next")
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: up.URL, ClientID: "app", Clock: clock, HTTPClient: up.Client()})
	if err != nil {
		t.Fatal(err)
	}
	store, _ := bff.NewMemorySessionStore(clock, time.Hour)
	opts := bff.Options{Origin: "https://app.example", Client: client, Clock: clock, Sessions: store, ProxyBase: up.URL + "/v1", CSRF: bff.CSRFOptions{Header: "X-Check"},
		Proxy: bff.ProxyOptions{MountPath: "/docs", ForwardHeaders: []string{"X-Data", "Authorization", "Cookie", "Dpop", "X-Check", "Connection", "X-One-Hop", "Keep-Alive"}, DisableRetryOn401: true}}
	h, err := bff.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Proxy.ForwardHeaders[0] = "Changed"
	cookie, err := (bfftest.TestSessions{Handler: h}).Create(t.Context(), bff.Session{Tokens: bff.TokenBundle{AccessToken: oauth2.MustSecret("from-session"), TokenType: "Bearer"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"app.example.", "app.example.:443"} {
		r := httptest.NewRequest("GET", "/docs/resource", nil)
		r.Host = host
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_request") || len(observed) != 0 {
			t.Errorf("%q: %d %s", host, w.Code, w.Body)
		}
	}
	send := func(method, path string, csrf bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", opts.Origin)
		r.Header.Set("Authorization", "Bearer from-browser")
		r.Header.Set("Connection", "X-One-Hop")
		r.Header.Set("X-One-Hop", "private")
		r.Header.Set("DPoP", "client-proof")
		r.Header.Add("X-Data", "a")
		r.Header.Add("X-Data", "b")
		if csrf {
			r.Header.Set("X-Check", "ok")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, method := range []string{"GET", "HEAD", "POST"} {
		if w := send(method, "/docs/doc", false); w.Code != 403 {
			t.Fatal(method, "without the CSRF header:", w.Code)
		}
	}
	if w := send("GET", "/api/doc", true); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w := send("POST", "/docs/doc", true); w.Code != 200 || w.Header().Get("Content-Location") != "/docs/next" {
		t.Fatal(w.Code, w.Header(), w.Body)
	}
	r := <-observed
	if r.URL.Path != "/v1/doc" || r.Header.Get("Authorization") != "Bearer from-session" || !slices.Equal(r.Header.Values("X-Data"), []string{"a", "b"}) {
		t.Fatal(r.URL.Path, r.Header)
	}
	for _, k := range []string{"X-Check", "Cookie", "DPoP", "Connection", "X-One-Hop", "Keep-Alive"} {
		if r.Header.Get(k) != "" {
			t.Fatalf("%s reached upstream", k)
		}
	}
	kept := opts
	kept.Proxy.KeepPrefix = true
	kept.Proxy.ForwardHeaders = nil
	keptHandler, err := bff.New(kept)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/docs/../admin", "/docs/%2e%2e/admin", "/docs/..\\admin", "/docs/./doc"} {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(cookie)
		r.Header.Set("X-Check", "ok")
		w := httptest.NewRecorder()
		keptHandler.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatal(path, w.Code, w.Body)
		}
	}
	select {
	case r := <-observed:
		t.Fatal("dot segment reached upstream", r.URL.Path)
	default:
	}
	for _, path := range []string{"/auth", "/docs/../api", "//other", "/"} {
		opts.Proxy.MountPath = path
		if _, err := bff.New(opts); err == nil {
			t.Fatal("accepted mount", path)
		}
	}
	opts.Proxy.MountPath = "/docs"
	opts.Proxy.ForwardHeaders = []string{"bad name"}
	if _, err := bff.New(opts); err == nil {
		t.Fatal("invalid header name")
	}
	opts.ProxyBase = ""
	opts.SessionCookieMaxAge = time.Minute
	if _, err := bff.New(opts); err == nil {
		t.Fatal("cookie shorter than live store")
	}
	if age, ok := bff.SessionStoreMaxAge(store); !ok || age != time.Hour {
		t.Fatal(age, ok)
	}
	if _, ok := bff.SessionStoreMaxAge(nil); ok {
		t.Fatal("unknown store bound")
	}
}
