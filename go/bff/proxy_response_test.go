package bff

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestProxyResponseHeaders(t *testing.T) {
	base, _ := url.Parse("https://resource.example/v1")
	request, _ := base.Parse("/v1/items/current")
	src := http.Header{}
	src.Add("X-Resource", "one")
	src.Add("X-Resource", "two")
	src.Add("Connection", " Keep-Alive, X-Hop ")
	src.Add("Connection", "X-Private")
	for _, field := range []string{"Set-Cookie", "Set-Cookie2", "Access-Control-Allow-Origin", "X-Accel-Redirect", "X-Hop", "X-Private", "Keep-Alive", "Clear-Site-Data", "Transfer-Encoding", "Trailer"} {
		src.Set(field, "forbidden")
	}
	src.Set("Cache-Control", "public")
	src.Set("Location", "../other?a=1#part")
	src.Set("Content-Location", "/v10/other")
	dst := http.Header{"Cache-Control": {"no-store"}}
	copyProxyHeaders(dst, src, request, base, "/api")
	if dst.Get("Location") != "/api/other?a=1#part" || dst.Get("Content-Location") != "https://resource.example/v10/other" || dst.Get("Cache-Control") != "no-store" || dst.Get("Vary") != "Cookie" {
		t.Fatal(dst)
	}
	if !slices.Equal(dst.Values("X-Resource"), []string{"one", "two"}) {
		t.Fatal("lost repeated resource header", dst)
	}
	for name, values := range dst {
		if slices.Contains(values, "forbidden") || name == "Connection" {
			t.Fatalf("forwarded %s", name)
		}
	}
}

func TestProxyLocationNeverProtocolRelative(t *testing.T) {
	base, _ := url.Parse("https://resource.example/v1")
	request, _ := base.Parse("/v1/items")
	for _, location := range []string{"/v1//evil.example/x", "https://resource.example/v1//evil.example/x"} {
		src := http.Header{"Location": {location}}
		dst := http.Header{}
		copyProxyHeaders(dst, src, request, base, "")
		if got := dst.Get("Location"); got != "https://resource.example/v1//evil.example/x" {
			t.Fatalf("%s rewritten to %q", location, got)
		}
	}
}

func TestLocalCookieProfile(t *testing.T) {
	now := func() time.Time { return time.Unix(100, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "rp", Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewMemorySessionStore(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		origin   string
		loopback bool
		sameSite http.SameSite
		valid    bool
	}{
		{"http://localhost:8080", true, http.SameSiteLaxMode, true}, {"http://127.0.0.1", true, http.SameSiteStrictMode, true},
		{"http://localhost:8080", false, http.SameSiteLaxMode, false}, {"http://localhost.example", true, http.SameSiteLaxMode, false},
		{"https://public.example", true, http.SameSiteLaxMode, false}, {"http://localhost", true, http.SameSiteNoneMode, false},
	} {
		_, err := New(Options{Client: client, Clock: now, Sessions: sessions, Origin: tc.origin, AllowLoopbackHTTP: tc.loopback, InsecureLoopbackCookies: true, SessionCookieSameSite: tc.sameSite})
		if (err == nil) != tc.valid {
			t.Error(tc, err)
		}
	}
	if _, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "http://localhost", ClientID: "rp", Clock: now, AllowLoopbackHTTP: true}); err == nil {
		t.Fatal("outbound issuer accepted localhost hostname")
	}
}
