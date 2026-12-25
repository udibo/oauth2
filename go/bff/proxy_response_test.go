package bff

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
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
