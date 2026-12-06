package bff

import (
	"strings"
	"testing"
)

func TestSafeReturnTo(t *testing.T) {
	for _, value := range []string{"/inbox?after=10#unread", "/%09/example", "/%2F/example", "/café", "/user/@example", "/ /path"} {
		if got := SafeReturnTo(value, ReturnToOptions{}); got != value {
			t.Errorf("rejected %q", value)
		}
	}
	for _, value := range []string{"", "/\\other", "/\r/other", "https://elsewhere.example", "//other", "/..//other", "/a/%2e%2e//other", "/a?q=\x7f", "/%zz", "/" + strings.Repeat("x", 2048)} {
		if got := SafeReturnTo(value, ReturnToOptions{Fallback: "/home"}); got != "/home" {
			t.Errorf("accepted %q", value)
		}
	}
	for _, tc := range []struct {
		n    int
		want string
	}{{2, "/"}, {3, "/😀"}, {-1, "/😀"}} {
		if got := SafeReturnTo("/😀", ReturnToOptions{MaxLength: &tc.n}); got != tc.want {
			t.Fatal(tc.n, got)
		}
	}
	if returnPath("/%09/example", "/home") != "/home" || returnPath("/path#fragment", "/home") != "/home" {
		t.Fatal("BFF persisted an unsupported return target")
	}
}
func TestLoginContinuation(t *testing.T) {
	o := LoginContinuationOptions{AuthorizeEndpoint: "https://issuer.example/authorize", ReturnToOptions: ReturnToOptions{Fallback: "/home"}}
	if got := LoginContinuation("/authorize?state=x%2By", o); got != "/authorize?state=x%2By" {
		t.Fatal(got)
	}
	if got := LoginContinuation("/authorize-app?q=1", o); got != "/auth/login?return_to=%2Fauthorize-app%3Fq%3D1" {
		t.Fatal(got)
	}
	if got := LoginContinuation("//elsewhere", o); got != "/auth/login?return_to=%2Fhome" {
		t.Fatal(got)
	}
}
