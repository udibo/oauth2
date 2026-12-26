package bff

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestReturnToDotSegmentsAreKeptAsWritten(t *testing.T) {
	for _, v := range []string{"/a/b/..", "/a/./b", "/a/..", "/a/%2e%2e", "/a/b/."} {
		if got := SafeReturnTo(v, ReturnToOptions{Fallback: "/home"}); got != v {
			t.Errorf("%s => %s", v, got)
		}
	}
	if got := SafeReturnTo("/a/\xff", ReturnToOptions{Fallback: "/home"}); got != "/home" {
		t.Error("invalid UTF-8 accepted", got)
	}
}

func TestCallbackFailureClassifiesCauses(t *testing.T) {
	cause := errors.New("upstream detail")
	for name, tc := range map[string]struct {
		err  error
		code string
	}{
		"oversized cookie": {&SessionCookieTooLargeError{Size: 5000, Limit: 4096}, "server_error"},
		"refusal":          {&callbackRefusal{code: "login_required", cause: cause}, "login_required"},
		"bad request":      {errRequest, "invalid_request"},
		"anything else":    {cause, "invalid_grant"},
	} {
		if got := callbackFailure(tc.err); got.Code != tc.code || got.Description == "" {
			t.Error(name, got)
		}
	}
	r := &callbackRefusal{code: "login_required", cause: cause}
	if r.Error() != "login_required" || !errors.Is(r, cause) {
		t.Error("refusal wrapping")
	}
	if !strings.Contains((&SessionCookieTooLargeError{Size: 5000, Limit: 4096}).Error(), "5000 bytes (limit 4096)") {
		t.Error("size message")
	}
}

func TestSessionCookieValidation(t *testing.T) {
	if err := validateSessionCookie("s", ""); err == nil {
		t.Error("empty cookie value")
	}
	if err := validateSessionCookie("s", "a;b"); err == nil {
		t.Error("cookie value with a separator")
	}
	if _, err := sessionCookieKey(strings.Repeat("a", 4097)); !errors.Is(err, ErrCookie) {
		t.Error("oversized session cookie", err)
	}
}

func TestCSRFHeaderRefusesReservedPrefixes(t *testing.T) {
	for _, name := range []string{"sec-csrf", "proxy-csrf", "access-control-csrf", "x-forwarded-csrf"} {
		o := CSRFOptions{Header: name, Value: "1"}
		if err := o.resolve(); err == nil {
			t.Error(name)
		}
	}
}

func TestProxyLocationEdges(t *testing.T) {
	request, _ := url.Parse("https://api.example/v1/items")
	base, _ := url.Parse("https://api.example/v1/")
	for value, want := range map[string]string{
		"/v1\\evil":                   "",
		"https://api.example/v1":      "/api/",
		"https://user@api.example/v1": "",
		"javascript:alert(1)":         "",
	} {
		if got := proxyLocation(request, base, "/api", value); got != want {
			t.Errorf("%q => %q, want %q", value, got, want)
		}
	}
	dst := http.Header{}
	copyProxyHeaders(dst, http.Header{"Vary": {"Accept", "Origin"}}, request, base, "/api")
	if got := dst.Values("Vary"); len(got) != 3 || got[2] != "Cookie" {
		t.Error(got)
	}
}

func TestCookieRequestsEvictTheOldestByCreationTime(t *testing.T) {
	s := &cookieRequests{EncryptedCookieOptions: EncryptedCookieOptions{Uses: NewMemoryCookieUses(func() time.Time { return time.UnixMilli(50) })}, rows: map[string]Pending{}}
	ctx := t.Context()
	for _, row := range []struct {
		key string
		at  int64
	}{{"b", 20}, {"a", 10}, {"c", 30}, {"d", 40}} {
		if err := s.Set(ctx, row.key, oauth2.AuthRequestRecord{CreatedAt: time.UnixMilli(row.at)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := s.rows["a"]; ok || len(s.rows) != 3 {
		t.Fatal("the oldest request by creation time survived", s.order)
	}
	if err := s.Clear(ctx); err != nil || len(s.rows) != 0 || len(s.order) != 0 {
		t.Fatal(err, s.order)
	}
}

func TestMemoryCookieUsesRefusesANilClock(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil clock accepted")
		}
	}()
	NewMemoryCookieUses(nil)
}

func TestASealedSessionKeepsTheIssuerAndSubjectOfTheIDTokenItDrops(t *testing.T) {
	keys, _ := NewCookieKeys([][]byte{make([]byte, 32)}, "app", func() time.Time { return time.Unix(1000, 0) })
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://issuer.example","sub":"u1","pad":"` + strings.Repeat("p", 4000) + `"}`))
	s := Session{Tokens: TokenBundle{AccessToken: oauth2.MustSecret("access"), TokenType: "Bearer", IDToken: oauth2.MustSecret("e30." + payload + ".c2ln")}}
	sealed, err := keys.SealSession(s)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := keys.OpenSession(sealed, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !opened.Tokens.IDToken.IsEmpty() || opened.Issuer != "https://issuer.example" || opened.Subject != "u1" {
		t.Errorf("id token kept %v, iss %q, sub %q", !opened.Tokens.IDToken.IsEmpty(), opened.Issuer, opened.Subject)
	}
	user := Session{Tokens: TokenBundle{IDToken: oauth2.Secret{}}, User: map[string]json.RawMessage{"sub": json.RawMessage(`"u1"`)}}
	other := oauth2.MustSecret("e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u2"}`)) + ".c2ln")
	if sameIDTokenPrincipal(&user, other) {
		t.Error("accepted another subject against user.sub")
	}
}
