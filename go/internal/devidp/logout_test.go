package devidp

import (
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestEndSessionAnswersABrowserWithAPageOrASeeOther(t *testing.T) {
	c := defaults()
	c.Issuer = "https://issuer.example"
	keys, _, err := c.keys("")
	if err != nil {
		t.Fatal(err)
	}
	p, err := newProvider(t.Context(), c, func() time.Time { return time.Unix(100000, 0) }, keys, "test-admin-credential")
	if err != nil {
		t.Fatal(err)
	}
	registered := c.Clients[0].Redirects[0]
	for _, tc := range []struct {
		name, method, path string
		form               url.Values
		status             int
		page, location     string
	}{
		{"no parameters", "GET", "/end_session", nil, 200, "Signed out", ""},
		{"logout alias", "GET", "/logout", nil, 200, "Signed out", ""},
		{"redirect without a named client", "GET", "/end_session?" + url.Values{"post_logout_redirect_uri": {registered}}.Encode(), nil, 400, "Invalid logout request", ""},
		{"redirect for the named client", "GET", "/end_session?" + url.Values{"client_id": {"dev-client"}, "post_logout_redirect_uri": {registered}, "state": {"s"}}.Encode(), nil, 303, "", registered + "?state=s"},
		{"form post redirect without a named client", "POST", "/end_session", url.Values{"post_logout_redirect_uri": {registered}}, 400, "Invalid logout request", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.form.Encode()))
			if tc.method == "POST" {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			body, _ := io.ReadAll(w.Result().Body)
			if w.Code != tc.status || !strings.Contains(string(body), tc.page) || w.Header().Get("Location") != tc.location {
				t.Fatalf("%d %q %s", w.Code, w.Header().Get("Location"), body)
			}
			if tc.page != "" && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
				t.Fatal(w.Header())
			}
		})
	}
}

func TestPreferredUsernameDefaultsToTheSignInUsername(t *testing.T) {
	u := &user{ID: "u", Username: "alice@example.com", Claims: map[string]any{"name": "Alice"}}
	profile, _ := oauth2.NewScope("openid", "profile")
	email, _ := oauth2.NewScope("openid", "email")
	got, _ := userClaims(t.Context(), oauth2.GrantSubject{User: u, Scope: profile}, nil)
	if got["preferred_username"] != "alice@example.com" || got["name"] != "Alice" {
		t.Fatal(got)
	}
	if got, _ = userClaims(t.Context(), oauth2.GrantSubject{User: u, Scope: email}, nil); got["preferred_username"] != nil {
		t.Fatal(got)
	}
	u.Claims["preferred_username"] = "alice"
	if got, _ = userClaims(t.Context(), oauth2.GrantSubject{User: u, Scope: profile}, nil); got["preferred_username"] != "alice" {
		t.Fatal(got)
	}
}
