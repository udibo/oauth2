package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestIssuerAuthenticationControls(t *testing.T) {
	store, sub, clock := memoryFixture(t)
	var again bool
	var event *time.Time
	var alter bool
	grant := &oauth2.AuthorizationCodeGrant{Approve: func(_ context.Context, _ *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
		if alter {
			if len(p.Prompt) > 0 {
				p.Prompt[0] = "none"
			}
			if p.MaxAgeSeconds != nil {
				*p.MaxAgeSeconds = 3600
			}
		}
		return oauth2.AuthorizationApproval{User: sub.User, Reauthenticated: again, Authentication: &oauth2.AuthenticationContext{AuthTime: event}}, nil
	}}
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, Clients: &browserClients{}, Clock: clock}, AuthorizationCode: grant, IsPublicSuffix: oauth2.IsPublicSuffix})
	if err != nil {
		t.Fatal(err)
	}
	now := clock()
	for _, tc := range []struct {
		prompt, age string
		active      bool
		event       *time.Time
		want        string
	}{
		{"login", "", false, &now, "login_required"}, {"login", "", true, nil, ""},
		{"", "0", false, &now, "login_required"}, {"", "0", true, nil, "login_required"}, {"", "0", true, &now, ""},
		{"", "60", false, new(now.Add(-60 * time.Second)), ""}, {"", "60", true, new(now.Add(-61 * time.Second)), "login_required"},
		{"", "1", true, new(now.Add(60 * time.Second)), ""}, {"", "1", true, new(now.Add(61 * time.Second)), "login_required"},
		{"none none", "", false, nil, ""}, {"none login", "", true, &now, "invalid_request"}, {"login\tconsent", "", true, &now, "invalid_request"},
		{"", "9007199254740992", true, &now, "invalid_request"},
	} {
		again, event, alter = tc.active, tc.event, true
		q := url.Values{"state": {"test-state"}, "client_id": {"app"}, "redirect_uri": {"https://preview-one.example.org/cb"}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256Challenge(oauth2.NewVerifier())}, "prompt": {tc.prompt}, "max_age": {tc.age}}
		r := httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != 302 {
			t.Fatal(w.Code, err)
		}
		if u.Query().Get("error") != tc.want || (u.Query().Get("code") != "") != (tc.want == "") {
			t.Fatal(tc, u.Query())
		}
	}
}
