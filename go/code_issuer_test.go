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

func TestAuthorizationCodeIssuance(t *testing.T) {
	store, sub, now := memoryFixture(t)
	for _, lifetime := range []time.Duration{0, 90 * time.Second} {
		issue, err := oauth2.NewAuthorizationCodeIssuer(now, lifetime)
		if err != nil {
			t.Fatal(err)
		}
		code, end, err := issue(t.Context(), sub)
		if lifetime == 0 {
			lifetime = 10 * time.Minute
		}
		another, _, _ := issue(t.Context(), sub)
		if err != nil || code == "" || another == code || !end.Equal(now().Add(lifetime)) {
			t.Fatal("unexpected default code or deadline")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if value, _, err := issue(ctx, sub); err == nil || value != "" {
			t.Fatal("issued on canceled context")
		}
	}
	if _, err := oauth2.NewAuthorizationCodeIssuer(nil, time.Hour); err == nil {
		t.Fatal("missing clock")
	}
	if _, err := oauth2.NewAuthorizationCodeIssuer(now, -time.Second); err == nil {
		t.Fatal("negative lifetime")
	}
	for _, valid := range []bool{true, false} {
		end := now()
		value := "expired"
		if valid {
			end = end.Add(time.Minute)
			value = "injected"
		}
		grant := &oauth2.AuthorizationCodeGrant{Approve: func(_ context.Context, _ *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: sub.User, Scope: p.Scope}, nil
		}, IssueCode: func(_ context.Context, actual oauth2.GrantSubject) (string, time.Time, error) {
			if actual.User.UserID() != sub.User.UserID() {
				t.Fatal("missing approved user")
			}
			return value, end, nil
		}}
		server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, Clients: &browserClients{}, Clock: now}, AuthorizationCode: grant, IsPublicSuffix: oauth2.IsPublicSuffix})
		if err != nil {
			t.Fatal(err)
		}
		params := url.Values{"state": {"test-state"}, "response_type": {"code"}, "client_id": {"app"}, "redirect_uri": {"https://preview-one.example.org/cb"}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256Challenge(oauth2.NewVerifier())}}
		r := httptest.NewRequest("GET", "/authorize?"+params.Encode(), nil)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		got, err := store.GetAuthorizationCode(t.Context(), value)
		if err != nil || valid != (got != nil) || got != nil && !got.ExpiresAt.Equal(end) {
			t.Fatal(valid, w.Code, w.Header().Get("Location"), w.Body.String(), err)
		}
	}
}
