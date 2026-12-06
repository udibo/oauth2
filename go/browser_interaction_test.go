package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestBrowserAuthorizationInteractions(t *testing.T) {
	store, sub, clock := memoryFixture(t)
	scope := func(raw string) oauth2.Scope {
		s, e := oauth2.ParseScope(raw)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	const redirect = "https://preview-one.example.org/cb"
	for _, tc := range []struct {
		name, prompt, login, consent string
		wantStatus                   int
		wantErr, wantScope           string
		wantConsent                  bool
	}{
		{"login page", "", "page", "", 202, "", "", false},
		{"silent login", "none", "page", "", 302, "login_required", "", false},
		{"no user", "", "deny", "", 302, "access_denied", "", false},
		{"old session", "login", "prior", "", 302, "login_required", "", false},
		{"consent page", "", "user", "page", 202, "", "", true},
		{"silent consent", "none", "user", "page", 302, "consent_required", "", true},
		{"force reconsent", "consent", "prior", "deny", 302, "access_denied", "", true},
		{"narrow", "", "user", "narrow", 302, "", "read", true},
		{"explicit empty", "", "user", "empty", 302, "", "", true},
		{"expanded", "", "user", "expand", 302, "server_error", "", true},
		{"prior", "none", "prior", "", 302, "", "read write", false},
		{"missing consent", "", "user", "", 302, "consent_required", "", false},
		{"force without handler", "consent", "prior", "", 302, "consent_required", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			interactions, consents := 0, 0
			page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				interactions++
				http.SetCookie(w, &http.Cookie{Name: "interaction", Value: "continue", Secure: true, HttpOnly: true})
				w.WriteHeader(202)
			})
			grant := &oauth2.AuthorizationCodeGrant{}
			grant.Authenticate = func(_ context.Context, _ *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
				if p.RedirectURI != redirect || p.Scope.String() != "read write" {
					t.Fatal(p)
				}
				if len(p.Prompt) > 0 {
					p.Prompt[0] = "login"
				}
				p.ACRValues[0] = "changed"
				switch tc.login {
				case "page":
					return oauth2.AuthenticationResult{Interaction: page}, nil
				case "deny":
					return oauth2.AuthenticationResult{}, nil
				case "prior":
					return oauth2.AuthenticationResult{User: sub.User, AuthorizedScope: scope("read write")}, nil
				default:
					return oauth2.AuthenticationResult{User: sub.User}, nil
				}
			}
			if tc.consent != "" {
				grant.Consent = func(_ context.Context, _ *http.Request, p oauth2.AuthorizationPrompt, u oauth2.User, accepted oauth2.Scope) (oauth2.ConsentResult, error) {
					consents++
					if p.RedirectURI != redirect || p.ACRValues[0] != "first" || accepted.String() != "read write" || u.UserID() != sub.User.UserID() {
						t.Fatal(p, u, accepted)
					}
					switch tc.consent {
					case "deny":
						return oauth2.ConsentResult{}, nil
					case "page":
						return oauth2.ConsentResult{Interaction: page}, nil
					case "empty":
						return oauth2.ConsentResult{Approved: true, Scope: scope("")}, nil
					case "expand":
						return oauth2.ConsentResult{Approved: true, Scope: scope("admin")}, nil
					default:
						return oauth2.ConsentResult{Approved: true, Scope: scope("read")}, nil
					}
				}
			}
			server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, Clients: &browserClients{}, Clock: clock}, AuthorizationCode: grant, IsPublicSuffix: oauth2.IsPublicSuffix})
			if err != nil {
				t.Fatal(err)
			}
			q := url.Values{"client_id": {"app"}, "redirect_uri": {redirect}, "state": {"bound"}, "response_type": {"code"}, "code_challenge": {oauth2.S256Challenge(oauth2.NewVerifier())}, "scope": {"read write"}, "prompt": {tc.prompt}, "acr_values": {"first"}}
			r := httptest.NewRequest("POST", "/authorize", strings.NewReader(q.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			server.ServeHTTP(w, r)
			if w.Code != tc.wantStatus || (consents == 1) != tc.wantConsent || (interactions == 1) != (tc.wantStatus == 202) || (w.Header().Get("Set-Cookie") != "") != (interactions == 1) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Code, consents, interactions, w.Header())
			}
			if interactions > 0 {
				if w.Header().Get("Location") != "" {
					t.Fatal(w.Header())
				}
				return
			}
			location, e := url.Parse(w.Header().Get("Location"))
			if e != nil {
				t.Fatal(e)
			}
			result := location.Query()
			if location.Host != "preview-one.example.org" || result.Get("error") != tc.wantErr || result.Get("state") != "bound" || (result.Get("code") == "") != (tc.wantErr != "") {
				t.Fatal(result)
			}
			if tc.wantErr == "" {
				code, e := store.GetAuthorizationCode(t.Context(), result.Get("code"))
				if e != nil || code == nil || !code.Scope.Present() || code.Scope.String() != tc.wantScope {
					t.Fatal(code, e)
				}
			}
		})
	}
}
