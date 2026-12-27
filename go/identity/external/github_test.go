package external

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubProfile(t *testing.T) {
	for _, tc := range []struct {
		name, emails, want string
		status             int
		verified           bool
	}{
		{"primary before verified", `[{"email":"other","verified":true},{"email":"primary","primary":true,"verified":false}]`, "primary", 200, false},
		{"first verified", `[{"email":"first"},{"email":"verified","verified":true}]`, "verified", 200, true},
		{"first listed", `[null,{"email":"first","verified":"true"},{"email":"second"}]`, "first", 200, false},
		{"no email grant", "", "public", 403, false},
		{"email list not a list", `{"message":"Not Found"}`, "public", 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			p, err := NewGitHubProvider(GitHubOptions{ClientID: "client", ClientSecret: oauth2.MustSecret("secret"), Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				hits++
				data := ""
				status := 200
				if r.URL.Host == "api.github.com" && r.Header.Get("Authorization") != "Bearer token" {
					t.Fatal("wrong profile credential")
				}
				switch r.URL.String() {
				case "https://github.com/login/oauth/access_token":
					if r.Method != "POST" || !oauth2.ValidVerifier(r.PostFormValue("code_verifier")) {
						t.Fatal("exchange omitted PKCE")
					}
					data = `{"access_token":"token"}`
				case "https://api.github.com/user":
					data = `{"id":9007199254740993,"email":"public","name":"User","avatar_url":"https://example.org/avatar"}`
				case "https://api.github.com/user/emails":
					data, status = tc.emails, tc.status
				default:
					t.Fatal("unexpected request", r.URL)
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(data)), Header: make(http.Header)}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			in := ProfileInput{Code: oauth2.MustSecret("code"), RedirectURI: "https://app.example/cb", CodeVerifier: oauth2.MustSecret(oauth2.NewVerifier())}
			out, err := p.FetchProfile(t.Context(), in)
			if err != nil || hits != 3 || out.Subject != "9007199254740993" || out.Provider != "github" || out.Email != tc.want || out.EmailVerified != tc.verified {
				t.Fatal(out, hits, err)
			}
			if (out.Raw["emails"] != nil) != (tc.want != "public") {
				t.Fatal("wrong raw profile")
			}
		})
	}
}
