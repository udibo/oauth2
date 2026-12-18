package docs_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func Example_verifyJWTAccessTokens() {
	const issuer = "https://issuer.example"
	const audience = "https://reports.example"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	provider, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(provider.AddUser(ctx, tenant.User{ID: "42", Username: "ada"}))
	must(provider.AddClient(ctx, tenant.Client{ID: "web", AccessTokenFormat: "jwt", Audience: audience}))
	must(provider.AddClient(ctx, tenant.Client{ID: "other", AccessTokenFormat: "jwt", Audience: "https://billing.example"}))

	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer, Audience: audience, Algorithms: []string{"ES256"},
		HTTPClient: provider.HTTPClient(), Clock: time.Now,
		Lookup: oauth2.ModelLookup{
			Client: func(_ context.Context, id string) (oauth2.Client, error) {
				return serviceClient(id), nil
			},
			User: func(_ context.Context, id string) (oauth2.User, error) {
				return tenant.User{ID: id}, nil
			},
		},
	})
	must(err)
	required, err := oauth2.NewScope("reports:read")
	must(err)
	reports, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: audience, Tokens: reader},
		Clock:    time.Now, Scope: oauth2.ScopeRequirement{Required: required},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth2.RequestToken(r.Context())
		fmt.Fprint(w, token.Client.ClientID())
	}))
	must(err)
	read := func(client, scope, challenge string) {
		granted, err := oauth2.NewScope(scope)
		must(err)
		access, err := provider.IssueAccessToken(ctx, tenant.TokenRequest{
			ClientID: client, UserID: "42", Scope: granted,
		})
		must(err)
		req := httptest.NewRequest(http.MethodGet, audience+"/reports", nil)
		req.Header.Set("Authorization", "Bearer "+access)
		result := httptest.NewRecorder()
		reports.ServeHTTP(result, req)
		if challenge != "" {
			if !strings.Contains(result.Header().Get("WWW-Authenticate"), challenge) {
				panic("missing bearer challenge")
			}
			fmt.Println(result.Code, challenge)
			return
		}
		fmt.Println(result.Code, result.Body.String())
	}
	read("other", "reports:read", "invalid_token")
	read("web", "reports:export", "insufficient_scope")
	read("web", "reports:read", "")
	// Output:
	// 401 invalid_token
	// 403 insufficient_scope
	// 200 web
}
