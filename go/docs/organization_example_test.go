package docs_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func publishReports(reader oauth2.TokenReader, next http.Handler) (http.Handler, error) {
	scope, err := oauth2.NewScope("reports:write")
	if err != nil {
		return nil, err
	}
	north := oauth2.OrganizationID("north")
	policy := oauth2.RequireConditions{
		Scope:        oauth2.ScopeRequirement{Required: scope},
		Organization: &north,
		OrgRoles:     []string{"editor"},
		Permissions:  []string{"reports:publish"},
	}
	return policy.BearerHandler(reader, time.Now, next)
}

func Example_organizationPolicy() {
	const issuer = "https://issuer.example"
	const api = "https://reports.example"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	provider, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(provider.AddUser(ctx, tenant.User{ID: "42", Username: "ada"}))
	must(provider.AddClient(ctx, tenant.Client{ID: "web", AccessTokenFormat: "jwt", Audience: api}))
	for _, id := range []string{"north", "south"} {
		must(provider.AddOrganization(tenant.Organization{ID: id, Slug: id}))
		must(provider.AddMember(id, "42", tenant.Membership{Roles: []string{"editor"}, Permissions: []string{"reports:publish"}}))
	}
	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer, Audience: api, Algorithms: []string{"ES256"},
		HTTPClient: provider.HTTPClient(), Clock: time.Now,
		Lookup: oauth2.ModelLookup{
			Client: func(_ context.Context, id string) (oauth2.Client, error) { return serviceClient(id), nil },
			User:   func(_ context.Context, id string) (oauth2.User, error) { return tenant.User{ID: id}, nil },
		},
	})
	must(err)
	writes := 0
	handler, err := publishReports(reader, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writes++
		w.WriteHeader(http.StatusNoContent)
	}))
	must(err)
	call := func(org, scope string) {
		granted, err := oauth2.NewScope(scope)
		must(err)
		raw, err := provider.IssueAccessToken(ctx, tenant.TokenRequest{
			ClientID: "web", UserID: "42", OrganizationID: org, Scope: granted,
		})
		must(err)
		access, err := oauth2.NewSecret(raw)
		must(err)
		req := httptest.NewRequest(http.MethodPost, api+"/north/reports", nil)
		req.Header.Set("Authorization", "Bearer "+access.Expose())
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code == http.StatusNoContent {
			fmt.Println(response.Code, "published", writes)
			return
		}
		var refusal struct {
			Code string `json:"error"`
		}
		must(json.NewDecoder(response.Body).Decode(&refusal))
		fmt.Println(response.Code, refusal.Code, writes)
	}
	call("north", "reports:read")
	call("south", "reports:write")
	must(provider.AddMember("north", "42", tenant.Membership{Roles: []string{"viewer"}, Permissions: []string{"reports:publish"}}))
	call("north", "reports:write")
	must(provider.AddMember("north", "42", tenant.Membership{Roles: []string{"editor"}}))
	call("north", "reports:write")
	must(provider.AddMember("north", "42", tenant.Membership{Roles: []string{"editor"}, Permissions: []string{"reports:publish"}}))
	call("north", "reports:write")
	// Output:
	// 403 insufficient_scope 0
	// 403 insufficient_permissions 0
	// 403 insufficient_permissions 0
	// 403 insufficient_permissions 0
	// 204 published 1
}
