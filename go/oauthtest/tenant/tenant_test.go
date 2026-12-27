package tenant_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func TestTenantResources(t *testing.T) {
	ctx := t.Context()
	const issuer = "https://tenant.example"
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	f, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(f.AddUser(ctx, tenant.User{ID: "user", Username: "ada", Permissions: []string{"global"}}))
	if err := f.AddUser(ctx, tenant.User{ID: "other", Username: "ada"}); err == nil {
		t.Fatal("duplicate username")
	}
	must(f.AddOrganization(tenant.Organization{ID: "org", Slug: "engineering"}))
	must(f.AddMember("org", "user", tenant.Membership{Permissions: []string{"org.read"}}))
	must(f.AddClient(ctx, tenant.Client{ID: "app", AccessTokenFormat: "jwt", Audience: "https://api.example"}))
	must(f.RegisterResourceType("project"))
	project := oauth2.CheckResource{Type: "project", ID: "42"}
	must(f.Grant(tenant.Grant{Resource: project, Subject: tenant.Subject{Type: "organization", ID: "org"}, Permissions: []string{"project.read"}}))
	access, err := f.IssueAccessToken(ctx, tenant.TokenRequest{ClientID: "app", UserID: "user"})
	must(err)
	if strings.Count(access, ".") != 2 {
		t.Fatal("expected JWT")
	}
	native := f.HTTPClient()
	send := func(method, path, token, body string) (int, map[string]json.RawMessage) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, issuer+path, strings.NewReader(body))
		must(err)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := native.Do(r)
		must(err)
		defer resp.Body.Close()
		doc := map[string]json.RawMessage{}
		if resp.StatusCode != http.StatusMethodNotAllowed {
			must(json.NewDecoder(resp.Body).Decode(&doc))
		}
		return resp.StatusCode, doc
	}
	check := func(want bool) {
		t.Helper()
		o := oauth2.PermissionCheck{Endpoint: issuer + "/api/check", AccessToken: oauth2.MustSecret(access), Permissions: []string{"global", "project.read", "org.read"}, Resource: &project, HTTPClient: native}
		result, err := oauth2.CheckPermissions(ctx, o)
		must(err)
		if result.Subject != "user" || !result.Results["global"] || result.Results["project.read"] != want || result.Results["org.read"] {
			t.Fatal(result)
		}
	}
	check(true)
	status, doc := send("GET", "/api/memberships", access, "")
	if status != 200 || !strings.Contains(string(doc["memberships"]), "engineering") {
		t.Fatal(status, doc)
	}
	status, doc = send("GET", "/api/oauth2/userinfo", access, "")
	if status != 200 || string(doc["org_id"]) != `"org"` || string(doc["sub"]) != `"user"` {
		t.Fatal(status, doc)
	}
	status, doc = send("POST", "/api/check/batch", access, `{"permissions":"project.read","resource":{"type":"project","ids":["42","other"]}}`)
	if status != 200 || string(doc["results"]) != `{"42":{"project.read":true},"other":{"project.read":false}}` {
		t.Fatal(status, doc)
	}
	for _, body := range []string{`{"permissions":null}`, `{"permissions":"a","permissions":"b"}`, `{"permissions":"a","resource":null}`} {
		if status, _ := send("POST", "/api/check", access, body); status != 400 {
			t.Fatal(status, body)
		}
	}
	for _, p := range []string{"/api/check", "/api/memberships", "/api/resource-grants"} {
		if status, _ := send("GET", p, "", ""); status != 401 {
			t.Fatal(status, p)
		}
	}
	f.RemoveMember("org", "user")
	check(false)
	status, doc = send("GET", "/api/oauth2/userinfo", access, "")
	if status != 200 || doc["org_id"] != nil {
		t.Fatal(status, doc)
	}
	reader := "identity:organizations:read"
	machine := func(id string, permissions []string) *oauth2.ClientToken {
		t.Helper()
		must(f.AddClient(ctx, tenant.Client{ID: id, Secret: "secret", Grants: []oauth2.GrantType{oauth2.ClientCredentialsGrantType}, Scopes: []string{reader}, MachinePermissions: permissions}))
		c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer, ClientID: id, ClientSecret: oauth2.MustSecret("secret"), Clock: clock, HTTPClient: native})
		must(err)
		requested, err := oauth2.NewScope(reader)
		must(err)
		token, err := c.ClientCredentialsToken(ctx, requested)
		must(err)
		if token.RefreshToken.Expose() != "" {
			t.Fatal("machine refresh credential")
		}
		return token
	}
	unauth := machine("unassigned", nil)
	assigned := machine("reader", []string{"resource_grants.read"})
	q := url.Values{"type": {"project"}, "id": {"42"}}
	status, doc = send("GET", "/api/resource-grants?"+q.Encode(), assigned.AccessToken.Expose(), "")
	if status != 200 || !strings.Contains(string(doc["grants"]), `"roleSlug":"project-read"`) {
		t.Fatal(status, doc)
	}
	if status, _ := send("GET", "/api/resource-grants?"+q.Encode(), unauth.AccessToken.Expose(), ""); status != 404 {
		t.Fatal(status)
	}
	if status, _ := send("GET", "/api/resource-grants?"+q.Encode(), access, ""); status != 403 {
		t.Fatal(status)
	}
	if status, _ := send("GET", "/api/memberships", assigned.AccessToken.Expose(), ""); status != 403 {
		t.Fatal(status)
	}
	f.DeregisterPermission("global")
	status, doc = send("POST", "/api/check", access, `{"permissions":"global"}`)
	if status != 200 || string(doc["results"]) != `{"global":false}` {
		t.Fatal(status, doc)
	}
	if _, err := f.IssueAccessToken(ctx, tenant.TokenRequest{UserID: "user", ClientID: "app", OrganizationID: "org"}); err == nil {
		t.Fatal("issued into removed membership")
	}
	now = now.Add(24 * time.Hour)
	if status, _ := send("GET", "/api/memberships", access, ""); status != 401 {
		t.Fatal(status)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = f.IssueAccessToken(canceled, tenant.TokenRequest{UserID: "user", ClientID: "app"})
	if err == nil {
		t.Fatal("ignored cancellation")
	}
	r, _ := http.NewRequest("GET", "https://another.example/", nil)
	if _, err := native.Do(r); err == nil {
		t.Fatal("left test issuer")
	}
}
