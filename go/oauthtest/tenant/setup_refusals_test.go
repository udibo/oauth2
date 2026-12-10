package tenant_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func TestNewRefusesUnusableOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	for name, o := range map[string]tenant.Options{
		"no clock":   {Issuer: "https://tenant.example"},
		"http":       {Issuer: "http://tenant.example", Clock: clock},
		"path":       {Issuer: "https://tenant.example/t", Clock: clock},
		"userinfo":   {Issuer: "https://u@tenant.example", Clock: clock},
		"no host":    {Issuer: "https://", Clock: clock},
		"unparsable": {Issuer: "https://tenant.example:bad", Clock: clock},
	} {
		if _, err := tenant.New(t.Context(), o); err == nil {
			t.Error(name)
		}
	}
}

func TestTenantSetupRefusesInvalidRecords(t *testing.T) {
	ctx := context.Background()
	f, err := tenant.New(ctx, tenant.Options{Issuer: "https://tenant.example", Clock: func() time.Time { return time.Unix(1_800_000_000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if f.Issuer() != "https://tenant.example" {
		t.Fatal(f.Issuer())
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(f.AddUser(ctx, tenant.User{ID: "u1", Username: "ada"}))
	must(f.AddClient(ctx, tenant.Client{ID: "web", RedirectURIs: []string{"https://app.example/cb"}}))
	must(f.AddOrganization(tenant.Organization{ID: "o1", Slug: "acme"}))
	must(f.RegisterResourceType("doc"))
	for name, err := range map[string]error{
		"user without ID":           f.AddUser(ctx, tenant.User{Username: "x"}),
		"user without username":     f.AddUser(ctx, tenant.User{ID: "u9"}),
		"machine without scopes":    f.AddClient(ctx, tenant.Client{ID: "m1", Grants: []oauth2.GrantType{oauth2.ClientCredentialsGrantType}}),
		"unknown token format":      f.AddClient(ctx, tenant.Client{ID: "c2", AccessTokenFormat: "paseto"}),
		"unknown machine scope":     f.AddClient(ctx, tenant.Client{ID: "m2", Grants: []oauth2.GrantType{oauth2.ClientCredentialsGrantType}, Scopes: []string{"admin"}}),
		"organization without ID":   f.AddOrganization(tenant.Organization{Slug: "s"}),
		"duplicate organization":    f.AddOrganization(tenant.Organization{ID: "o1", Slug: "other"}),
		"duplicate slug":            f.AddOrganization(tenant.Organization{ID: "o2", Slug: "acme"}),
		"member of unknown org":     f.AddMember("nope", "u1", tenant.Membership{}),
		"unknown member":            f.AddMember("o1", "nobody", tenant.Membership{}),
		"empty resource type":       f.RegisterResourceType(""),
		"unregistered type":         f.Grant(tenant.Grant{Resource: oauth2.CheckResource{Type: "sheet", ID: "1"}, Subject: tenant.Subject{Type: "user", ID: "u1"}, Permissions: []string{"read"}}),
		"grant without permissions": f.Grant(tenant.Grant{Resource: oauth2.CheckResource{Type: "doc", ID: "1"}, Subject: tenant.Subject{Type: "user", ID: "u1"}}),
		"grant to unknown user":     f.Grant(tenant.Grant{Resource: oauth2.CheckResource{Type: "doc", ID: "1"}, Subject: tenant.Subject{Type: "user", ID: "nobody"}, Permissions: []string{"read"}}),
		"grant to unknown org":      f.Grant(tenant.Grant{Resource: oauth2.CheckResource{Type: "doc", ID: "1"}, Subject: tenant.Subject{Type: "organization", ID: "nope"}, Permissions: []string{"read"}}),
		"unknown subject type":      f.Grant(tenant.Grant{Resource: oauth2.CheckResource{Type: "doc", ID: "1"}, Subject: tenant.Subject{Type: "team", ID: "t"}, Permissions: []string{"read"}}),
		"empty permission":          f.Grant(tenant.Grant{Resource: oauth2.CheckResource{Type: "doc", ID: "1"}, Subject: tenant.Subject{Type: "user", ID: "u1"}, Permissions: []string{""}}),
	} {
		if err == nil {
			t.Error(name)
		}
	}
	f.DeregisterPermission("write")
	if err := f.Grant(tenant.Grant{Resource: oauth2.CheckResource{Type: "doc", ID: "1"}, Subject: tenant.Subject{Type: "user", ID: "u1"}, Permissions: []string{"write"}}); err == nil {
		t.Error("granted a deregistered permission")
	}
	for name, r := range map[string]tenant.TokenRequest{
		"unknown user":   {UserID: "nobody", ClientID: "web"},
		"unknown client": {UserID: "u1", ClientID: "nope"},
		"not a member":   {UserID: "u1", ClientID: "web", OrganizationID: "o1"},
	} {
		if token, err := f.IssueAccessToken(ctx, r); err == nil {
			t.Error(name, token)
		}
	}
	if token, err := f.IssueAccessToken(ctx, tenant.TokenRequest{UserID: "u1", ClientID: "web"}); err != nil || token == "" {
		t.Fatal(token, err)
	}
}

func TestTenantFixtureRefusesInconsistentLinksSignInsAndRoles(t *testing.T) {
	ctx := context.Background()
	f, err := tenant.New(ctx, tenant.Options{Issuer: "https://tenant.example", Clock: func() time.Time { return time.Unix(1_800_000_000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.AddUser(ctx, tenant.User{ID: "u1", Username: "ada"}); err != nil {
		t.Fatal(err)
	}
	if err := f.AddOrganization(tenant.Organization{ID: "o1", Slug: "acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.LinkAccount("u1", tenant.LinkedAccount{ID: "l1", Provider: "github"}); err != nil {
		t.Fatal(err)
	}
	role, err := f.DefineOrganizationRole(tenant.OrganizationRole{Slug: "editor", Name: "Editor", Permissions: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	f.DeregisterPermission("gone")
	refusals := map[string]error{
		"link for an unknown user": func() error { _, err := f.LinkAccount("nobody", tenant.LinkedAccount{Provider: "github"}); return err }(),
		"link without a provider":  func() error { _, err := f.LinkAccount("u1", tenant.LinkedAccount{}); return err }(),
		"duplicate link": func() error {
			_, err := f.LinkAccount("u1", tenant.LinkedAccount{ID: "l1", Provider: "github"})
			return err
		}(),
		"sign in as an unknown user": f.SignInAs("nobody", tenant.SignIn{}),
		"sign in to a foreign org":   f.SignInAs("u1", tenant.SignIn{OrganizationID: "o1"}),
		"role without a slug":        func() error { _, err := f.DefineOrganizationRole(tenant.OrganizationRole{Name: "x"}); return err }(),
		"built-in role slug":         func() error { _, err := f.DefineOrganizationRole(tenant.OrganizationRole{Slug: "owner"}); return err }(),
		"role ID changed": func() error {
			_, err := f.DefineOrganizationRole(tenant.OrganizationRole{ID: "other", Slug: "editor"})
			return err
		}(),
		"role ID reused": func() error {
			_, err := f.DefineOrganizationRole(tenant.OrganizationRole{ID: role, Slug: "viewer"})
			return err
		}(),
		"role with empty permission": func() error {
			_, err := f.DefineOrganizationRole(tenant.OrganizationRole{Slug: "a", Permissions: []string{""}})
			return err
		}(),
		"role with removed permission": func() error {
			_, err := f.DefineOrganizationRole(tenant.OrganizationRole{Slug: "b", Permissions: []string{"gone"}})
			return err
		}(),
	}
	for name, err := range refusals {
		if err == nil {
			t.Error(name)
		}
	}
	if err := f.SignInAs("", tenant.SignIn{}); err != nil {
		t.Error("clearing the selection", err)
	}
}

func TestTenantResourceAPIRefusesWrongMethodsAndUnregisteredTypes(t *testing.T) {
	ctx := context.Background()
	f, err := tenant.New(ctx, tenant.Options{Issuer: "https://tenant.example", Clock: func() time.Time { return time.Unix(1_800_000_000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.AddUser(ctx, tenant.User{ID: "u1", Username: "ada"}); err != nil {
		t.Fatal(err)
	}
	if err := f.AddClient(ctx, tenant.Client{ID: "web", RedirectURIs: []string{"https://app.example/cb"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.RegisterResourceType("doc"); err != nil {
		t.Fatal(err)
	}
	token, err := f.IssueAccessToken(ctx, tenant.TokenRequest{UserID: "u1", ClientID: "web"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) int {
		r := httptest.NewRequest(method, "https://tenant.example"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		return w.Code
	}
	for name, tc := range map[string]struct {
		method, path, body string
		want               int
	}{
		"memberships by POST":            {"POST", "/api/memberships", "", 405},
		"check by GET":                   {"GET", "/api/check", "", 405},
		"resource grants by POST":        {"POST", "/api/resource-grants?type=doc&id=1", "", 405},
		"batch check of an unknown type": {"POST", "/api/check/batch", `{"permissions":["read"],"resource":{"type":"sheet","ids":["1"]}}`, 400},
	} {
		if got := call(tc.method, tc.path, tc.body); got != tc.want {
			t.Error(name, got)
		}
	}
}
