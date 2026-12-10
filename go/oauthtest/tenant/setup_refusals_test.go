package tenant_test

import (
	"context"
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
