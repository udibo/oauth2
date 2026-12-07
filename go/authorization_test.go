package oauth2_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestAuthorizationFromVerifiedClaims(t *testing.T) {
	var claims map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"roles":["staff",null,2,"staff"],"permissions":["edit"],"org_id":"acme-id","org_slug":"other-id","org_roles":["admin"]}`), &claims); err != nil {
		t.Fatal(err)
	}
	a := oauth2.AuthorizationFromClaims(claims, testScope(t, "read write"))
	if !a.HasScope(testScope(t, "read")) || !a.HasRole("staff") || a.HasRole("admin") || !a.HasOrgRole("admin") || !a.Can("edit") || len(a.Roles) != 1 {
		t.Fatal(a)
	}
	if !a.InOrganization(oauth2.OrganizationSlug("other-id")) || a.InOrganization(oauth2.OrganizationID("other-id")) {
		t.Fatal("organization namespaces mixed")
	}
	req := oauth2.OrganizationID("different")
	c := oauth2.RequireConditions{Organization: &req, Roles: []string{"editor"}, OrgRoles: []string{"moderator"}, Permissions: []string{"delete"}}
	for _, kind := range []string{"organization", "role", "orgRole", "permission"} {
		f := a.Unmet(c)
		if f == nil || f.Kind != kind {
			t.Fatal("wrong first failure", f)
		}
		switch kind {
		case "organization":
			c.Organization = nil
		case "role":
			c.Roles = nil
		case "orgRole":
			c.OrgRoles = nil
		case "permission":
			c.Permissions = nil
		}
	}
	if a.Unmet(c) != nil {
		t.Fatal("unexpected condition")
	}
	for _, raw := range []string{`{"org_slug":"orphan","org_roles":["admin"],"permissions":"edit"}`, `{"org_id":null,"org_roles":["admin"]}`, `{"org_id":123}`} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &fields); err != nil {
			t.Fatal(err)
		}
		got := oauth2.AuthorizationFromClaims(fields, oauth2.Scope{})
		if got.Organization != nil || got.Can("edit") || got.HasOrgRole("admin") || got.HasScope(oauth2.Scope{}) {
			t.Fatal("malformed claims granted access")
		}
	}
}

func TestResourceAuthorizationMiddleware(t *testing.T) {
	store, sub, now := memoryFixture(t)
	claims := map[string]json.RawMessage{"permissions": json.RawMessage(`["read"]`)}
	for key, scope := range map[string]oauth2.Scope{"empty": {}, "reader": testScope(t, "records")} {
		sub.Scope = scope
		if err := store.Save(t.Context(), oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret(key), Claims: claims}); err != nil {
			t.Fatal(err)
		}
	}
	permissions := []string{"write"}
	calls := 0
	c := oauth2.RequireConditions{Scope: oauth2.ScopeRequirement{Required: testScope(t, "records"), Satisfies: func(oauth2.Scope, oauth2.Scope) bool { calls++; return true }}, Permissions: permissions}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a, ok := oauth2.RequestAuthorization(r.Context()); !ok || !a.Can("read") {
			t.Error("missing request claims")
		}
		w.WriteHeader(204)
	})
	h, err := c.BearerHandler(store, now, next)
	if err != nil {
		t.Fatal(err)
	}
	permissions[0] = "read"
	allowed, err := c.BearerHandler(store, now, next)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		h         http.Handler
		token     string
		status    int
		code      string
		challenge bool
	}{
		{h, "empty", 403, "insufficient_scope", true}, {h, "reader", 403, "insufficient_permissions", false}, {allowed, "reader", 204, "", false}, {allowed, "missing", 401, "invalid_token", true},
	} {
		r := httptest.NewRequest("GET", "https://resource.example/", nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		tc.h.ServeHTTP(w, r)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) || (w.Header().Get("WWW-Authenticate") != "") != tc.challenge {
			t.Fatal(tc, w.Code, w.Header(), w.Body)
		}
	}
	if calls != 2 {
		t.Fatal("scope callback ran on an absent scope or unauthenticated token", calls)
	}
	c.Permissions = []string{""}
	if _, err := c.BearerHandler(store, now, next); err == nil {
		t.Fatal("invalid policy accepted")
	}
}
