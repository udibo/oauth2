package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestOrganizationRequirementsNameWhatIsMissing(t *testing.T) {
	store, sub, now := memoryFixture(t)
	for token, claims := range map[string]string{
		"member":   `{"org_id":"acme-id","org_slug":"acme","org_roles":["viewer"]}`,
		"personal": `{}`,
	} {
		var c map[string]json.RawMessage
		if err := json.Unmarshal([]byte(claims), &c); err != nil {
			t.Fatal(err)
		}
		if err := store.Save(t.Context(), oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret(token), Claims: c}); err != nil {
			t.Fatal(err)
		}
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	anyOrg, slug, id := oauth2.AnyOrganization(), oauth2.OrganizationSlug("other"), oauth2.OrganizationID("acme-id")
	for _, tc := range []struct {
		conditions oauth2.RequireConditions
		token      string
		status     int
		message    string
	}{
		{oauth2.RequireConditions{Organization: &anyOrg}, "member", 204, ""},
		{oauth2.RequireConditions{Organization: &id}, "member", 204, ""},
		{oauth2.RequireConditions{Organization: &anyOrg}, "personal", 403, "requires organization: an active organization"},
		{oauth2.RequireConditions{Organization: &slug}, "member", 403, "requires organization: slug other"},
		{oauth2.RequireConditions{Organization: &id}, "personal", 403, "requires organization: acme-id"},
		{oauth2.RequireConditions{OrgRoles: []string{"admin"}}, "member", 403, "requires organization role: admin"},
		{oauth2.RequireConditions{Roles: []string{"staff"}}, "member", 403, "requires role: staff"},
	} {
		h, err := tc.conditions.BearerHandler(store, now, next)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "https://resource.example/", nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.message) {
			t.Fatal(tc.message, w.Code, w.Body.String())
		}
	}

	var zero oauth2.OrganizationRequirement
	if _, err := (oauth2.RequireConditions{Organization: &zero}).BearerHandler(store, now, next); err == nil {
		t.Fatal("zero organization requirement accepted")
	}
	if _, err := (oauth2.RequireConditions{Organization: &zero}).DPoPHandler(store, now, next, "https://resource.example", nil); err == nil {
		t.Fatal("zero organization requirement accepted for DPoP")
	}
	member := oauth2.Authorization{Organization: &oauth2.OrganizationContext{ID: "acme-id"}}
	if member.InOrganization(zero) || member.InOrganization(oauth2.OrganizationSlug("acme")) || !member.InOrganization(anyOrg) {
		t.Fatal("organization without a slug matched a slug, or a zero requirement matched")
	}
	if (oauth2.Authorization{}).InOrganization(anyOrg) {
		t.Fatal("token without an organization matched any organization")
	}
	if _, ok := oauth2.RequestAuthorization(context.Background()); ok {
		t.Fatal("authorization read from a request without a token")
	}
}
