package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
)

// OrganizationContext describes claims for one active organization.
type OrganizationContext struct {
	ID    string
	Slug  *string
	Roles []string
}
type Authorization struct {
	Scope              Scope
	Roles, Permissions []string
	Organization       *OrganizationContext
}

// AuthorizationFromClaims reads authorization data from verified claims.
// Scope is the token's separately parsed scope. An organization requires a
// string org_id; an org_slug or org_roles alone cannot establish one.
func AuthorizationFromClaims(claims map[string]json.RawMessage, scope Scope) Authorization {
	a := Authorization{Scope: scope, Roles: claimStrings(claims["roles"]), Permissions: claimStrings(claims["permissions"])}
	var id *string
	if json.Unmarshal(claims["org_id"], &id) == nil && id != nil {
		var slug *string
		if json.Unmarshal(claims["org_slug"], &slug) != nil {
			slug = nil
		}
		a.Organization = &OrganizationContext{ID: *id, Slug: slug, Roles: claimStrings(claims["org_roles"])}
	}
	return a
}

func claimStrings(raw json.RawMessage) []string {
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return nil
	}
	seen := make(map[string]bool, len(entries))
	var result []string
	for _, entry := range entries {
		var v *string
		if json.Unmarshal(entry, &v) == nil && v != nil && !seen[*v] {
			result = append(result, *v)
			seen[*v] = true
		}
	}
	return result
}

// RequestAuthorization is available after bearer or DPoP authentication.
func RequestAuthorization(ctx context.Context) (Authorization, bool) {
	t, ok := RequestToken(ctx)
	if !ok {
		return Authorization{}, false
	}
	return AuthorizationFromClaims(t.Claims, t.Scope), true
}
func (a Authorization) HasScope(s Scope) bool      { return a.Scope.Present() && a.Scope.Contains(s) }
func (a Authorization) Can(permission string) bool { return slices.Contains(a.Permissions, permission) }
func (a Authorization) HasRole(role string) bool   { return slices.Contains(a.Roles, role) }
func (a Authorization) HasOrgRole(role string) bool {
	return a.Organization != nil && slices.Contains(a.Organization.Roles, role)
}

type OrganizationRequirement struct{ kind, value string }

func AnyOrganization() OrganizationRequirement { return OrganizationRequirement{kind: "any"} }
func OrganizationID(id string) OrganizationRequirement {
	return OrganizationRequirement{kind: "id", value: id}
}
func OrganizationSlug(slug string) OrganizationRequirement {
	return OrganizationRequirement{kind: "slug", value: slug}
}
func (a Authorization) InOrganization(match OrganizationRequirement) bool {
	if a.Organization == nil {
		return false
	}
	switch match.kind {
	case "any":
		return true
	case "id":
		return a.Organization.ID == match.value
	case "slug":
		return a.Organization.Slug != nil && *a.Organization.Slug == match.value
	default:
		return false
	}
}

type RequireConditions struct {
	Scope                        ScopeRequirement
	Organization                 *OrganizationRequirement
	Roles, OrgRoles, Permissions []string
}
type AuthorizationFailure struct{ Kind, Required string }

// Unmet returns the first missing non-scope condition. Scope is enforced by
// the resource handler before these application permission checks.
func (a Authorization) Unmet(c RequireConditions) *AuthorizationFailure {
	if org := c.Organization; org != nil && !a.InOrganization(*org) {
		name := org.value
		switch org.kind {
		case "any":
			name = "an active organization"
		case "slug":
			name = "slug " + name
		}
		return &AuthorizationFailure{"organization", name}
	}
	for _, role := range c.Roles {
		if !a.HasRole(role) {
			return &AuthorizationFailure{"role", role}
		}
	}
	for _, role := range c.OrgRoles {
		if !a.HasOrgRole(role) {
			return &AuthorizationFailure{"orgRole", role}
		}
	}
	for _, p := range c.Permissions {
		if !a.Can(p) {
			return &AuthorizationFailure{"permission", p}
		}
	}
	return nil
}

func (c RequireConditions) authorize(next http.Handler) (http.Handler, error) {
	if next == nil || slices.Contains(c.Roles, "") || slices.Contains(c.OrgRoles, "") || slices.Contains(c.Permissions, "") {
		return nil, errors.New("invalid resource authorization requirements")
	}
	if org := c.Organization; org != nil {
		if org.kind == "" {
			return nil, errors.New("uninitialized organization requirement")
		}
		c.Organization = copyPtr(org)
	}
	c.Roles = slices.Clone(c.Roles)
	c.OrgRoles = slices.Clone(c.OrgRoles)
	c.Permissions = slices.Clone(c.Permissions)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := RequestAuthorization(r.Context())
		if !ok {
			_ = oauthFailure("invalid_token").Write(w, OAuthFormat)
			return
		}
		if failure := a.Unmet(c); failure != nil {
			label := "requires " + failure.Kind
			if failure.Kind == "orgRole" {
				label = "requires organization role"
			}
			e, _ := NewError(ErrorOptions{Code: "insufficient_permissions", Message: label + ": " + failure.Required})
			_ = e.Write(w, OAuthFormat)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}
func (c RequireConditions) BearerHandler(reader TokenReader, clock Clock, next http.Handler) (http.Handler, error) {
	protected, err := c.authorize(next)
	if err != nil {
		return nil, err
	}
	return c.Scope.BearerHandler(reader, clock, protected), nil
}
func (c RequireConditions) DPoPHandler(reader TokenReader, clock Clock, next http.Handler, origin string, replay DPoPReplayStore) (http.Handler, error) {
	protected, err := c.authorize(next)
	if err != nil {
		return nil, err
	}
	return c.Scope.DPoPHandler(reader, clock, protected, origin, replay)
}
