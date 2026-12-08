package tenant

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/udibo/oauth2/go"
)

// OrganizationRole is a custom organization role and its permissions.
type OrganizationRole struct {
	ID, Slug, Name string
	Permissions    []string
}
type storedGrant struct {
	Grant
	id string
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func builtIn(role string) bool { return role == "owner" || role == "admin" || role == "member" }

var nonSlug = regexp.MustCompile("[^a-z0-9]+")

func resourceRoleSlug(permissions []string) string {
	var names []string
	for _, p := range permissions {
		if v := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(p), "-"), "-"); v != "" {
			names = append(names, v)
		}
	}
	return cmp.Or(strings.Join(names, "-"), "grant")
}

// DefineOrganizationRole adds a custom role and returns its ID.
func (t *Tenant) DefineOrganizationRole(r OrganizationRole) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r.Slug == "" || builtIn(r.Slug) {
		return "", errors.New("invalid organization role slug")
	}
	id := t.roleIDs[r.Slug]
	if id != "" && r.ID != "" && id != r.ID {
		return "", errors.New("role ID changed")
	}
	if r.ID == "" {
		r.ID = id
	}
	if r.ID == "" {
		r.ID = newID()
	}
	for k, i := range t.roleIDs {
		if k != r.Slug && i == r.ID {
			return "", errors.New("duplicate role ID")
		}
	}
	for _, p := range r.Permissions {
		if p == "" || t.removed[p] {
			return "", errors.New("unregistered permission")
		}
	}
	r.Name = cmp.Or(r.Name, r.Slug)
	r.Permissions = slices.Clone(r.Permissions)
	t.roles[r.Slug] = r
	t.roleIDs[r.Slug] = r.ID
	return r.ID, nil
}

func (t *Tenant) resourceGrants(w http.ResponseWriter, r *http.Request, tok *oauth2.Token) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if tok.User != nil {
		problem(w, 403, "Resource grants require a machine credential.", map[string]any{"reason": "user_token"})
		return
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	c := t.clients[tok.Client.ClientID()]
	if !tok.Scope.Has("identity:organizations:read") || !slices.Contains(c.MachinePermissions, "resource_grants.read") {
		problem(w, 404, "Not found", nil)
		return
	}
	q := r.URL.Query()
	typ, id := q.Get("type"), q.Get("id")
	if len(q["type"]) != 1 || len(q["id"]) != 1 || typ == "" || len(typ) > 64 || id == "" || len(id) > 255 || strings.IndexFunc(id, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		problem(w, 400, "invalid resource", map[string]any{"fieldErrors": map[string]string{"resource": "Pass the resource as type and id query parameters."}})
		return
	}
	if !t.types[typ] {
		problem(w, 400, "unregistered resource type", map[string]any{"fieldErrors": map[string]string{"type": "Unregistered resource type."}})
		return
	}
	target := oauth2.CheckResource{Type: typ, ID: id}
	rows := []map[string]any{}
	for _, g := range t.grants {
		if g.Resource != target {
			continue
		}
		name := ""
		if g.Subject.Type == "user" {
			u := t.users[g.Subject.ID]
			name = cmp.Or(u.Name, u.Username)
		} else {
			name = t.orgs[g.Subject.ID].Name
		}
		row := map[string]any{"id": g.id, "subjectType": g.Subject.Type, "subjectId": g.Subject.ID, "subjectRole": nil, "subjectName": name, "subjectActive": name != "", "roleId": nil, "builtInRole": nil, "roleSlug": g.Role, "roleName": cmp.Or(t.roles[g.Role].Name, g.Role)}
		if builtIn(g.Role) {
			row["builtInRole"] = g.Role
		} else {
			row["roleId"] = t.roleIDs[g.Role]
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b map[string]any) int { return strings.Compare(a["roleName"].(string), b["roleName"].(string)) })
	jsonReply(w, 200, map[string]any{"resource": target, "grants": rows})
}
