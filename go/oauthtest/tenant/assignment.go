package tenant

import (
	"net/http"
	"slices"
	"strings"
)

func (t *Tenant) listRoles(w http.ResponseWriter, r *http.Request) {
	keys := r.URL.Query()["permission"]
	if len(keys) > 500 {
		fieldProblem(w, "permission", "Name at most 500 permission keys, as many as a tenant may register")
		return
	}
	if slices.Contains(keys, "") {
		fieldProblem(w, "permission", "Name a permission key in every permission parameter")
		return
	}
	rows := []row{}
	for _, slug := range []string{"owner", "admin", "member"} {
		rows = append(rows, row{"slug": slug, "name": tierNames[slug]})
	}
	custom := []row{}
	for _, v := range t.roles {
		include := len(keys) == 0
		for _, p := range v.Permissions {
			if !t.removed[p] && slices.Contains(keys, p) {
				include = true
				break
			}
		}
		if include {
			custom = append(custom, row{"id": v.ID, "slug": v.Slug, "name": v.Name})
		}
	}
	slices.SortFunc(custom, func(a, b row) int { return strings.Compare(a["slug"].(string), b["slug"].(string)) })
	jsonReply(w, 200, append(rows, custom...))
}
func (t *Tenant) assignmentAPI(w http.ResponseWriter, r *http.Request, p []string, org string) {
	user := p[2]
	if len(p) == 5 && r.Method == "DELETE" {
		id := p[4]
		if builtIn(id) || id == "support" {
			who := "Only an admin or owner"
			if id == "owner" {
				who = "Only an owner"
			}
			problem(w, 403, who+" can grant or revoke "+id+" access.", nil)
			return
		}
		for k := range t.assignments {
			if k.org == org && k.user == user && t.roles[k.role].ID == id {
				delete(t.assignments, k)
				w.WriteHeader(204)
				return
			}
		}
		problem(w, 404, "role assignment not found", nil)
		return
	}
	if len(p) != 4 || r.Method != "GET" && r.Method != "POST" {
		problem(w, 404, "Not found", nil)
		return
	}
	var roleID string
	if r.Method == "POST" {
		body, err := bodyObject(w, r)
		roleID = stringField(body["roleId"])
		if err != nil || roleID == "" {
			fieldProblem(w, "roleId", "A role id is required")
			return
		}
	}
	if _, ok := t.members[org][user]; !ok {
		problem(w, 404, "organization member not found", nil)
		return
	}
	if r.Method == "GET" {
		rows := []row{}
		for k := range t.assignments {
			if k.org == org && k.user == user {
				v := t.roles[k.role]
				ps := []string{}
				for _, s := range v.Permissions {
					if !t.removed[s] {
						ps = append(ps, s)
					}
				}
				rows = append(rows, row{"id": v.ID, "builtInRole": nil, "organizationId": nil, "slug": v.Slug, "name": v.Name, "permissions": ps})
			}
		}
		slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a["name"].(string), b["name"].(string)) })
		jsonReply(w, 200, rows)
		return
	}
	for slug, role := range t.roles {
		if role.ID == roleID {
			k := assignmentKey{org, user, slug}
			id, exists := t.assignments[k]
			if !exists {
				id = newID()
				t.assignments[k] = id
			}
			jsonReply(w, 201, row{"id": id, "subjectId": user, "subjectRole": nil, "roleId": roleID, "builtInRole": nil, "scopeType": "organization", "scopeId": org, "created": !exists})
			return
		}
	}
	problem(w, 404, "organization role not found", nil)
}
