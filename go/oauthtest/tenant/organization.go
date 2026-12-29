package tenant

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

type row = map[string]any

type organizationDetails struct {
	metadata         map[string]json.RawMessage
	created, updated string
}
type assignmentKey struct{ org, user, role string }
type organizationState struct {
	details     map[string]organizationDetails
	seats       map[string]*offer
	invitations map[string]*offer
	assignments map[assignmentKey]string
}

func newOrganizationState() organizationState {
	return organizationState{details: map[string]organizationDetails{}, seats: map[string]*offer{}, invitations: map[string]*offer{}, assignments: map[assignmentKey]string{}}
}
func (t *Tenant) storeOrganization(o Organization, m map[string]json.RawMessage) {
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	t.orgs[o.ID] = o
	now := iso(t.services.Clock())
	t.details[o.ID] = organizationDetails{m, now, now}
}
func (t *Tenant) organizationRow(o Organization) row {
	d := t.details[o.ID]
	return row{"id": o.ID, "slug": o.Slug, "name": o.Name, "metadata": d.metadata, "createdAt": d.created, "updatedAt": d.updated, "deletedAt": nil}
}

type pageCursor struct {
	ID        string `json:"id"`
	Direction string `json:"direction"`
}

func cursor(id, dir string) string {
	raw, _ := json.Marshal(pageCursor{id, dir})
	return base64.StdEncoding.EncodeToString(raw)
}
func page(rows []row, r *http.Request) row {
	q := r.URL.Query()
	limit := 20
	if n, e := strconv.Atoi(q.Get("limit")); e == nil {
		limit = max(1, min(100, n))
	}
	var c pageCursor
	if b, e := base64.StdEncoding.DecodeString(q.Get("cursor")); e == nil {
		_ = json.Unmarshal(b, &c)
	}
	id := func(i int) string { return rows[i]["id"].(string) }
	slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
	first, last := 0, len(rows)
	more := false
	if c.Direction == "prev" {
		for last > 0 && id(last-1) >= c.ID {
			last--
		}
		first = max(0, last-limit)
		more = first > 0
	} else {
		if c.Direction == "next" {
			for first < last && id(first) <= c.ID {
				first++
			}
		}
		last = min(last, first+limit)
		more = last < len(rows)
	}
	cursors := row{"next": nil, "prev": nil}
	if first < last {
		cursors["next"] = cursor(id(last-1), "next")
		if first > 0 {
			cursors["prev"] = cursor(id(first), "prev")
		}
	}
	return row{"data": rows[first:last], "cursors": cursors, "hasMore": more}
}

var slugPattern = regexp.MustCompile("^[a-z0-9]+(-[a-z0-9]+)*$")

func validSlug(s string) bool { return len(s) <= 100 && slugPattern.MatchString(s) }
func (t *Tenant) organizationsAPI(w http.ResponseWriter, r *http.Request, user string) {
	// Membership checks and mutations see one consistent tenant snapshot.
	t.mu.Lock()
	defer t.mu.Unlock()
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/organizations")
	if path == "" {
		switch r.Method {
		case "GET":
			rows := []row{}
			for _, o := range t.orgs {
				if _, ok := t.members[o.ID][user]; ok {
					rows = append(rows, t.organizationRow(o))
				}
			}
			jsonReply(w, 200, page(rows, r))
		case "POST":
			t.writeOrganization(w, r, user, Organization{})
		default:
			w.WriteHeader(405)
		}
		return
	}
	p := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if p[0] == "offers" {
		if len(p) == 1 && r.Method == "GET" {
			t.listOffers(w, user)
			return
		}
		if len(p) == 3 && p[2] == "accept" && r.Method == "POST" {
			t.acceptOffer(w, user, p[1])
			return
		}
	}
	org := t.orgs[p[0]]
	m, member := t.members[org.ID][user]
	owner := slices.Contains(m.Roles, "owner")
	readable := r.Method == "GET" && (len(p) == 1 || len(p) == 2 && p[1] == "members")
	if !member || !readable && !owner && !slices.Contains(m.Roles, "admin") {
		problem(w, 404, "Organization not found", nil)
		return
	}
	switch {
	case len(p) == 1 && r.Method == "GET":
		jsonReply(w, 200, t.organizationRow(org))
	case len(p) == 1 && r.Method == "PATCH":
		t.writeOrganization(w, r, user, org)
	case len(p) == 1 && r.Method == "DELETE":
		t.deleteOrganization(w, org.ID, owner)
	case len(p) == 2 && p[1] == "members" && r.Method == "GET":
		t.listMembers(w, r, org.ID)
	case len(p) == 2 && p[1] == "member-roles" && r.Method == "GET":
		t.listRoles(w, r)
	case len(p) >= 2 && p[1] == "invitations":
		t.invitationAPI(w, r, p, org.ID, user, owner)
	case len(p) == 4 && p[1] == "members" && p[3] != "roles" && r.Method == "DELETE":
		t.revokeSeat(w, org.ID, p[2], p[3], owner)
	case (len(p) == 4 || len(p) == 5) && p[1] == "members" && p[3] == "roles":
		t.assignmentAPI(w, r, p, org.ID)
	default:
		problem(w, 404, "Not found", nil)
	}
}
func (t *Tenant) writeOrganization(w http.ResponseWriter, r *http.Request, user string, o Organization) {
	fields, e := bodyObject(w, r)
	if e != nil {
		problem(w, 400, "Invalid organization", nil)
		return
	}
	creating := o.ID == ""
	if fields["name"] != nil || creating {
		n := stringField(fields["name"])
		if n == "" || len(utf16.Encode([]rune(n))) > 100 || strings.IndexFunc(n, unicode.IsControl) >= 0 {
			fieldProblem(w, "name", "name must be 1 to 100 characters with no control characters")
			return
		}
		o.Name = n
	}
	if fields["slug"] != nil || creating {
		s := stringField(fields["slug"])
		if !validSlug(s) {
			fieldProblem(w, "slug", "Must be lowercase letters, numbers and single hyphens")
			return
		}
		for _, v := range t.orgs {
			if v.ID != o.ID && v.Slug == s {
				problem(w, 409, "An organization with this slug already exists", row{"constraint": "organizations_tenant_slug_unique"})
				return
			}
		}
		o.Slug = s
	}
	d := t.details[o.ID]
	if v := fields["metadata"]; v != nil {
		d.metadata, e = metadata(v)
		if e != nil {
			fieldProblem(w, "metadata", e.Error())
			return
		}
	}
	if creating {
		o.ID = newID()
		t.storeOrganization(o, d.metadata)
		t.orgOrder = append(t.orgOrder, o.ID)
		t.members[o.ID] = map[string]Membership{}
		t.acceptSeat(o.ID, user, "owner", "")
		jsonReply(w, 201, t.organizationRow(o))
		return
	}
	d.updated = iso(t.services.Clock())
	t.details[o.ID] = d
	t.orgs[o.ID] = o
	jsonReply(w, 200, t.organizationRow(o))
}
func (t *Tenant) deleteOrganization(w http.ResponseWriter, org string, owner bool) {
	if !owner {
		problem(w, 403, "Only an owner of this organization can delete it.", nil)
		return
	}
	held := []string{}
	for _, g := range t.grants {
		if g.Subject.Type == "organization" && g.Subject.ID == org {
			held = append(held, g.Resource.Type+" "+g.Resource.ID)
			if len(held) == 3 {
				break
			}
		}
	}
	if len(held) > 0 {
		problem(w, 409, "This organization still holds a role on "+strings.Join(held, ", ")+". Revoke what it holds before deleting it.", nil)
		return
	}
	delete(t.orgs, org)
	delete(t.details, org)
	delete(t.members, org)
	t.orgOrder = slices.DeleteFunc(t.orgOrder, func(id string) bool { return id == org })
	for id, g := range t.seats {
		if g.org == org {
			delete(t.seats, id)
		}
	}
	t.clearAssignments(org, "")
	w.WriteHeader(204)
}
