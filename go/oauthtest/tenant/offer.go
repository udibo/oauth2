package tenant

import (
	"cmp"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/udibo/oauth2/go/bff"
)

// An addressed invitation becomes a membership grant only after acceptance.
// A pending grant already names its one eligible user.
type offer struct {
	id, org, role, user, inviter, email, returnTo   string
	created, updated, accepted, deleted, acceptedBy string
	expires                                         time.Time
}

func (g *offer) row() row {
	out := row{"id": g.id, "organizationId": g.org, "role": g.role, "invitedByUserId": optional(g.inviter), "acceptedAt": optional(g.accepted), "returnTo": optional(g.returnTo), "createdAt": g.created, "updatedAt": g.updated, "deletedAt": optional(g.deleted)}
	if g.email == "" {
		out["userId"] = g.user
	} else {
		out["email"] = g.email
		out["acceptedByUserId"] = optional(g.acceptedBy)
		out["expiresAt"] = iso(g.expires)
	}
	return out
}
func (t *Tenant) newOffer(org, user, role, inviter, returnTo string) *offer {
	now := iso(t.services.Clock())
	return &offer{id: newID(), org: org, user: user, role: role, inviter: inviter, returnTo: returnTo, created: now, updated: now}
}
func (t *Tenant) seat(org, user, role string) *offer {
	for _, g := range t.seats {
		if g.org == org && g.user == user && g.role == role {
			return g
		}
	}
	return nil
}
func (t *Tenant) acceptSeat(org, user, role, inviter string) *offer {
	g := t.seat(org, user, role)
	if g == nil {
		g = t.newOffer(org, user, role, inviter, "")
		t.seats[g.id] = g
	}
	if g.accepted == "" {
		g.accepted = iso(t.services.Clock())
		g.updated = g.accepted
		g.returnTo = ""
		m := t.members[org][user]
		if !slices.Contains(m.Roles, role) {
			m.Roles = append(m.Roles, role)
		}
		t.members[org][user] = m
	}
	return g
}
func (t *Tenant) resetSeats(org, user string) {
	for id, g := range t.seats {
		if g.org == org && g.user == user {
			delete(t.seats, id)
		}
	}
}
func (t *Tenant) clearAssignments(org, user string) {
	for k := range t.assignments {
		if k.org == org && (user == "" || k.user == user) {
			delete(t.assignments, k)
		}
	}
}
func (t *Tenant) listMembers(w http.ResponseWriter, r *http.Request, org string) {
	rows := []row{}
	for _, g := range t.seats {
		if g.org == org && g.accepted != "" {
			v := g.row()
			delete(v, "returnTo")
			u := t.users[g.user]
			v["name"] = cmp.Or(u.Name, u.Username, "Unknown user")
			v["email"] = optional(u.Email)
			rows = append(rows, v)
		}
	}
	jsonReply(w, 200, page(rows, r))
}
func ownerTier(w http.ResponseWriter, role string, owner bool) bool {
	if role == "owner" && !owner {
		problem(w, 403, "Only an owner of this organization can offer or revoke its owner role.", nil)
		return false
	}
	return true
}
func (t *Tenant) revokeSeat(w http.ResponseWriter, org, user, role string, owner bool) {
	if !ownerTier(w, role, owner) {
		return
	}
	g := t.seat(org, user, role)
	if g == nil {
		problem(w, 404, "Organization membership not found", nil)
		return
	}
	if role == "owner" && g.accepted != "" {
		owners := 0
		for _, m := range t.members[org] {
			if slices.Contains(m.Roles, "owner") {
				owners++
			}
		}
		if owners <= 1 {
			problem(w, 409, "This is the organization's last owner — make someone else an owner before revoking this membership.", nil)
			return
		}
	}
	delete(t.seats, g.id)
	if g.accepted != "" {
		m := t.members[org][user]
		m.Roles = slices.DeleteFunc(m.Roles, func(s string) bool { return s == role })
		if len(m.Roles) > 0 {
			t.members[org][user] = m
		} else {
			delete(t.members[org], user)
			t.clearAssignments(org, user)
			t.resetSeats(org, user)
			for _, v := range t.invitations {
				if v.org == org && strings.EqualFold(v.email, t.users[user].Email) && v.accepted == "" && v.deleted == "" {
					v.deleted = iso(t.services.Clock())
					v.updated = v.deleted
				}
			}
		}
	}
	w.WriteHeader(204)
}
func (t *Tenant) invitationAPI(w http.ResponseWriter, r *http.Request, p []string, org, user string, owner bool) {
	switch {
	case len(p) == 2 && r.Method == "POST":
		t.invite(w, r, org, user, owner)
	case len(p) == 2 && r.Method == "GET":
		status := r.URL.Query().Get("status")
		if status != "" && status != "outstanding" && status != "unaccepted" {
			fieldProblem(w, "status", "status must be outstanding or unaccepted")
			return
		}
		rows := []row{}
		now := t.services.Clock()
		for _, v := range t.invitations {
			if v.org == org && v.deleted == "" && (status == "" || v.accepted == "") && (status != "outstanding" || now.Before(v.expires)) {
				rows = append(rows, v.row())
			}
		}
		jsonReply(w, 200, page(rows, r))
	case len(p) == 3 && r.Method == "DELETE":
		v := t.invitations[p[2]]
		if v == nil || v.org != org || v.accepted != "" || v.deleted != "" {
			problem(w, 404, "Organization invitation not found", nil)
			return
		}
		v.deleted = iso(t.services.Clock())
		v.updated = v.deleted
		w.WriteHeader(204)
	default:
		problem(w, 404, "Not found", nil)
	}
}

var emailPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

func (t *Tenant) allowedReturn(s string) bool {
	if len(utf16.Encode([]rune(s))) > 2048 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return false
	}
	if strings.HasPrefix(s, "/") {
		return bff.SafeReturnTo(s, bff.ReturnToOptions{Fallback: "invalid"}) == s
	}
	u, e := url.Parse(s)
	if e != nil || u.User != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	for _, c := range t.clients {
		for _, redirect := range c.RedirectURIs {
			v, e := url.Parse(redirect)
			if e == nil && v.Scheme == u.Scheme && strings.EqualFold(v.Host, u.Host) {
				return true
			}
		}
	}
	return false
}
func (t *Tenant) invite(w http.ResponseWriter, r *http.Request, org, inviter string, owner bool) {
	body, e := bodyObject(w, r)
	if e != nil {
		problem(w, 400, "Invalid invitation", nil)
		return
	}
	email := strings.ToLower(stringField(body["email"]))
	if !emailPattern.MatchString(email) {
		fieldProblem(w, "email", "Enter a valid email address")
		return
	}
	role := stringField(body["role"])
	if !validSlug(role) {
		fieldProblem(w, "role", "Must be lowercase letters, numbers and single hyphens")
		return
	}
	ret := stringField(body["return_to"])
	if body["return_to"] != nil && ret == "" {
		fieldProblem(w, "return_to", "return_to must be a non-empty string")
		return
	}
	if !ownerTier(w, role, owner) {
		return
	}
	if ret != "" && !t.allowedReturn(ret) {
		fieldProblem(w, "return_to", "return_to must be a path on this tenant's host or an absolute URL on the origin of a redirect URI registered on one of its live applications")
		return
	}
	for _, v := range t.invitations {
		if v.org == org && v.email == email && v.role == role && v.accepted == "" && v.deleted == "" {
			problem(w, 409, email+" was already invited to the "+role+" role. Withdraw that invitation before sending another.", nil)
			return
		}
	}
	user := ""
	for _, u := range t.users {
		if strings.EqualFold(u.Email, email) {
			user = u.ID
			break
		}
	}
	if user != "" && t.seat(org, user, role) != nil {
		problem(w, 409, "That person already holds the "+role+" role.", row{"constraint": "organization_memberships_unique"})
		return
	}
	if !builtIn(role) && t.roles[role].ID == "" {
		fieldProblem(w, "role", "The role \""+role+"\" is not defined")
		return
	}
	v := t.newOffer(org, user, role, inviter, ret)
	if user != "" {
		t.seats[v.id] = v
		jsonReply(w, 201, row{"status": "membership", "membership": v.row()})
		return
	}
	v.email = email
	v.expires = t.services.Clock().Add(7 * 24 * time.Hour)
	t.invitations[v.id] = v
	jsonReply(w, 201, row{"status": "invitation", "invitation": v.row()})
}

var tierNames = map[string]string{"member": "Member", "admin": "Admin", "owner": "Owner"}

func (t *Tenant) listOffers(w http.ResponseWriter, user string) {
	u := t.users[user]
	verified := u.EmailVerified == nil || *u.EmailVerified
	var unverified *string
	if !verified {
		unverified = optional(u.Email)
	}
	rows := []row{}
	add := func(g *offer) {
		if o := t.orgs[g.org]; o.ID != "" {
			rows = append(rows, row{"id": g.id, "organizationName": o.Name, "roleName": cmp.Or(tierNames[g.role], t.roles[g.role].Name, g.role)})
		}
	}
	for _, g := range t.seats {
		if g.user == user && g.accepted == "" {
			add(g)
		}
	}
	for _, g := range t.invitations {
		if verified && strings.EqualFold(u.Email, g.email) && g.accepted == "" && g.deleted == "" && t.services.Clock().Before(g.expires) {
			add(g)
		}
	}
	slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
	jsonReply(w, 200, row{"offers": rows, "unverifiedEmail": unverified})
}
func (t *Tenant) acceptOffer(w http.ResponseWriter, user, id string) {
	status := "invalid"
	if g := t.invitations[id]; g != nil && g.deleted == "" && g.accepted == "" {
		u := t.users[user]
		switch {
		case !strings.EqualFold(u.Email, g.email) || u.EmailVerified != nil && !*u.EmailVerified:
			status = "wrong-account"
		case !t.services.Clock().Before(g.expires):
			status = "expired"
		case t.orgs[g.org].ID != "":
			g.accepted = iso(t.services.Clock())
			g.acceptedBy = user
			g.updated = g.accepted
			seat := t.acceptSeat(g.org, user, g.role, g.inviter)
			jsonReply(w, 200, row{"status": "accepted", "membership": seat.row()})
			return
		}
	} else if g := t.seats[id]; g != nil && g.user == user && g.accepted == "" && t.orgs[g.org].ID != "" {
		seat := t.acceptSeat(g.org, user, g.role, g.inviter)
		jsonReply(w, 200, row{"status": "accepted", "membership": seat.row()})
		return
	}
	jsonReply(w, 200, row{"status": status})
}
