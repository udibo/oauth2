package tenant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/jsonobject"
)

// HTTPClient dispatches requests to the tenant in process, bound to its origin.
func (t *Tenant) HTTPClient() *http.Client {
	return &http.Client{Transport: tenantTransport{t}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type tenantTransport struct{ t *Tenant }

func (tr tenantTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if r.URL.User != nil || r.URL.Scheme+"://"+r.URL.Host != tr.t.issuer {
		return nil, errors.New("request outside tenant origin")
	}
	req := r.Clone(r.Context())
	req.RequestURI = r.URL.RequestURI()
	rec := httptest.NewRecorder()
	tr.t.ServeHTTP(rec, req)
	response := rec.Result()
	response.Request = r
	return response, nil
}

// ServeHTTP serves the fake tenant's OAuth endpoints and its permission-check,
// organization and account APIs.
func (t *Tenant) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() == "/api/oauth2/token" && r.Method == "POST" {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if err != nil {
			jsonReply(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		form, err := url.ParseQuery(string(raw))
		if err == nil && form.Get("organization_id") != "" && form.Get("grant_type") != "refresh_token" {
			w.Header().Set("Pragma", "no-cache")
			jsonReply(w, 400, map[string]string{"error": "invalid_request", "error_description": "organization_id is only accepted on the refresh_token grant"})
			return
		}
	}
	if r.URL.EscapedPath() == "/api/organizations" || strings.HasPrefix(r.URL.EscapedPath(), "/api/organizations/") || r.URL.EscapedPath() == "/api/account" || strings.HasPrefix(r.URL.EscapedPath(), "/api/account/") {
		t.api.ServeHTTP(w, r)
		return
	}
	if r.URL.EscapedPath() == "/api/oauth2/userinfo" && t.machineBearer(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="Service"`)
		problem(w, 401, "Client credentials have no end user.", nil)
		return
	}
	switch r.URL.EscapedPath() {
	case "/api/check", "/api/check/batch", "/api/memberships", "/api/resource-grants":
		t.api.ServeHTTP(w, r)
	default:
		state := &loginRequest{response: w.Header()}
		t.server.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), loginContextKey{}, state)))
	}
}
func jsonReply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
func problem(w http.ResponseWriter, status int, detail string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["status"] = status
	fields["detail"] = detail
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(fields)
}
func (t *Tenant) resource(w http.ResponseWriter, r *http.Request) {
	tok, _ := oauth2.RequestToken(r.Context())
	if r.URL.Path == "/api/resource-grants" {
		t.resourceGrants(w, r, tok)
		return
	}
	if tok.User == nil {
		problem(w, 403, "A machine credential has no self to answer for.", map[string]any{"reason": "machine_token"})
		return
	}
	user := tok.User.UserID()
	if r.URL.EscapedPath() == "/api/organizations" || strings.HasPrefix(r.URL.EscapedPath(), "/api/organizations/") {
		t.organizationsAPI(w, r, user)
		return
	}
	if strings.HasPrefix(r.URL.EscapedPath(), "/api/account/sessions") {
		t.sessions.handle(w, r, tok)
		return
	}
	if r.URL.EscapedPath() == "/api/account" || strings.HasPrefix(r.URL.EscapedPath(), "/api/account/") {
		t.account(w, r, user)
		return
	}
	if r.URL.Path == "/api/memberships" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		t.mu.RLock()
		rows := []map[string]any{}
		for _, id := range t.orgOrder {
			if m, ok := t.members[id][user]; ok {
				o := t.orgs[id]
				rows = append(rows, map[string]any{"org_id": id, "org_slug": o.Slug, "name": o.Name, "roles": slices.Clone(m.Roles)})
			}
		}
		t.mu.RUnlock()
		jsonReply(w, 200, map[string]any{"memberships": rows, "cursor": nil})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		problem(w, 400, "invalid request body", nil)
		return
	}
	fields, err := jsonobject.Decode(raw)
	asked := stringsField(fields["permissions"], true, 50)
	if err != nil || len(asked) == 0 {
		problem(w, 400, "permissions is invalid", nil)
		return
	}
	res, err := jsonobject.Decode(fields["resource"])
	typ := stringField(res["type"])
	t.mu.RLock()
	defer t.mu.RUnlock()
	if r.URL.Path == "/api/check/batch" {
		ids := stringsField(res["ids"], false, 100)
		if err != nil || typ == "" || len(ids) == 0 {
			problem(w, 400, "resource is invalid", nil)
			return
		}
		if !t.types[typ] {
			problem(w, 400, "unregistered resource type", nil)
			return
		}
		results := map[string]map[string]bool{}
		for _, id := range ids {
			results[id] = answer(asked, t.permissions(user, "", &oauth2.CheckResource{Type: typ, ID: id}))
		}
		jsonReply(w, 200, map[string]any{"subject": user, "resource": map[string]string{"type": typ}, "results": results})
		return
	}
	var target *oauth2.CheckResource
	var held map[string]bool
	if fields["resource"] == nil {
		org := tokenOrg(tok)
		if _, member := t.members[org][user]; member {
			target = &oauth2.CheckResource{Type: "organization", ID: org}
		}
		held = t.permissions(user, org, nil)
	} else {
		id := stringField(res["id"])
		if err != nil || typ == "" || id == "" {
			problem(w, 400, "resource is invalid", nil)
			return
		}
		target = &oauth2.CheckResource{Type: typ, ID: id}
		if typ == "organization" {
			if t.orgs[id].ID == "" {
				problem(w, 404, "Organization not found", nil)
				return
			}
			held = t.permissions(user, id, nil)
		} else {
			if !t.types[typ] {
				problem(w, 400, "unregistered resource type", nil)
				return
			}
			held = t.permissions(user, "", target)
		}
	}
	jsonReply(w, 200, map[string]any{"subject": user, "resource": target, "results": answer(asked, held)})
}
func answer(asked []string, held map[string]bool) map[string]bool {
	out := make(map[string]bool, len(asked))
	for _, p := range asked {
		out[p] = held[p]
	}
	return out
}
func stringField(v json.RawMessage) string { var s string; _ = json.Unmarshal(v, &s); return s }
func stringsField(v json.RawMessage, scalar bool, limit int) []string {
	if scalar {
		if s := stringField(v); s != "" {
			return []string{s}
		}
	}
	var out []string
	if json.Unmarshal(v, &out) != nil || len(out) > limit || slices.Contains(out, "") {
		return nil
	}
	return out
}

func (t *Tenant) machineBearer(r *http.Request) bool {
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || value == "" {
		return false
	}
	tok, err := t.sessions.GetToken(r.Context(), value)
	return err == nil && tok != nil && tok.User == nil
}
