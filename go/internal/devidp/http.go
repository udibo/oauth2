package devidp

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/jsonobject"
)

type view struct {
	Token                               string
	Return, Client, Scope, User, Issuer string
	Title, Message                      string
	Users, Clients                      []string
}

var pages = template.Must(template.New("pages").Parse(`
{{define "login"}}<!doctype html><title>Sign in</title><h1>Sign in</h1><form action="/login" method="post"><input type="hidden" name="form_token" value="{{.Token}}"><input type="hidden" name="return_to" value="{{.Return}}"><label>Username <input id="username" name="username" autocomplete="username" required></label><label>Password <input id="password" type="password" name="password" autocomplete="current-password" required></label><button id="sign-in">Sign in</button></form>{{end}}
{{define "consent"}}<!doctype html><title>Consent</title><h1>Authorize {{.Client}}</h1><p>Signed in as {{.User}}. Requested permissions: {{.Scope}}</p><form action="/consent" method="post"><input type="hidden" name="form_token" value="{{.Token}}"><input type="hidden" name="return_to" value="{{.Return}}"><button name="decision" value="approve">Allow</button><button name="decision" value="deny">Deny</button></form>{{end}}
{{define "status"}}<!doctype html><title>Development identity provider</title><h1>Development identity provider</h1><p>{{.Issuer}}</p><a href="/.well-known/openid-configuration">Discovery</a><h2>Users</h2><ul>{{range .Users}}<li>{{.}}</li>{{end}}</ul><h2>Clients</h2><ul>{{range .Clients}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{define "message"}}<!doctype html><title>{{.Title}}</title><h1>{{.Title}}</h1><p>{{.Message}}</p>{{end}}`))

func page(name string, v view) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_ = pages.ExecuteTemplate(w, name, v)
	}
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, status int, text string) {
	respond(w, status, map[string]string{"error": text})
}
func returnTo(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" || u.EscapedPath() != "/authorize" || strings.ContainsAny(raw, "\\\r\n") {
		return "/"
	}
	return "/authorize?" + u.Query().Encode()
}
func (p *provider) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		v := view{Issuer: p.config.Issuer}
		for _, u := range p.config.Users {
			v.Users = append(v.Users, u.Username)
		}
		for _, c := range p.config.Clients {
			v.Clients = append(v.Clients, c.ID)
		}
		page("status", v)(w, r)
	})
	m.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		p.formPage("login", view{Return: returnTo(r.URL.Query().Get("return_to"))})(w, r)
	})
	guard := http.NewCrossOriginProtection()
	m.Handle("POST /login", guard.Handler(http.HandlerFunc(p.login)))
	m.Handle("POST /consent", guard.Handler(http.HandlerFunc(p.submitConsent)))
	m.HandleFunc("/__admin/", p.adminRoute)
	m.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		r = r.Clone(r.Context())
		r.URL.Path = "/end_session"
		p.endSession(w, r)
	})
	m.HandleFunc("/end_session", p.endSession)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { p.state.server.ServeHTTP(w, r) })
	return m
}
func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/__admin/reset" {
		p.mu.Lock()
		defer p.mu.Unlock()
	} else {
		p.mu.RLock()
		defer p.mu.RUnlock()
	}
	if slices.Contains([]string{"/token", "/revoke", "/userinfo", "/jwks", "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"}, r.URL.Path) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		allowed := len(r.Header.Values("Origin")) == 1 && p.origins[origin]
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		if r.Method == "OPTIONS" {
			if !allowed {
				problem(w, 403, "origin not registered")
				return
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, DPoP")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(204)
			return
		}
	}
	p.mux.ServeHTTP(w, r)
}
func readForm(w http.ResponseWriter, r *http.Request) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" {
		problem(w, 415, "expected form data")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err = r.ParseForm(); err != nil {
		problem(w, 400, "invalid form")
		return false
	}
	for _, values := range r.PostForm {
		if len(values) != 1 {
			problem(w, 400, "duplicate form member")
			return false
		}
	}
	return true
}
func (p *provider) startSession(w http.ResponseWriter, r *http.Request, u *user, target string) string {
	id := oauth2.NewVerifier()
	s := p.state
	s.mu.Lock()
	delete(s.sessions, cookieID(r, sessionCookie))
	s.sessions[id] = session{u, target, p.clock()}
	s.mu.Unlock()
	http.SetCookie(w, p.cookie(sessionCookie, id, 0))
	return id
}
func (p *provider) login(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	target := returnTo(r.PostForm.Get("return_to"))
	if !p.consumeForm(r, "login", target) {
		problem(w, 403, "sign-in form expired or invalid")
		return
	}
	u, err := p.directory.AuthenticateUser(r.Context(), r.PostForm.Get("username"), r.PostForm.Get("password"))
	if err != nil {
		problem(w, 500, "credential service unavailable")
		return
	}
	if u == nil {
		problem(w, 401, "unknown username or password")
		return
	}
	p.startSession(w, r, p.users[u.UserID()], target)
	http.Redirect(w, r, target, http.StatusSeeOther)
}
func (p *provider) submitConsent(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	target := returnTo(r.PostForm.Get("return_to"))
	if target == "/" {
		problem(w, 400, "invalid consent continuation")
		return
	}
	if !p.consumeForm(r, "consent", target) {
		problem(w, 403, "consent form expired or invalid")
		return
	}
	sid := cookieID(r, sessionCookie)
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[sid]; !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	id := oauth2.NewVerifier()
	now := p.clock()
	for k, d := range s.decisions {
		if !now.Before(d.expiry) {
			delete(s.decisions, k)
		}
	}
	s.decisions[id] = decision{sid, target, r.PostForm.Get("decision") == "approve", now.Add(2 * time.Minute)}
	http.SetCookie(w, p.cookie("dev_idp_consent", id, 120))
	http.Redirect(w, r, target, http.StatusSeeOther)
}
func (p *provider) adminRoute(w http.ResponseWriter, r *http.Request) {
	if len(r.Header.Values("Origin")) != 0 {
		problem(w, 403, "admin requests require a non-browser caller")
		return
	}
	creds := r.Header.Values("X-Admin-Token")
	if len(creds) != 1 || subtle.ConstantTimeCompare([]byte(creds[0]), []byte(p.admin)) != 1 {
		problem(w, 401, "admin token required")
		return
	}
	if r.URL.Path == "/__admin/state" && r.Method == "GET" {
		p.adminState(w)
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "POST required")
		return
	}
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		problem(w, 415, "application/json required")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		problem(w, 413, "request too large")
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		raw = []byte("{}")
	}
	fields, err := jsonobject.Decode(raw)
	if err != nil {
		problem(w, 400, "expected a JSON object")
		return
	}
	field := func(k string) string { var s string; _ = json.Unmarshal(fields[k], &s); return s }
	if r.URL.Path == "/__admin/reset" {
		next, err := p.newState()
		if err != nil {
			problem(w, 500, "reset failed")
			return
		}
		p.state = next
		respond(w, 200, map[string]bool{"reset": true})
		return
	}
	u := p.users[field("userId")]
	if fields["userId"] == nil && field("username") != "" {
		for _, row := range p.users {
			if row.Username == field("username") {
				u = row
				break
			}
		}
	}
	if u == nil {
		problem(w, 400, "unknown seeded user")
		return
	}
	switch r.URL.Path {
	case "/__admin/session":
		id := p.startSession(w, r, u, "")
		respond(w, 200, map[string]any{"sessionId": id, "cookie": sessionCookie, "user": map[string]string{"id": u.ID, "username": u.Username}})
	case "/__admin/tokens":
		p.adminTokens(w, r, u, field("clientId"), field("redirectUri"), field("scope"), fields["scope"] != nil)
	default:
		problem(w, 404, "unknown admin endpoint")
	}
}
func (p *provider) adminState(w http.ResponseWriter) {
	users := []map[string]any{}
	for _, u := range p.config.Users {
		users = append(users, map[string]any{"id": u.ID, "username": u.Username})
	}
	clients := []map[string]any{}
	for _, v := range p.config.Clients {
		aud := v.Audience
		if aud == "" && v.Format == "jwt" {
			aud = v.ID
		}
		clients = append(clients, map[string]any{"id": v.ID, "confidential": v.Secret != nil, "redirectUris": v.Redirects, "grants": v.Grants, "accessTokenFormat": v.Format, "audience": aud})
	}
	s := p.state
	s.mu.Lock()
	n := len(s.sessions)
	s.mu.Unlock()
	respond(w, 200, map[string]any{"issuer": p.config.Issuer, "clients": clients, "users": users, "sessions": n})
}

type adminUserKey struct{}

func (p *provider) adminTokens(w http.ResponseWriter, r *http.Request, u *user, id, redirect, scope string, hasScope bool) {
	c := p.clients[id]
	if c == nil || !slices.Contains(c.Grants, oauth2.AuthorizationCodeGrantType) {
		problem(w, 400, "authorization-code client required")
		return
	}
	if redirect == "" && len(c.Redirects) > 0 {
		redirect = c.Redirects[0]
	}
	if !hasScope {
		scope = strings.Join(p.config.Scopes, " ")
	}
	verifier := oauth2.NewVerifier()
	state := oauth2.NewVerifier()
	q := url.Values{"response_type": {"code"}, "client_id": {id}, "redirect_uri": {redirect}, "scope": {scope}, "state": {state}, "code_challenge": {oauth2.S256Challenge(verifier)}, "code_challenge_method": {"S256"}}
	// Run both protocol requests through the current in-process issuer. Only the
	// authenticated admin handler can attach this identity to an internal request.
	req, _ := http.NewRequestWithContext(context.WithValue(r.Context(), adminUserKey{}, u), "GET", p.state.server.EndpointURL(oauth2.EndpointAuthorization)+"?"+q.Encode(), nil)
	out := httptest.NewRecorder()
	p.state.server.ServeHTTP(out, req)
	location, err := url.Parse(out.Header().Get("Location"))
	if err != nil || location.Query().Get("state") != state || location.Query().Get("code") == "" {
		problem(w, 400, "authorization request refused")
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "redirect_uri": {redirect}, "client_id": {id}, "code_verifier": {verifier}}
	if c.Secret != nil {
		form.Set("client_secret", *c.Secret)
	}
	req, _ = http.NewRequestWithContext(r.Context(), "POST", p.state.server.EndpointURL(oauth2.EndpointToken), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	p.state.server.ServeHTTP(w, req)
}

// endSession answers a browser: the library's redirect becomes a 303, and
// its empty 204 becomes a page, since a browser shows nothing for 204.
func (p *provider) endSession(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		problem(w, 413, "logout request too large")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	params := r.URL.Query()
	if r.Method == http.MethodPost {
		params, _ = url.ParseQuery(string(body))
	}
	out := httptest.NewRecorder()
	p.state.server.ServeHTTP(out, r)
	for key, values := range out.Header() {
		w.Header()[key] = values
	}
	switch out.Code {
	case http.StatusFound:
		w.WriteHeader(http.StatusSeeOther)
	case http.StatusNoContent:
		v := view{Title: "Signed out", Message: "The session was dropped."}
		status := http.StatusOK
		if params.Has("post_logout_redirect_uri") {
			v = view{Title: "Invalid logout request", Message: "The session was dropped, but post_logout_redirect_uri must exactly match a redirect URI or post-logout redirect URI registered by the client the request names by client_id or by a valid id_token_hint."}
			status = http.StatusBadRequest
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.WriteHeader(status)
		_ = pages.ExecuteTemplate(w, "message", v)
	default:
		w.WriteHeader(out.Code)
		_, _ = w.Write(out.Body.Bytes())
	}
}
