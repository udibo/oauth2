// Command app-with-own-auth is one process that is its own identity provider.
// It runs an authorization server, a sign-in page, a backend-for-frontend
// (BFF) and protected API routes:
//
//   - /oauth2/*: the authorization server (authorize, token, revoke,
//     introspect, userinfo, jwks, end_session), plus discovery under
//     /.well-known/.
//   - /login: the sign-in page, over identity.Service.
//   - /auth/*: the BFF, which signs the browser in through /oauth2/authorize.
//   - /api/me, /api/write, /api/admin: routes with their own scope
//     requirements. They accept the BFF session or a bearer token.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/identity"
)

type client string

func (c client) ClientID() string { return string(c) }

// clients keeps registrations and SHA-256 digests of their random secrets.
type clients struct {
	registrations map[string]*oauth2.RegisteredClient
	digests       map[string][32]byte
}

func (c clients) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	return c.registrations[id], nil
}

func (c clients) VerifyClientSecret(_ context.Context, cl oauth2.Client, secret string) (bool, error) {
	want, ok := c.digests[cl.ClientID()]
	got := sha256.Sum256([]byte(secret))
	return ok && subtle.ConstantTimeCompare(want[:], got[:]) == 1, nil
}

func (c clients) add(r oauth2.RegisteredClient, secret string) {
	c.registrations[r.Client.ClientID()] = &r
	c.digests[r.Client.ClientID()] = sha256.Sum256([]byte(secret))
}

// scopeCap keeps admin for admin accounts, whichever grant asks, so no page
// can issue more by forgetting to check. Machine clients never get admin.
type scopeCap struct {
	*oauth2.DefaultTokenPolicy
	admin oauth2.Scope
}

func (p scopeCap) AcceptedScope(ctx context.Context, s oauth2.GrantSubject) (oauth2.ScopeDecision, error) {
	if a, ok := s.User.(*account); (ok && a.Admin) || !s.Scope.Has("admin") {
		return p.DefaultTokenPolicy.AcceptedScope(ctx, s)
	}
	narrowed := s.Scope.Difference(p.admin)
	if narrowed.Len() == 0 {
		// Asking for admin alone is refused rather than granted nothing.
		return oauth2.ScopeDecision{Kind: oauth2.RejectScope}, nil
	}
	// The base policy still decides on what is left.
	s.Scope = narrowed
	decision, err := p.DefaultTokenPolicy.AcceptedScope(ctx, s)
	if err != nil || decision.Kind != oauth2.AcceptScope {
		return decision, err
	}
	return oauth2.ScopeDecision{Kind: oauth2.GrantScope, Scope: narrowed}, nil
}

// idpSession is the identity provider's own sign-in, separate from the BFF
// session. signedInFor is the authorize URL the sign-in was made for.
type idpSession struct {
	user        *account
	at          time.Time
	signedInFor string
}

type sessions struct {
	mu   sync.Mutex
	rows map[string]idpSession
}

const idpCookie = "idp_session"

func (s *sessions) get(r *http.Request) (idpSession, bool) {
	c, err := r.Cookie(idpCookie)
	if err != nil {
		return idpSession{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[c.Value]
	return row, ok
}

func (s *sessions) start(row idpSession) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	id := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[id] = row
	return id
}

func (s *sessions) end(r *http.Request) {
	if c, err := r.Cookie(idpCookie); err == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.rows, c.Value)
	}
}

// app holds the pieces the tests reach into.
type app struct {
	http.Handler
	origin   string
	users    *users
	sessions *sessions
	accounts *identity.Service[signUp, *account]
}

func (a *app) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: idpCookie, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: strings.HasPrefix(a.origin, "https://"), SameSite: http.SameSiteLaxMode,
	}
}

// localTransport serves this app's own authorization server in process, so
// the BFF reaches its token endpoint without a socket round trip.
type localTransport struct{ handler http.Handler }

func (t localTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	t.handler.ServeHTTP(w, r)
	return w.Result(), nil
}

func loopbackHTTP(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// newApp builds the whole process. webSecret and workerSecret are the client
// secrets of the BFF and of a machine client.
func newApp(ctx context.Context, origin string, webSecret, workerSecret oauth2.Secret) (*app, error) {
	if u, err := url.Parse(origin); err != nil || u.Host == "" || u.Path != "" {
		return nil, errors.New("origin must be a scheme and host")
	}
	local := loopbackHTTP(origin)
	hasher := identity.PBKDF2PasswordHasher{}
	seeded, err := newUsers(ctx, hasher, map[*account]string{
		{ID: "user-admin", Username: "admin", Admin: true}: "password",
		{ID: "user-user", Username: "user"}:                "password",
	})
	if err != nil {
		return nil, err
	}
	accounts, err := identity.NewService(identity.ServiceOptions[signUp, *account]{
		Users: seeded, Clock: time.Now, Passwords: hasher,
		SignInLimiter: &identity.DefaultRateLimiter{Store: identity.NewMemoryRateLimitStore(), Clock: time.Now},
	})
	if err != nil {
		return nil, err
	}
	a := &app{origin: origin, users: seeded, sessions: &sessions{rows: map[string]idpSession{}}, accounts: accounts}

	registry := clients{registrations: map[string]*oauth2.RegisteredClient{}, digests: map[string][32]byte{}}
	registry.add(oauth2.RegisteredClient{
		Client:                 client("web-app"),
		GrantTypes:             []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType},
		RedirectURIs:           []string{origin + "/auth/callback"},
		PostLogoutRedirectURIs: []string{origin + "/"},
	}, webSecret.Expose())
	registry.add(oauth2.RegisteredClient{
		Client: client("worker"), GrantTypes: []oauth2.GrantType{oauth2.ClientCredentialsGrantType},
	}, workerSecret.Expose())
	lookup := oauth2.ModelLookup{
		Client: func(ctx context.Context, id string) (oauth2.Client, error) {
			if r, _ := registry.LookupClient(ctx, id); r != nil {
				return r.Client, nil
			}
			return nil, nil
		},
		User: func(_ context.Context, id string) (oauth2.User, error) {
			if u := seeded.lookup(id); u != nil {
				return u, nil
			}
			return nil, nil
		},
	}
	// Production with several instances needs shared stores for tokens, codes
	// and both kinds of session.
	tokens, err := oauth2.NewMemoryTokenStore(time.Now, lookup)
	if err != nil {
		return nil, err
	}
	base, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: time.Now})
	if err != nil {
		return nil, err
	}
	adminScope, err := oauth2.NewScope("admin")
	if err != nil {
		return nil, err
	}
	// Production loads its signing keys from storage and rotates them; see
	// the keygen and rotate commands of udibo-oauth2.
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		return nil, err
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		return nil, err
	}

	endpoints := map[oauth2.ServerEndpoint]string{}
	for _, e := range []oauth2.ServerEndpoint{
		oauth2.EndpointAuthorization, oauth2.EndpointToken, oauth2.EndpointRevocation, oauth2.EndpointIntrospection,
		oauth2.EndpointJWKS, oauth2.EndpointUserInfo, oauth2.EndpointEndSession,
	} {
		endpoints[e] = "/oauth2" + string(e)
	}
	issuer, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer: origin, AllowLoopbackHTTP: local, Endpoints: endpoints, SigningKeys: keys,
		Scopes: []string{"openid", "profile", "offline_access", "read", "write", "admin"},
		Services: oauth2.ServerServices{
			Clients: registry, Tokens: tokens, AuthorizationCodes: tokens, RefreshTokens: tokens,
			Clock: time.Now, Policy: scopeCap{base, adminScope},
		},
		AuthorizationCode: &oauth2.AuthorizationCodeGrant{Authenticate: a.authenticate},
		RefreshToken:      &oauth2.RefreshTokenGrant{},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
		UserClaims: func(_ context.Context, s oauth2.GrantSubject, _ *oauth2.AuthenticationContext) (map[string]any, error) {
			if u, ok := s.User.(*account); ok && s.Scope.Has("profile") {
				return map[string]any{"preferred_username": u.Username}, nil
			}
			return nil, nil
		},
		HandleEndSession: func(_ context.Context, r *http.Request, req oauth2.LogoutRequest) (oauth2.LogoutResult, error) {
			// End the session only for a request that proves who it is for:
			// an ID token hint this server signed, naming the signed-in user.
			// A bare link from another site cannot sign the user out.
			if row, ok := a.sessions.get(r); !ok || req.VerifiedSubject == "" || row.user.ID != req.VerifiedSubject {
				return oauth2.LogoutResult{Refused: true}, nil
			}
			a.sessions.end(r)
			return oauth2.LogoutResult{Headers: http.Header{"Set-Cookie": {a.cookie("", -1).String()}}}, nil
		},
	})
	if err != nil {
		return nil, err
	}

	direct, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: origin, ClientID: "web-app", ClientSecret: webSecret, Clock: time.Now,
		HTTPClient: &http.Client{Transport: localTransport{issuer}}, AllowLoopbackHTTP: local,
	})
	if err != nil {
		return nil, err
	}
	browserScope, err := oauth2.NewScope("openid", "profile", "offline_access", "read", "write", "admin")
	if err != nil {
		return nil, err
	}
	browserSessions, err := bff.NewMemorySessionStore(time.Now, 14*24*time.Hour)
	if err != nil {
		return nil, err
	}
	browser, err := bff.New(bff.Options{
		Client: direct, Origin: origin, Clock: time.Now, Sessions: browserSessions, Scope: browserScope,
		RPInitiatedLogout: true, AllowLoopbackHTTP: local, InsecureLoopbackCookies: local,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/oauth2/", issuer)
	mux.Handle("/.well-known/", issuer)
	mux.Handle("/auth/", browser)
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(homePage))
	})
	for path, permission := range map[string]string{"/api/me": "", "/api/write": "write", "/api/admin": "admin"} {
		var required oauth2.Scope
		if permission != "" {
			if required, err = oauth2.NewScope(permission); err != nil {
				return nil, err
			}
		}
		protected, err := browser.Protect(oauth2.ResourceServerOptions{
			Services: &oauth2.ResourceContext{Origin: origin, Tokens: tokens},
			Clock:    time.Now,
			Scope:    oauth2.ScopeRequirement{Required: required},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := oauth2.RequestToken(r.Context())
			body := map[string]string{"route": path, "client": token.Client.ClientID(), "scope": token.Scope.String()}
			if u, ok := token.User.(*account); ok {
				body["user"] = u.Username
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(body)
		}))
		if err != nil {
			return nil, err
		}
		mux.Handle("GET "+path, protected)
	}
	a.Handler = mux
	return a, nil
}

// freshFor is how long a sign-in counts as fresh for prompt=login and
// max_age=0, and only for the authorize URL it was made for.
const freshFor = time.Minute

func (a *app) authenticate(_ context.Context, r *http.Request, q oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
	target := "/oauth2/authorize?" + q.Parameters.Encode()
	if row, ok := a.sessions.get(r); ok {
		now := time.Now()
		auth := &oauth2.AuthenticationContext{AuthTime: &row.at}
		age := now.Sub(row.at)
		fresh := age >= 0 && age <= freshFor && row.signedInFor == target
		outcome := oauth2.AuthorizationApproval{User: row.user, Authentication: auth, Reauthenticated: fresh}
		if oauth2.SatisfiesAuthenticationRequest(q, outcome, now) {
			// This app's own BFF is first party, so the request is authorized
			// without a consent page. The token policy still caps the scope.
			return oauth2.AuthenticationResult{User: row.user, Authentication: auth, Reauthenticated: fresh, AuthorizedScope: q.Scope}, nil
		}
	}
	return oauth2.AuthenticationResult{Interaction: http.RedirectHandler("/login?"+url.Values{"return_to": {target}}.Encode(), http.StatusSeeOther)}, nil
}

// returnTo accepts only an authorize URL on this origin, so the sign-in page
// cannot be used to redirect anywhere else.
func returnTo(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Path != "/oauth2/authorize" || strings.HasPrefix(raw, "//") {
		return "", false
	}
	return raw, true
}

var loginTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Sign in</title>
<h1>Sign in</h1>
{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}
<form method="post" action="/login">
  <input type="hidden" name="return_to" value="{{.ReturnTo}}">
  <label>Username <input name="username" autocomplete="username" required></label>
  <label>Password <input type="password" name="password" autocomplete="current-password" required></label>
  <button>Sign in</button>
</form>
</html>
`))

func (a *app) renderLogin(w http.ResponseWriter, status int, target, problem string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = loginTemplate.Execute(w, map[string]string{"ReturnTo": target, "Error": problem})
}

func (a *app) loginPage(w http.ResponseWriter, r *http.Request) {
	target, ok := returnTo(r.URL.Query().Get("return_to"))
	if !ok {
		http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		return
	}
	a.renderLogin(w, http.StatusOK, target, "")
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	// The session cookie is SameSite=Lax, and a cross-site form post is
	// refused here, so another site cannot sign a browser in as someone else.
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != a.origin {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	target, ok := returnTo(r.PostFormValue("return_to"))
	if !ok {
		http.Error(w, "invalid return_to", http.StatusBadRequest)
		return
	}
	id, err := a.accounts.SignIn(r.Context(), r.PostFormValue("username"), r.PostFormValue("password"))
	if err != nil {
		if refused, ok := err.(*identity.AccountError); ok && refused.Code == "rate_limited" {
			a.renderLogin(w, http.StatusTooManyRequests, target, "Too many attempts. Try again later.")
			return
		}
		http.Error(w, "sign-in unavailable", http.StatusServiceUnavailable)
		return
	}
	if id == "" {
		a.renderLogin(w, http.StatusUnauthorized, target, "Wrong username or password.")
		return
	}
	a.sessions.end(r)
	session := a.sessions.start(idpSession{user: a.users.lookup(id), at: time.Now(), signedInFor: target})
	http.SetCookie(w, a.cookie(session, int((14*24*time.Hour).Seconds())))
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// homePage calls each route with fetch, sending the X-CSRF header the BFF
// requires.
const homePage = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>App with own auth</title>
<h1>App with own auth</h1>
<p id="who">Checking your session...</p>
<p><a href="/auth/login">Sign in</a></p>
<form method="post" action="/auth/logout"><button>Sign out</button></form>
<p>
  <button data-path="/api/me">GET /api/me</button>
  <button data-path="/api/write">GET /api/write</button>
  <button data-path="/api/admin">GET /api/admin</button>
</p>
<pre id="out"></pre>
<script>
  const call = (path) => fetch(path, { headers: { "X-CSRF": "1" } })
    .then(async (r) => r.status + " " + await r.text());
  call("/auth/session").then((text) => { document.getElementById("who").textContent = text; });
  for (const button of document.querySelectorAll("[data-path]")) {
    button.addEventListener("click", async () => {
      document.getElementById("out").textContent = await call(button.dataset.path);
    });
  }
</script>
</html>
`

func secretFromEnv(name, fallback string) (oauth2.Secret, error) {
	value, ok := os.LookupEnv(name)
	if !ok {
		value = fallback
	}
	secret, err := oauth2.NewSecret(value)
	if err != nil || secret.IsEmpty() {
		return oauth2.Secret{}, fmt.Errorf("%s must be a non-empty secret", name)
	}
	return secret, nil
}

func main() {
	origin := "http://127.0.0.1:8001"
	if v, ok := os.LookupEnv("ORIGIN"); ok {
		origin = v
	}
	web, err := secretFromEnv("WEB_APP_SECRET", "web-app-secret")
	if err != nil {
		log.Fatal(err)
	}
	worker, err := secretFromEnv("WORKER_SECRET", "worker-secret")
	if err != nil {
		log.Fatal(err)
	}
	a, err := newApp(context.Background(), origin, web, worker)
	if err != nil {
		log.Fatal(err)
	}
	u, _ := url.Parse(origin)
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
	}
	log.Printf("Listening on %s", origin)
	server := &http.Server{Addr: addr, Handler: a, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}
