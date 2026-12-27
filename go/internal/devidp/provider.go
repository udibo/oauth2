package devidp

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

const sessionCookie = "dev_idp_session"

type session struct {
	user        *user
	signedInFor string
	at          time.Time
}
type decision struct {
	session, target string
	approved        bool
	expiry          time.Time
}
type provider struct {
	config    config
	clock     oauth2.Clock
	keys      *oauth2.SigningKeys
	directory *oauthtest.Directory
	mux       http.Handler
	origins   map[string]bool
	clients   map[string]*client
	users     map[string]*user
	admin     string
	// A reset takes the write lock after every in-flight request completes.
	mu    sync.RWMutex
	state *state
}
type state struct {
	forms     map[string]formGrant
	server    *oauth2.AuthorizationServer
	mu        sync.Mutex
	sessions  map[string]session
	decisions map[string]decision
}
type generators struct {
	oauth2.OpaqueTokenGenerator
	clients map[string]oauth2.TokenGenerator
}

func (g generators) GenerateAccessToken(ctx context.Context, r oauth2.AccessTokenRequest) (string, error) {
	if r.Client != nil {
		if gen := g.clients[r.Client.ClientID()]; gen != nil {
			return gen.GenerateAccessToken(ctx, r)
		}
	}
	return g.OpaqueTokenGenerator.GenerateAccessToken(ctx, r)
}

var claimScopes = func() map[string]string {
	m := map[string]string{}
	for k, v := range map[string]string{"profile": "name family_name given_name middle_name nickname preferred_username profile picture website gender birthdate zoneinfo locale updated_at", "email": "email email_verified", "phone": "phone_number phone_number_verified", "address": "address"} {
		for _, f := range strings.Fields(v) {
			m[f] = k
		}
	}
	return m
}()

func userClaims(_ context.Context, subject oauth2.GrantSubject, _ *oauth2.AuthenticationContext) (map[string]any, error) {
	u, ok := subject.User.(*user)
	if !ok {
		return nil, nil
	}
	result := map[string]any{}
	for k, v := range u.profile() {
		if need := claimScopes[k]; need == "" || subject.Scope.Has(need) {
			result[k] = v
		}
	}
	return result, nil
}
func newProvider(ctx context.Context, c config, clock oauth2.Clock, keys *oauth2.SigningKeys, admin string) (*provider, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if !utf8.ValidString(admin) || utf8.RuneCountInString(admin) < 16 {
		return nil, errors.New("the admin token must be at least 16 characters")
	}
	if clock == nil || keys == nil {
		return nil, errors.New("provider requires clock and signing keys")
	}
	p := &provider{config: c, clock: clock, keys: keys, admin: admin, users: map[string]*user{}, clients: map[string]*client{}, origins: map[string]bool{}}
	for _, origin := range c.Origins {
		p.origins[origin] = true
	}
	var users []oauthtest.UserFixture
	for i := range c.Users {
		u := &c.Users[i]
		users = append(users, oauthtest.UserFixture{User: u, Username: u.Username, Password: u.Password})
		p.users[u.ID] = u
	}
	var clients []oauthtest.ClientFixture
	for i := range c.Clients {
		v := &c.Clients[i]
		reg := oauth2.RegisteredClient{Client: v, Public: v.Secret == nil, GrantTypes: v.Grants, RedirectURIs: v.Redirects, PostLogoutRedirectURIs: slices.Concat(v.Redirects, v.Logout), AccessTokenFormat: v.Format, AccessTokenAlgorithm: v.AccessAlg, IDTokenAlgorithm: v.IDAlg}
		if v.Owner != "" {
			u := p.users[v.Owner]
			if u == nil {
				return nil, errors.New("unknown client owner")
			}
			reg.Owner = u
		}
		fixture := oauthtest.ClientFixture{Registration: reg}
		if v.Secret != nil {
			fixture.Secret = *v.Secret
		}
		clients = append(clients, fixture)
		p.clients[v.ID] = v
		for _, raw := range v.Redirects {
			u, _ := url.Parse(raw)
			p.origins[u.Scheme+"://"+u.Host] = true
		}
	}
	var err error
	p.directory, err = oauthtest.NewDirectory(ctx, users, clients, identity.PBKDF2PasswordHasher{Iterations: 1000})
	if err != nil {
		return nil, err
	}
	p.state, err = p.newState()
	if err != nil {
		return nil, err
	}
	p.mux = p.routes()
	return p, nil
}
func (p *provider) newState() (*state, error) {
	c := p.config
	s := &state{forms: map[string]formGrant{}, sessions: map[string]session{}, decisions: map[string]decision{}}
	store, err := oauth2.NewMemoryTokenStore(p.clock, p.directory.ModelLookup())
	if err != nil {
		return nil, err
	}
	lifetime := time.Duration(c.Lifetime) * time.Second
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: p.clock, AccessLifetime: &lifetime})
	if err != nil {
		return nil, err
	}
	gen := generators{clients: map[string]oauth2.TokenGenerator{}}
	for id, v := range p.clients {
		if v.Format == "jwt" {
			g, err := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{Clock: p.clock, SigningKeys: p.keys, Issuer: c.Issuer, Clients: p.directory, Audience: v.Audience, Lifetime: lifetime, UserClaims: userClaims, AllowLoopbackHTTP: true})
			if err != nil {
				return nil, err
			}
			gen.clients[id] = g
		}
	}
	claims := map[string]bool{"sub": true}
	for _, u := range c.Users {
		for k := range u.profile() {
			claims[k] = true
		}
	}
	o := oauth2.AuthorizationServerOptions{Issuer: c.Issuer, AllowLoopbackHTTP: true, Scopes: c.Scopes, ClaimsSupported: slices.Sorted(maps.Keys(claims)), SigningKeys: p.keys, Services: oauth2.ServerServices{Clock: p.clock, Policy: policy, Generator: gen, Clients: p.directory, Tokens: store, AuthorizationCodes: store, RefreshTokens: store}, UserClaims: userClaims}
	if c.Grants["authorization_code"] {
		o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Authenticate: p.authenticate, Consent: p.consent, PKCEOptional: !c.RequirePKCE}
	}
	if c.Grants["client_credentials"] {
		o.ClientCredentials = &oauth2.ClientCredentialsGrant{}
	}
	if c.Grants["refresh_token"] {
		o.RefreshToken = &oauth2.RefreshTokenGrant{}
	}
	if c.Grants["password"] {
		o.Password = &oauth2.PasswordGrant{Authenticate: func(ctx context.Context, _ oauth2.Client, username, password string) (oauth2.User, error) {
			return p.directory.AuthenticateUser(ctx, username, password)
		}}
	}
	o.HandleEndSession = func(_ context.Context, r *http.Request, q oauth2.LogoutRequest) (oauth2.LogoutResult, error) {
		id := cookieID(r, sessionCookie)
		s.mu.Lock()
		defer s.mu.Unlock()
		if row, ok := s.sessions[id]; ok && q.VerifiedSubject != "" && row.user.ID != q.VerifiedSubject {
			return oauth2.LogoutResult{Refused: true}, nil
		}
		delete(s.sessions, id)
		return oauth2.LogoutResult{Headers: http.Header{"Set-Cookie": {p.cookie(sessionCookie, "", -1).String()}}}, nil
	}
	s.server, err = oauth2.NewAuthorizationServer(o)
	return s, err
}
func cookieID(r *http.Request, name string) string {
	v := r.CookiesNamed(name)
	if len(v) != 1 {
		return ""
	}
	return v[0].Value
}
func (p *provider) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(p.config.Issuer, "https://"), SameSite: http.SameSiteLaxMode, MaxAge: maxAge}
}
func (s *state) getSession(r *http.Request) session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[cookieID(r, sessionCookie)]
}
func continuation(prompt oauth2.AuthorizationPrompt) string {
	return "/authorize?" + prompt.Parameters.Encode()
}
func (p *provider) authenticate(ctx context.Context, r *http.Request, q oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
	if u, ok := ctx.Value(adminUserKey{}).(*user); ok {
		now := p.clock()
		return oauth2.AuthenticationResult{User: u, Reauthenticated: true, Authentication: &oauth2.AuthenticationContext{AuthTime: &now}, AuthorizedScope: q.Scope}, nil
	}
	target := continuation(q)
	row := p.state.getSession(r)
	if row.user != nil {
		now := p.clock()
		auth := &oauth2.AuthenticationContext{AuthTime: &row.at}
		age := now.Sub(row.at)
		fresh := age >= 0 && age <= 60*time.Second && row.signedInFor == target
		if oauth2.SatisfiesAuthenticationRequest(q, oauth2.AuthorizationApproval{User: row.user, Authentication: auth, Reauthenticated: fresh}, now) {
			return oauth2.AuthenticationResult{User: row.user, Authentication: auth, Reauthenticated: fresh}, nil
		}
	}
	return oauth2.AuthenticationResult{Interaction: p.formPage("login", view{Return: target})}, nil
}
func (p *provider) consent(_ context.Context, r *http.Request, q oauth2.AuthorizationPrompt, u oauth2.User, scope oauth2.Scope) (oauth2.ConsentResult, error) {
	if p.config.Consent == "auto" {
		return oauth2.ConsentResult{Approved: true}, nil
	}
	target := continuation(q)
	sid := cookieID(r, sessionCookie)
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	id := cookieID(r, "dev_idp_consent")
	d, ok := s.decisions[id]
	delete(s.decisions, id)
	if ok && sid != "" && d.session == sid && d.target == target && p.clock().Before(d.expiry) {
		return oauth2.ConsentResult{Approved: d.approved}, nil
	}
	return oauth2.ConsentResult{Interaction: p.formPage("consent", view{Return: target, Client: q.Client.ClientID(), Scope: scope.String(), User: u.UserID()})}, nil
}

// profile is the user's claims with preferred_username defaulting to the
// sign-in username, as the TypeScript and Rust providers release it.
func (u *user) profile() map[string]any {
	claims := map[string]any{"preferred_username": u.Username}
	maps.Copy(claims, u.Claims)
	return claims
}
