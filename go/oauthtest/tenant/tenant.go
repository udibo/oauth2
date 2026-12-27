// Package tenant provides an in-process Udibo Identity tenant for testing Go
// clients and resource servers against real OAuth credentials.
package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

// Options configures New. Issuer must be an HTTPS origin and Clock is required.
type Options struct {
	Issuer      string
	Clock       oauth2.Clock
	SigningKeys *oauth2.SigningKeys
}

// User is a fake tenant user.
type User struct {
	UserMetadata              map[string]json.RawMessage
	HasPassword               *bool
	ID, Username, Name, Email string
	EmailVerified             *bool
	Permissions               []string
}

// UserID returns the user's ID.
func (u User) UserID() string { return u.ID }

// Client is a fake tenant client registration.
type Client struct {
	ThirdParty                                                       bool
	ID, Secret, AccessTokenFormat, Audience                          string
	RedirectURIs, PostLogoutRedirectURIs, Scopes, MachinePermissions []string
	Grants                                                           []oauth2.GrantType
}
type clientID string

func (c clientID) ClientID() string { return string(c) }

// Organization is a fake tenant organization.
type Organization struct{ ID, Slug, Name string }

// Membership is a user's roles and permissions in an organization.
type Membership struct{ Roles, Permissions []string }

// Subject is the user or organization a grant is for. Type is "user" or
// "organization".
type Subject struct{ Type, ID string }

// Grant gives Subject Permissions on Resource, under Role.
type Grant struct {
	Resource    oauth2.CheckResource
	Subject     Subject
	Permissions []string
	Role        string
}

// TokenRequest describes the access token IssueAccessToken mints.
type TokenRequest struct {
	UserID, ClientID, OrganizationID string
	Scope                            oauth2.Scope
}

// Tenant is an in-memory fake of a Udibo tenant for testing applications that
// use the Udibo identity service. Create one with New.
type Tenant struct {
	organizationState
	links          map[string]accountLink
	linkOrder      []string
	userMetadata   map[string]map[string]json.RawMessage
	chosen         chosenUser
	sessions       *browserStore
	issuer         string
	directory      *oauthtest.Directory
	services       oauth2.ServerServices
	server         *oauth2.AuthorizationServer
	api            http.Handler
	mu             sync.RWMutex
	users          map[string]User
	clients        map[string]Client
	orgs           map[string]Organization
	orgOrder       []string
	members        map[string]map[string]Membership
	types, removed map[string]bool
	grants         []storedGrant
	roles          map[string]OrganizationRole
	roleIDs        map[string]string
}

// New starts a fake tenant at o.Issuer.
func New(ctx context.Context, o Options) (*Tenant, error) {
	if o.Clock == nil {
		return nil, errors.New("tenant requires a clock")
	}
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || o.Issuer != u.Scheme+"://"+u.Host {
		return nil, errors.New("tenant requires a public HTTPS origin")
	}
	d, err := oauthtest.NewDirectory(ctx, nil, nil, identity.PBKDF2PasswordHasher{Iterations: 1000})
	if err != nil {
		return nil, err
	}
	store, err := oauth2.NewMemoryTokenStore(o.Clock, d.ModelLookup())
	if err != nil {
		return nil, err
	}
	keys := o.SigningKeys
	if keys == nil {
		k, err := oauth2.GenerateSigningKey("ES256")
		if err != nil {
			return nil, err
		}
		keys, err = oauth2.NewSigningKeys(k)
		if err != nil {
			return nil, err
		}
	}
	t := &Tenant{organizationState: newOrganizationState(), links: map[string]accountLink{}, userMetadata: map[string]map[string]json.RawMessage{}, issuer: o.Issuer, directory: d, users: map[string]User{}, clients: map[string]Client{}, orgs: map[string]Organization{}, members: map[string]map[string]Membership{}, types: map[string]bool{}, removed: map[string]bool{}, roles: map[string]OrganizationRole{}, roleIDs: map[string]string{}}
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: o.Clock})
	if err != nil {
		return nil, err
	}
	g, err := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{Issuer: o.Issuer, Clock: o.Clock, Clients: d, SigningKeys: keys, UserClaims: t.accessClaims})
	if err != nil {
		return nil, err
	}
	t.sessions = newBrowserStore(store, o.Clock)
	t.services = oauth2.ServerServices{Clients: d, Tokens: t.sessions, AuthorizationCodes: t.sessions, RefreshTokens: t.sessions, Clock: o.Clock, Policy: tenantPolicy{policy, t}, Generator: tenantGenerator{g, t}}
	t.server, err = oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: o.Issuer, SigningKeys: keys, Services: t.services, AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: t.approve}, RefreshToken: &oauth2.RefreshTokenGrant{}, IsPublicSuffix: oauth2.IsPublicSuffix, Scopes: []string{"openid", "profile", "email", "offline_access", "identity:organizations:read", "identity:organizations:write"}, UserClaims: t.issuedClaims, IntrospectionClaims: t.introspect, CanIntrospect: ownTokens, ClientCredentials: &oauth2.ClientCredentialsGrant{},
		Endpoints:      map[oauth2.ServerEndpoint]string{oauth2.EndpointAuthorization: "/api/oauth2/authorize", oauth2.EndpointToken: "/api/oauth2/token", oauth2.EndpointRevocation: "/api/oauth2/revoke", oauth2.EndpointIntrospection: "/api/oauth2/introspect", oauth2.EndpointUserInfo: "/api/oauth2/userinfo", oauth2.EndpointJWKS: "/api/oauth2/jwks"},
		UserInfoClaims: t.userInfo})
	if err != nil {
		return nil, err
	}
	t.api = oauth2.BearerHandler(t.sessions, o.Clock, nil, http.HandlerFunc(t.resource))
	return t, nil
}

type tenantPolicy struct {
	oauth2.TokenPolicy
	t *Tenant
}

func (p tenantPolicy) AcceptedScope(ctx context.Context, sub oauth2.GrantSubject) (oauth2.ScopeDecision, error) {
	if sub.User != nil {
		return p.TokenPolicy.AcceptedScope(ctx, sub)
	}
	p.t.mu.RLock()
	defer p.t.mu.RUnlock()
	allowed, err := oauth2.NewScope(p.t.clients[sub.Client.ClientID()].Scopes...)
	if err != nil {
		return oauth2.ScopeDecision{}, err
	}

	if !allowed.Contains(sub.Scope) {
		return oauth2.ScopeDecision{}, nil
	}
	return oauth2.ScopeDecision{Kind: oauth2.AcceptScope}, nil
}

// Issuer returns the fake tenant's issuer URL.
func (t *Tenant) Issuer() string { return t.issuer }

// AddUser adds a user.
func (t *Tenant) AddUser(ctx context.Context, u User) error {
	if u.ID == "" || u.Username == "" {
		return errors.New("tenant user requires an ID and username")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, other := range t.users {
		if other.Username == u.Username {
			return errors.New("duplicate username")
		}
	}
	m, err := metadataSnapshot(u.UserMetadata)
	if err != nil {
		return err
	}
	u.UserMetadata = nil
	if u.HasPassword != nil {
		u.HasPassword = new(*u.HasPassword)
	}
	u.Permissions = slices.Clone(u.Permissions)
	if u.EmailVerified != nil {
		u.EmailVerified = new(*u.EmailVerified)
	}
	if err := t.directory.AddUser(ctx, oauthtest.UserFixture{User: u, Username: u.Username}); err != nil {
		return err
	}
	t.users[u.ID] = u
	t.userMetadata[u.ID] = m
	return nil
}

// AddClient registers a client.
func (t *Tenant) AddClient(ctx context.Context, c Client) error {
	if c.Grants == nil {
		c.Grants = []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType}
	}
	if slices.Contains(c.Grants, oauth2.ClientCredentialsGrantType) && c.Scopes == nil {
		return errors.New("machine client requires an explicit scope allowlist")
	}
	if c.AccessTokenFormat == "" {
		c.AccessTokenFormat = "opaque"
	}
	if c.AccessTokenFormat != "opaque" && c.AccessTokenFormat != "jwt" {
		return errors.New("unknown access token format")
	}
	c.Scopes = slices.Clone(c.Scopes)
	c.MachinePermissions = slices.Clone(c.MachinePermissions)
	for _, sc := range c.Scopes {
		if sc != "identity:organizations:read" && sc != "identity:organizations:write" {
			return errors.New("unknown machine scope")
		}
	}
	reg := oauth2.RegisteredClient{Client: clientID(c.ID), Public: c.Secret == "", GrantTypes: c.Grants, RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, AccessTokenFormat: c.AccessTokenFormat}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.directory.AddClient(ctx, oauthtest.ClientFixture{Registration: reg, Secret: c.Secret}); err != nil {
		return err
	}
	c.Secret = ""
	c.Grants = slices.Clone(c.Grants)
	c.RedirectURIs = slices.Clone(c.RedirectURIs)
	c.PostLogoutRedirectURIs = slices.Clone(c.PostLogoutRedirectURIs)
	t.clients[c.ID] = c
	return nil
}

// AddOrganization adds an organization.
func (t *Tenant) AddOrganization(o Organization) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if o.ID == "" || o.Slug == "" || t.orgs[o.ID].ID != "" {
		return errors.New("invalid or duplicate organization")
	}
	for _, other := range t.orgs {
		if other.Slug == o.Slug {
			return errors.New("duplicate organization slug")
		}
	}
	if o.Name == "" {
		o.Name = o.Slug
	}
	t.storeOrganization(o, nil)
	t.members[o.ID] = map[string]Membership{}
	t.orgOrder = append(t.orgOrder, o.ID)
	return nil
}

// AddMember adds user to org with m's roles and permissions, or updates an
// existing member.
func (t *Tenant) AddMember(org, user string, m Membership) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.orgs[org].ID == "" || t.users[user].ID == "" {
		return errors.New("unknown membership organization or user")
	}
	if len(m.Roles) == 0 {
		m.Roles = []string{"member"}
	}
	m.Permissions = slices.Clone(m.Permissions)
	t.resetSeats(org, user)
	delete(t.members[org], user)
	for _, role := range m.Roles {
		t.acceptSeat(org, user, role, "")
	}
	m.Roles = t.members[org][user].Roles
	t.members[org][user] = m
	return nil
}

// RemoveMember removes user from org and their assignments there.
func (t *Tenant) RemoveMember(org, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resetSeats(org, user)
	t.clearAssignments(org, user)
	delete(t.members[org], user)
}

// RegisterResourceType allows grants on resources of typ.
func (t *Tenant) RegisterResourceType(typ string) error {
	if typ == "" {
		return errors.New("empty resource type")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.types[typ] = true
	return nil
}

// DeregisterPermission makes p unknown, so grants of it are refused and checks
// of it fail.
func (t *Tenant) DeregisterPermission(p string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.removed[p] = true
}

// Grant gives a user or organization permissions on a resource.
func (t *Tenant) Grant(g Grant) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.types[g.Resource.Type] || g.Resource.ID == "" || len(g.Permissions) == 0 || g.Subject.ID == "" {
		return errors.New("invalid resource grant")
	}
	switch g.Subject.Type {
	case "user":
		if t.users[g.Subject.ID].ID == "" {
			return errors.New("unknown grant user")
		}
	case "organization":
		if t.orgs[g.Subject.ID].ID == "" {
			return errors.New("unknown grant organization")
		}
	default:
		return errors.New("unknown subject type")
	}
	for _, v := range g.Permissions {
		if v == "" || t.removed[v] {
			return errors.New("unregistered permission")
		}
	}
	g.Permissions = slices.Clone(g.Permissions)
	if g.Role == "" {
		g.Role = resourceRoleSlug(g.Permissions)
	}
	if !builtIn(g.Role) && t.roleIDs[g.Role] == "" {
		t.roleIDs[g.Role] = newID()
	}
	t.grants = append(t.grants, storedGrant{g, newID()})
	return nil
}

type issueOrg struct{}

// IssueAccessToken mints an access token for a user and client without a
// browser, for API tests.
func (t *Tenant) IssueAccessToken(ctx context.Context, r TokenRequest) (string, error) {
	t.mu.RLock()
	user, uok := t.users[r.UserID]
	c, cok := t.clients[r.ClientID]
	org := r.OrganizationID
	if org != "" {
		if _, ok := t.members[org][r.UserID]; !ok {
			t.mu.RUnlock()
			return "", errors.New("user is not a member of requested organization")
		}
	} else {
		org = t.soleOrganization(r.UserID)
	}
	t.mu.RUnlock()
	if !uok || !cok {
		return "", errors.New("unknown tenant user or client")
	}
	if !r.Scope.Present() {
		r.Scope, _ = oauth2.NewScope("openid")
	}
	ctx = context.WithValue(ctx, issueOrg{}, org)
	token, err := t.services.GenerateToken(ctx, oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{User: user, Client: clientID(c.ID), Scope: r.Scope}}, oauth2.TokenGenerationOptions{})
	if err != nil {
		return "", err
	}
	if org != "" {
		raw, _ := json.Marshal(org)
		token.Claims = map[string]json.RawMessage{"org_id": raw}
	}
	if err = t.services.Tokens.Save(ctx, *token); err != nil {
		return "", err
	}
	return token.AccessToken.Expose(), nil
}
func orgFromContext(ctx context.Context) string {
	if state := loginContext(ctx); state != nil {
		return state.org
	}
	org, _ := ctx.Value(issueOrg{}).(string)
	return org
}
func (t *Tenant) accessClaims(ctx context.Context, s oauth2.GrantSubject, _ *oauth2.AuthenticationContext) (map[string]any, error) {
	if s.User == nil {
		return nil, nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.claims(s.User.UserID(), orgFromContext(ctx)), nil
}
func (t *Tenant) issuedClaims(ctx context.Context, s oauth2.GrantSubject, _ *oauth2.AuthenticationContext) (map[string]any, error) {
	if s.User == nil {
		return nil, nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	u := t.users[s.User.UserID()]
	out := t.claims(u.ID, orgFromContext(ctx))
	delete(out, "permissions")
	if s.Scope.Has("profile") {
		out["preferred_username"] = u.Username
		if u.Name != "" {
			out["name"] = u.Name
		}
	}
	if s.Scope.Has("email") && u.Email != "" {
		out["email"] = u.Email
		out["email_verified"] = u.EmailVerified == nil || *u.EmailVerified
	}
	return out, nil
}
func tokenOrg(t *oauth2.Token) string {
	var org string
	if t != nil {
		_ = json.Unmarshal(t.Claims["org_id"], &org)
	}
	return org
}
func (t *Tenant) userInfo(ctx context.Context, u oauth2.User, _ oauth2.Scope) (map[string]any, error) {
	tok, _ := oauth2.RequestToken(ctx)
	t.mu.RLock()
	defer t.mu.RUnlock()
	user := t.users[u.UserID()]
	claims := t.claims(user.ID, tokenOrg(tok))
	delete(claims, "permissions")
	claims["preferred_username"] = user.Username
	if user.Name != "" {
		claims["name"] = user.Name
	}
	if user.Email != "" {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified == nil || *user.EmailVerified
	}
	return claims, nil
}
func (t *Tenant) claims(user, org string) map[string]any {
	p := t.permissions(user, org, nil)
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := map[string]any{"permissions": keys}
	if m, ok := t.members[org][user]; ok {
		out["org_id"] = org
		out["org_slug"] = t.orgs[org].Slug
		out["org_roles"] = slices.Clone(m.Roles)
	}
	return out
}
func (t *Tenant) permissions(user, org string, res *oauth2.CheckResource) map[string]bool {
	held := map[string]bool{}
	add := func(ps []string) {
		for _, p := range ps {
			if !t.removed[p] {
				held[p] = true
			}
		}
	}
	add(t.users[user].Permissions)
	if res == nil {
		add(t.members[org][user].Permissions)
		for k := range t.assignments {
			if k.org == org && k.user == user {
				add(t.roles[k.role].Permissions)
			}
		}
		return held
	}
	for _, g := range t.grants {
		if g.Resource != *res {
			continue
		}
		_, member := t.members[g.Subject.ID][user]
		if g.Subject.Type == "user" && g.Subject.ID == user || g.Subject.Type == "organization" && member {
			add(g.Permissions)
		}
	}
	return held
}

type tenantGenerator struct {
	oauth2.TokenGenerator
	t *Tenant
}

func (g tenantGenerator) GenerateAccessToken(ctx context.Context, r oauth2.AccessTokenRequest) (string, error) {
	if r.Resource == "" {
		g.t.mu.RLock()
		r.Resource = g.t.clients[r.Client.ClientID()].Audience
		g.t.mu.RUnlock()
	}
	return g.TokenGenerator.GenerateAccessToken(ctx, r)
}

func (t *Tenant) introspect(_ context.Context, token *oauth2.Token) (map[string]any, error) {
	if token.User == nil {
		return nil, nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.claims(token.User.UserID(), tokenOrg(token)), nil
}

func ownTokens(_ context.Context, client *oauth2.AuthenticatedClient, tok *oauth2.Token, _ oauth2.TokenHint) (bool, error) {
	return tok.Client != nil && tok.Client.ClientID() == client.Registration.Client.ClientID(), nil
}
