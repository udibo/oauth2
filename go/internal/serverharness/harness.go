// Package serverharness builds the Go implementation of the shared harness
// control protocol. The seed contains fixture credentials.
package serverharness

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

type clientID string

func (id clientID) ClientID() string { return string(id) }

type fixtureUser struct {
	ID     string
	Name   string `json:"username"`
	Claims map[string]any
}

func (u fixtureUser) UserID() string   { return u.ID }
func (u fixtureUser) Username() string { return u.Name }

type login struct {
	Actor           *oauth2.Actor
	Reauthenticated bool
	User            string
	Approve         json.RawMessage
	ACR             string
	AMR             []string
	AuthTime        *int64 `json:"auth_time"`
}

func fixtureError(code string) error {
	e, err := oauth2.NewError(oauth2.ErrorOptions{Code: code})
	if err != nil {
		return err
	}
	return e
}

type seed struct {
	Login       login
	SigningKeys []jose.JSONWebKey `json:"signing_keys"`
	Issuer      string
	Options     struct {
		Faults          map[string]*fault
		DropActor       string   `json:"drop_actor"`
		Resources       []string `json:"resource_indicators"`
		DeviceLifetime  int64    `json:"device_code_lifetime"`
		DPoP            bool     `json:"dpop"`
		Nonce           bool     `json:"dpop_nonce"`
		RequirePKCE     *bool    `json:"require_pkce"`
		AccessLifetime  *int64   `json:"access_token_lifetime"`
		RefreshLifetime *int64   `json:"refresh_token_lifetime"`
		ReplayGrace     int64    `json:"refresh_replay_grace"`
	}
	Clock   *int64
	Scopes  []string
	Clients []struct {
		ID, Secret   string
		OwnerID      string             `json:"owner_user_id"`
		LogoutURIs   []string           `json:"post_logout_redirect_uris"`
		RedirectURIs []string           `json:"redirect_uris"`
		AccessFormat string             `json:"access_token_format"`
		AccessAlg    string             `json:"access_token_signed_response_alg"`
		IDAlg        string             `json:"id_token_signed_response_alg"`
		RequireDPoP  bool               `json:"dpop_bound_access_tokens"`
		Grants       []oauth2.GrantType `json:"grant_types"`
	}
	Users []struct {
		fixtureUser
		Password string
	}
}

// Handler swaps the entire server on reset. An in-flight request keeps its
// original seed, registrations and clock.
type Handler struct {
	Origin  string
	mu      sync.RWMutex
	app     http.Handler
	seconds *atomic.Int64
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/__conformance/reset":
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		var seed seed
		if err != nil || json.Unmarshal(body, &seed) != nil {
			http.Error(w, "invalid seed", 400)
			return
		}
		if name := unsupportedOption(body); name != "" {
			http.Error(w, "option "+name+" is not supported by this harness", 400)
			return
		}
		app, clock, err := h.build(r.Context(), seed)
		if err != nil {
			http.Error(w, "unsupported seed", 400)
			return
		}
		h.mu.Lock()
		h.app, h.seconds = app, clock
		h.mu.Unlock()
		w.WriteHeader(204)
	case "/__conformance/clock":
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		var change struct{ Set, Advance *int64 }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&change) != nil || ((change.Set == nil) == (change.Advance == nil) || change.Advance != nil && *change.Advance <= 0) {
			http.Error(w, "invalid clock operation", 400)
			return
		}
		h.mu.RLock()
		defer h.mu.RUnlock()
		if h.seconds == nil {
			w.WriteHeader(409)
			return
		}
		if change.Set != nil {
			h.seconds.Store(*change.Set)
		} else {
			h.seconds.Add(*change.Advance)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{"now": h.seconds.Load()})
	default:
		h.mu.RLock()
		app := h.app
		h.mu.RUnlock()
		if app == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(503)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "not_seeded"})
			return
		}
		app.ServeHTTP(w, r)
	}
}
func (h *Handler) build(ctx context.Context, s seed) (http.Handler, *atomic.Int64, error) {
	clock := new(atomic.Int64)
	clock.Store(1767225600)
	if s.Clock != nil {
		clock.Store(*s.Clock)
	}
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	users := make(map[string]oauth2.User, len(s.Users))
	var userFixtures []oauthtest.UserFixture
	for _, u := range s.Users {
		users[u.ID] = u.fixtureUser
		userFixtures = append(userFixtures, oauthtest.UserFixture{User: u.fixtureUser, Username: u.Name, Password: u.Password})
	}
	var clientFixtures []oauthtest.ClientFixture
	for _, c := range s.Clients {
		owner := users[c.OwnerID]
		if c.OwnerID != "" && owner == nil {
			return nil, nil, errors.New("unknown client owner")
		}
		reg := oauth2.RegisteredClient{Client: clientID(c.ID), Owner: owner, PostLogoutRedirectURIs: c.LogoutURIs, RedirectURIs: c.RedirectURIs, AccessTokenFormat: c.AccessFormat, AccessTokenAlgorithm: c.AccessAlg, IDTokenAlgorithm: c.IDAlg, Public: c.Secret == "", RequireDPoP: c.RequireDPoP, GrantTypes: c.Grants}
		clientFixtures = append(clientFixtures, oauthtest.ClientFixture{Registration: reg, Secret: c.Secret})
	}
	clients, err := oauthtest.NewDirectory(ctx, userFixtures, clientFixtures, identity.PBKDF2PasswordHasher{Iterations: 1000})
	if err != nil {
		return nil, nil, err
	}
	memory, err := oauth2.NewMemoryTokenStore(now, clients.ModelLookup())
	if err != nil {
		return nil, nil, err
	}
	faults := s.Options.Faults
	if err := validateFaults(faults); err != nil {
		return nil, nil, err
	}
	tokens := harnessTokens{memory, faults["token_lookup"], s.Options.DropActor}
	issuer := s.Issuer
	if issuer == "" {
		issuer = h.Origin
	}
	var replay oauth2.DPoPReplayStore
	var nonce oauth2.DPoPNoncePolicy
	if s.Options.DPoP {
		replay = oauth2.NewMemoryDPoPReplayStore(now)
	}
	if s.Options.Nonce {
		value := oauth2.NewVerifier()
		nonce = func(_ context.Context, got string) (bool, string, error) { return value == got, value, nil }
	}
	var active atomic.Pointer[login]
	active.Store(&s.Login)
	approve := func(_ context.Context, _ *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
		var approval oauth2.AuthorizationApproval
		l := active.Load()
		approval.Actor = l.Actor
		approval.User = users[l.User]
		approval.Reauthenticated = l.Reauthenticated
		if approval.User == nil {
			return approval, fixtureError("login_required")
		}
		var mode string
		if json.Unmarshal(l.Approve, &mode) == nil {
			switch mode {
			case "requested":
				approval.Scope = p.Scope
			case "deny":
				if slices.Contains(p.Prompt, "none") {
					return approval, fixtureError("consent_required")
				}
				return approval, fixtureError("access_denied")
			default:
				return approval, fixtureError("access_denied")
			}
		} else {
			var values []string
			if err := json.Unmarshal(l.Approve, &values); err != nil {
				return approval, err
			}
			var err error
			approval.Scope, err = oauth2.NewScope(values...)
			if err != nil {
				return approval, err
			}
		}
		authTime := now()
		if l.AuthTime != nil {
			authTime = time.Unix(*l.AuthTime, 0)
		}
		approval.Authentication = &oauth2.AuthenticationContext{AuthTime: &authTime, ACR: l.ACR, AMR: l.AMR}
		return approval, nil
	}
	var keys *oauth2.SigningKeys
	if len(s.SigningKeys) > 0 {
		keys, err = oauth2.NewSigningKeys(s.SigningKeys...)
		if err != nil {
			return nil, nil, err
		}
	}
	var resourcePolicy oauth2.ResourcePolicy
	if s.Options.Resources != nil {
		resourcePolicy = func(_ context.Context, _ oauth2.GrantSubject, resource string, grant oauth2.GrantType) (bool, error) {
			return resource == "" || slices.Contains(s.Options.Resources, resource), nil
		}
	}
	var password *oauth2.PasswordGrant
	var exchange *oauth2.TokenExchangeGrant
	granted := map[oauth2.GrantType]bool{}
	for _, c := range s.Clients {
		for _, g := range c.Grants {
			granted[g] = true
		}
	}
	for _, c := range s.Clients {
		if slices.Contains(c.Grants, "password") {
			password = &oauth2.PasswordGrant{Authenticate: func(ctx context.Context, _ oauth2.Client, name, pw string) (oauth2.User, error) {
				return clients.AuthenticateUser(ctx, name, pw)
			}}
		}
		if slices.Contains(c.Grants, oauth2.TokenExchangeGrantType) {
			exchange = &oauth2.TokenExchangeGrant{MayAct: func(ctx context.Context, e oauth2.TokenExchangeContext) (bool, error) {
				reg, err := clients.LookupClient(ctx, e.Client.ClientID())
				return reg != nil && slices.Contains(reg.GrantTypes, oauth2.TokenExchangeGrantType), err
			}}
		}
	}
	s.Users, s.Clients = nil, nil
	options := oauth2.AuthorizationServerOptions{
		Password: password, TokenExchange: exchange, SigningKeys: keys,
		EndSession: func(_ context.Context, _ *http.Request, subject string) error {
			old := active.Load()
			if old.User == subject {
				active.CompareAndSwap(old, &login{})
			}
			return nil
		},
		UserClaims: userClaims(users, faults["user_claims"]),
		Replay:     replay, Nonce: nonce, Issuer: issuer, AllowLoopbackHTTP: true, Scopes: s.Scopes,
		Services: oauth2.ServerServices{Clock: now, ResourcePolicy: resourcePolicy, Tokens: tokens, Clients: harnessClients{clients, faults["client_lookup"]}, AuthorizationCodes: tokens, DeviceCodes: tokens, RefreshTokens: tokens},
	}
	if granted[oauth2.DeviceCodeGrantType] {
		lifetime := 30 * time.Minute
		if s.Options.DeviceLifetime != 0 {
			lifetime = time.Duration(s.Options.DeviceLifetime) * time.Second
		}
		options.DeviceCode = &oauth2.DeviceCodeGrant{VerificationURI: strings.TrimRight(issuer, "/") + "/verify", Lifetime: lifetime}
	}
	if granted[oauth2.AuthorizationCodeGrantType] {
		options.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: approve, PKCEOptional: s.Options.RequirePKCE != nil && !*s.Options.RequirePKCE}
	}
	if granted[oauth2.RefreshTokenGrantType] {
		options.RefreshToken = &oauth2.RefreshTokenGrant{ReplayGrace: time.Duration(s.Options.ReplayGrace) * time.Second}
	}
	if granted[oauth2.ClientCredentialsGrantType] {
		options.ClientCredentials = &oauth2.ClientCredentialsGrant{}
	}
	if f := faults["can_introspect"]; f != nil {
		options.CanIntrospect = func(context.Context, *oauth2.AuthenticatedClient, *oauth2.Token, oauth2.TokenHint) (bool, error) {
			return true, f.strike()
		}
	}
	if f := faults["introspection_claims"]; f != nil {
		options.IntrospectionClaims = func(context.Context, *oauth2.Token) (map[string]any, error) { return nil, f.strike() }
	}
	seconds := func(v *int64) *time.Duration {
		if v == nil {
			return nil
		}
		return new(time.Duration(*v) * time.Second)
	}
	if f := faults["token_policy"]; f != nil || s.Options.AccessLifetime != nil || s.Options.RefreshLifetime != nil {
		policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now, AccessLifetime: seconds(s.Options.AccessLifetime), RefreshLifetime: seconds(s.Options.RefreshLifetime)})
		if err != nil {
			return nil, nil, err
		}
		options.Services.Policy = policy
		if f != nil {
			options.Services.Policy = harnessPolicy{policy, f}
		}
	}
	if keys == nil {
		options.EndSession = nil
	}
	server, err := oauth2.NewAuthorizationServer(options)
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/", server)
	mux.HandleFunc("POST /__conformance/login", func(w http.ResponseWriter, r *http.Request) {
		var next login
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&next) != nil || next.User != "" && users[next.User] == nil {
			http.Error(w, "invalid login", 400)
			return
		}
		active.Store(&next)
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /__conformance/device", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			UserCode string `json:"user_code"`
			User     string
			Approve  json.RawMessage
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&in) != nil || in.UserCode == "" {
			http.Error(w, "invalid device decision", 400)
			return
		}
		if in.User == "" {
			in.User = active.Load().User
		}
		user := users[in.User]
		if user == nil {
			http.Error(w, "missing device user", 400)
			return
		}
		key := oauth2.ByUserCode(in.UserCode)
		var mode string
		var err error
		if json.Unmarshal(in.Approve, &mode) == nil && mode == "deny" {
			err = tokens.DenyDevice(r.Context(), key)
		} else {
			var scope oauth2.Scope
			if mode != "requested" {
				var values []string
				if json.Unmarshal(in.Approve, &values) != nil || values == nil {
					http.Error(w, "invalid device approval", 400)
					return
				}
				scope, err = oauth2.NewScope(values...)
				if err != nil {
					http.Error(w, "invalid device scope", 400)
					return
				}
			}
			err = tokens.ApproveDevice(r.Context(), key, user, scope)
		}
		if err != nil {
			http.Error(w, "invalid device decision", 400)
			return
		}
		w.WriteHeader(204)
	})
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth2.RequestToken(r.Context())
		var sub any
		if token.User != nil {
			sub = token.User.UserID()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": token.Client.ClientID(), "sub": sub, "scope": token.Scope.String()})
	})
	var resource http.Handler
	if replay != nil {
		resource, err = oauth2.DPoPHandler(tokens, now, nil, next, h.Origin, replay)
		if err != nil {
			return nil, nil, err
		}
	} else {
		resource = oauth2.BearerHandler(tokens, now, nil, next)
	}
	mux.Handle("/__resource", resource)
	mux.Handle("/__resource/bearer-only", oauth2.BearerHandler(tokens, now, nil, next))
	return mux, clock, nil
}

var supportedOptions = map[string]bool{"faults": true, "drop_actor": true, "resource_indicators": true, "device_code_lifetime": true, "dpop": true, "dpop_nonce": true, "require_pkce": true, "access_token_lifetime": true, "refresh_token_lifetime": true, "refresh_replay_grace": true}

// unsupportedOption names a seed option this harness would otherwise ignore;
// HARNESS.md makes an unknown option an error.
func unsupportedOption(body []byte) string {
	var raw struct{ Options map[string]json.RawMessage }
	if json.Unmarshal(body, &raw) != nil {
		return ""
	}
	for _, name := range slices.Sorted(maps.Keys(raw.Options)) {
		if !supportedOptions[name] {
			return name
		}
	}
	return ""
}

// userClaims gives both the ID token and UserInfo the seeded profile claims
// the scope allows, plus the recorded amr, as the TypeScript harness does.
func userClaims(users map[string]oauth2.User, f *fault) oauth2.UserClaims {
	return func(_ context.Context, sub oauth2.GrantSubject, auth *oauth2.AuthenticationContext) (map[string]any, error) {
		if f != nil {
			if err := f.strike(); err != nil {
				return nil, err
			}
		}
		out := map[string]any{}
		if sub.User == nil {
			return out, nil
		}
		profile, _ := users[sub.User.UserID()].(fixtureUser)
		for key, required := range map[string]string{"name": "profile", "email": "email", "email_verified": "email"} {
			if v, ok := profile.Claims[key]; ok && sub.Scope.Has(required) {
				out[key] = v
			}
		}
		if auth != nil && len(auth.AMR) > 0 {
			out["amr"] = auth.AMR
		}
		return out, nil
	}
}
