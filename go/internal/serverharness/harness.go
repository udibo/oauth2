// Package serverharness builds the Go implementation of the shared harness
// control protocol. The seed contains fixture credentials.
package serverharness

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

type clientID string

func (id clientID) ClientID() string { return string(id) }

type storedClient struct {
	registration oauth2.RegisteredClient
	hash         [32]byte
}
type registrations map[string]storedClient

func (m registrations) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	v, ok := m[id]
	if !ok {
		return nil, nil
	}
	return &v.registration, nil
}
func (m registrations) VerifyClientSecret(_ context.Context, c oauth2.Client, secret string) (bool, error) {
	v, ok := m[c.ClientID()]
	h := sha256.Sum256([]byte(secret))
	return ok && subtle.ConstantTimeCompare(v.hash[:], h[:]) == 1, nil
}

type fixtureUser struct {
	ID, Username, Password string
	Claims                 map[string]any
}

func (u fixtureUser) UserID() string { return u.ID }

type login struct {
	User     string
	Approve  json.RawMessage
	ACR      string
	AMR      []string
	AuthTime *int64 `json:"auth_time"`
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
		Resources      []string `json:"resource_indicators"`
		DeviceLifetime int64    `json:"device_code_lifetime"`
		DeviceInterval int64    `json:"device_code_interval"`
		DPoP           bool     `json:"dpop"`
		Nonce          bool     `json:"dpop_nonce"`
	}
	Clock   *int64
	Scopes  []string
	Clients []struct {
		ID, Secret   string
		LogoutURIs   []string `json:"post_logout_redirect_uris"`
		RedirectURIs []string `json:"redirect_uris"`
		AccessFormat string   `json:"access_token_format"`
		AccessAlg    string   `json:"access_token_signed_response_alg"`
		IDAlg        string   `json:"id_token_signed_response_alg"`
		RequireDPoP  bool     `json:"dpop_bound_access_tokens"`
		Grants       []string `json:"grant_types"`
	}
	Users []fixtureUser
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
		var seed seed
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&seed) != nil {
			http.Error(w, "invalid seed", 400)
			return
		}
		app, clock, err := h.build(seed)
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
func (h *Handler) build(s seed) (http.Handler, *atomic.Int64, error) {
	clock := new(atomic.Int64)
	clock.Store(1767225600)
	if s.Clock != nil {
		clock.Store(*s.Clock)
	}
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	clients := registrations{}
	for _, c := range s.Clients {
		if _, ok := clients[c.ID]; ok || c.ID == "" {
			return nil, nil, errors.New("invalid client ID")
		}
		clients[c.ID] = storedClient{registration: oauth2.RegisteredClient{Client: clientID(c.ID), PostLogoutRedirectURIs: c.LogoutURIs, RedirectURIs: c.RedirectURIs, AccessTokenFormat: c.AccessFormat, AccessTokenAlgorithm: c.AccessAlg, IDTokenAlgorithm: c.IDAlg, Public: c.Secret == "", RequireDPoP: c.RequireDPoP, GrantTypes: slices.Clone(c.Grants)}, hash: sha256.Sum256([]byte(c.Secret))}
	}
	users := map[string]oauth2.User{}
	for _, u := range s.Users {
		if _, ok := clients[u.ID]; ok || u.ID == "" || users[u.ID] != nil {
			return nil, nil, errors.New("invalid or colliding user ID")
		}
		users[u.ID] = u
	}
	tokens, err := oauth2.NewMemoryTokenStore(now, oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return clients[id].registration.Client, nil }, User: func(_ context.Context, id string) (oauth2.User, error) { return users[id], nil }})
	if err != nil {
		return nil, nil, err
	}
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
		approval.User = users[l.User]
		if approval.User == nil {
			return approval, fixtureError("login_required")
		}
		var mode string
		if json.Unmarshal(l.Approve, &mode) == nil {
			switch mode {
			case "requested":
				approval.Scope = slices.Clone(p.Scope)
			case "deny":
				if slices.Contains(p.Prompt, "none") {
					return approval, fixtureError("consent_required")
				}
				return approval, fixtureError("access_denied")
			default:
				return approval, fixtureError("access_denied")
			}
		} else if err := json.Unmarshal(l.Approve, &approval.Scope); err != nil {
			return approval, err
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
		resourcePolicy = func(_ context.Context, _ oauth2.GrantSubject, resource, grant string) (bool, error) {
			return resource == "" || slices.Contains(s.Options.Resources, resource), nil
		}
	}
	var password *oauth2.PasswordGrant
	var exchange *oauth2.TokenExchangeGrant
	for _, c := range s.Clients {
		if slices.Contains(c.Grants, "password") {
			password = &oauth2.PasswordGrant{Authenticate: func(_ context.Context, _ oauth2.Client, name, pw string) (oauth2.User, error) {
				presented := sha256.Sum256([]byte(pw))
				for _, u := range s.Users {
					stored := sha256.Sum256([]byte(u.Password))
					if subtle.ConstantTimeCompare(stored[:], presented[:]) == 1 && u.Username == name {
						return users[u.ID], nil
					}
				}
				return nil, nil
			}}
		}
		if slices.Contains(c.Grants, oauth2.TokenExchangeGrantType) {
			exchange = &oauth2.TokenExchangeGrant{MayAct: func(_ context.Context, e oauth2.TokenExchangeContext) (bool, error) {
				return slices.Contains(clients[e.Client.ClientID()].registration.GrantTypes, oauth2.TokenExchangeGrantType), nil
			}}
		}
	}
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Password: password, TokenExchange: exchange, SigningKeys: keys,
		EndSession: func(_ context.Context, _ *http.Request, subject string) error {
			old := active.Load()
			if old.User == subject {
				active.CompareAndSwap(old, &login{})
			}
			return nil
		},
		UserInfoClaims: func(_ context.Context, u oauth2.User, scope []string) (map[string]any, error) {
			profile := users[u.UserID()].(fixtureUser)
			out := map[string]any{}
			for key, required := range map[string]string{"name": "profile", "email": "email", "email_verified": "email"} {
				if v, ok := profile.Claims[key]; ok && slices.Contains(scope, required) {
					out[key] = v
				}
			}
			return out, nil
		}, Replay: replay, Nonce: nonce, Issuer: issuer, AllowLoopbackHTTP: true, Scopes: s.Scopes,
		Services:          oauth2.ServerServices{Clock: now, ResourcePolicy: resourcePolicy, Tokens: tokens, Clients: clients, AuthorizationCodes: tokens, DeviceCodes: tokens, RefreshTokens: tokens},
		DeviceCode:        &oauth2.DeviceCodeGrant{VerificationURI: strings.TrimRight(issuer, "/") + "/verify", Lifetime: time.Duration(s.Options.DeviceLifetime) * time.Second, Interval: time.Duration(s.Options.DeviceInterval) * time.Second},
		AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: approve}, RefreshToken: &oauth2.RefreshTokenGrant{}, ClientCredentials: &oauth2.ClientCredentialsGrant{},
	})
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
			var scope []string
			if mode != "requested" {
				if json.Unmarshal(in.Approve, &scope) != nil || scope == nil {
					http.Error(w, "invalid device approval", 400)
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
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": token.Client.ClientID(), "sub": sub, "scope": strings.Join(token.Scope, " ")})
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
	return mux, clock, nil
}
