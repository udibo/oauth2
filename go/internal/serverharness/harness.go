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

type seed struct {
	Issuer  string
	Options struct {
		DPoP  bool `json:"dpop"`
		Nonce bool `json:"dpop_nonce"`
	}
	Clock   *int64
	Scopes  []string
	Clients []struct {
		ID, Secret  string
		RequireDPoP bool     `json:"dpop_bound_access_tokens"`
		Grants      []string `json:"grant_types"`
	}
	Users []struct{ ID string }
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
		clients[c.ID] = storedClient{registration: oauth2.RegisteredClient{Client: clientID(c.ID), Public: c.Secret == "", RequireDPoP: c.RequireDPoP, GrantTypes: slices.Clone(c.Grants)}, hash: sha256.Sum256([]byte(c.Secret))}
	}
	for _, u := range s.Users {
		if _, ok := clients[u.ID]; ok {
			return nil, nil, errors.New("colliding client and user IDs")
		}
	}
	tokens, err := oauth2.NewMemoryTokenStore(now, oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return clients[id].registration.Client, nil }, User: func(context.Context, string) (oauth2.User, error) { return nil, nil }})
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
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Replay: replay, Nonce: nonce, Issuer: issuer, AllowLoopbackHTTP: true, Scopes: s.Scopes, Services: oauth2.ServerServices{Clock: now, Tokens: tokens, Clients: clients}, ClientCredentials: &oauth2.ClientCredentialsGrant{}})
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/", server)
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
