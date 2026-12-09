package oauth2

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"
)

// Client and User identify application models at the protocol boundary.
// Implement these interfaces on the model itself to preserve it in policy hooks.
type Client interface{ ClientID() string }

// User is an application user. UserID returns its stable identifier.
type User interface{ UserID() string }

// Usernamer is an optional interface for a User with a human-readable
// username. Token introspection reports a non-empty Username as username.
type Usernamer interface{ Username() string }

// GrantSubject identifies a client's grant and its optional resource owner.
type GrantSubject struct {
	Client Client
	User   User
	Scope  Scope
}

// Subject returns the sub for this grant. Client and user identifiers must be
// allocated from disjoint namespaces by the application.
func (s GrantSubject) Subject() (string, error) {
	if s.Client == nil || s.Client.ClientID() == "" {
		return "", errors.New("missing client ID")
	}
	id := s.Client.ClientID()
	if s.User == nil {
		return id, nil
	}
	uid := s.User.UserID()
	if uid == "" || uid == id {
		return "", errors.New("invalid or colliding user ID")
	}
	return uid, nil
}

// AccessTokenRequest contains the facts a token generator needs at issue time.
// The grant supplies its clamped expiry and the original authentication event.
type AccessTokenRequest struct {
	GrantSubject
	ExpiresAt      *time.Time
	Resource       string
	Authentication *AuthenticationContext
	Actor          *Actor
	Confirmation   *Confirmation
}

// AuthenticationContext records when and how the user signed in, for auth_time,
// acr and amr.
type AuthenticationContext struct {
	AuthTime *time.Time
	ACR      string
	AMR      []string
}

// Actor is an RFC 8693 act claim: the party acting for the subject, which may
// itself have an actor.
type Actor struct {
	Subject  string `json:"sub"`
	ClientID string `json:"client_id"`
	Actor    *Actor `json:"act,omitempty"`
}

const maxActorChainDepth = 8

// copyActor snapshots an RFC 8693 actor before it crosses a service boundary.
func copyActor(actor *Actor) (*Actor, error) {
	var root *Actor
	dst := &root
	for depth := 0; actor != nil; depth++ {
		if depth >= maxActorChainDepth || actor.Subject == "" || actor.ClientID == "" {
			return nil, errors.New("invalid actor chain")
		}
		*dst = &Actor{Subject: actor.Subject, ClientID: actor.ClientID}
		dst = &(*dst).Actor
		actor = actor.Actor
	}
	return root, nil
}

func sameActor(a, b *Actor) bool {
	for depth := 0; a != nil && b != nil; depth++ {
		if depth >= maxActorChainDepth || a.Subject != b.Subject || a.ClientID != b.ClientID {
			return false
		}
		a, b = a.Actor, b.Actor
	}
	return a == nil && b == nil
}

// Confirmation is a cnf claim. Thumbprint binds the token to a DPoP key.
type Confirmation struct {
	Thumbprint string `json:"jkt"`
}

// TokenGenerator mints credentials independently of their storage and policy.
type TokenGenerator interface {
	GenerateAccessToken(context.Context, AccessTokenRequest) (string, error)
	GenerateRefreshToken(context.Context, GrantSubject) (string, error)
}

// OpaqueTokenGenerator issues random 256-bit URL-safe credentials.
type OpaqueTokenGenerator struct{}

func randomCredential() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// GenerateAccessToken returns 256 random bits as an opaque access token.
func (OpaqueTokenGenerator) GenerateAccessToken(ctx context.Context, request AccessTokenRequest) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if _, err := request.Subject(); err != nil {
		return "", err
	}
	return randomCredential(), nil
}

// GenerateRefreshToken returns 256 random bits as an opaque refresh token. It
// requires a user.
func (OpaqueTokenGenerator) GenerateRefreshToken(ctx context.Context, request GrantSubject) (string, error) {
	if request.User == nil {
		return "", errors.New("refresh token requires a user")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if _, err := request.Subject(); err != nil {
		return "", err
	}
	return randomCredential(), nil
}

// ScopeDecision selects the requested scope, a replacement, or refusal.
// The zero value refuses the request.
type ScopeDecision struct {
	Kind  ScopeDecisionKind
	Scope Scope
}

// ScopeDecisionKind is the outcome of a scope decision.
type ScopeDecisionKind int

const (
	// RejectScope refuses the request with invalid_scope.
	RejectScope ScopeDecisionKind = iota
	// AcceptScope grants the requested scope.
	AcceptScope
	// GrantScope grants ScopeDecision.Scope instead.
	GrantScope
)

// TokenPolicy determines scope, per-token expiry, and the absolute deadline
// for a refresh-token family. A nil deadline means no time limit.
type TokenPolicy interface {
	AcceptedScope(context.Context, GrantSubject) (ScopeDecision, error)
	AccessTokenExpiresAt(context.Context, GrantSubject) (*time.Time, error)
	RefreshTokenExpiresAt(context.Context, GrantSubject) (*time.Time, error)
	RefreshTokenFamilyExpiresAt(context.Context, GrantSubject, time.Time) (*time.Time, error)
}

// TokenPolicyOptions configures NewDefaultTokenPolicy.
type TokenPolicyOptions struct {
	Clock                                              Clock
	AccessLifetime, RefreshLifetime, MaxFamilyLifetime *time.Duration
}

// DefaultTokenPolicy implements fixed lifetimes and accepts the requested scope.
type DefaultTokenPolicy struct {
	now             Clock
	access, refresh time.Duration
	maxFamily       *time.Duration
}

// NewDefaultTokenPolicy returns a policy with fixed lifetimes from o.
func NewDefaultTokenPolicy(o TokenPolicyOptions) (*DefaultTokenPolicy, error) {
	if o.Clock == nil {
		return nil, errors.New("token policy requires a clock")
	}
	p := &DefaultTokenPolicy{now: o.Clock, access: time.Hour, refresh: 14 * 24 * time.Hour}
	if o.AccessLifetime != nil {
		p.access = *o.AccessLifetime
	}
	if o.RefreshLifetime != nil {
		p.refresh = *o.RefreshLifetime
	}
	if p.access < 0 || p.refresh < 0 {
		return nil, errors.New("negative token lifetime")
	}
	if o.MaxFamilyLifetime != nil {
		if *o.MaxFamilyLifetime < p.refresh {
			return nil, errors.New("family lifetime shorter than refresh lifetime")
		}
		p.maxFamily = new(*o.MaxFamilyLifetime)
	}
	return p, nil
}

// AcceptedScope accepts the requested scope.
func (p *DefaultTokenPolicy) AcceptedScope(ctx context.Context, _ GrantSubject) (ScopeDecision, error) {
	if err := ctx.Err(); err != nil {
		return ScopeDecision{}, err
	}
	return ScopeDecision{Kind: AcceptScope}, nil
}

// AccessTokenExpiresAt returns now plus the access token lifetime.
func (p *DefaultTokenPolicy) AccessTokenExpiresAt(ctx context.Context, _ GrantSubject) (*time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return new(p.now().Add(p.access)), nil
}

// RefreshTokenExpiresAt returns now plus the refresh token lifetime, or nil for
// none.
func (p *DefaultTokenPolicy) RefreshTokenExpiresAt(ctx context.Context, _ GrantSubject) (*time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return new(p.now().Add(p.refresh)), nil
}

// RefreshTokenFamilyExpiresAt returns anchor plus the family lifetime, or nil
// for none.
func (p *DefaultTokenPolicy) RefreshTokenFamilyExpiresAt(ctx context.Context, _ GrantSubject, anchor time.Time) (*time.Time, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.maxFamily == nil {
		return nil, nil
	}
	return new(anchor.Add(*p.maxFamily)), nil
}
