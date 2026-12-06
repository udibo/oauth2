package oauth2

import (
	"context"
	"time"
)

// CodeReuseEvent identifies a replay that revoked credentials bound to the
// presenting client and, for a public client, its original PKCE verifier.
type CodeReuseEvent struct {
	CodeHash string
	Client   Client
}

// RefreshFamilyEvent describes a completed family-revocation attempt.
// OnReuse observes replay at the token endpoint. OnRotatedOutRevocation
// observes a sign-out presenting a rotated credential.
type RefreshFamilyEvent struct {
	FamilyID      string
	Client        Client
	User          User
	FamilyRevoked bool
}

// TokenExchangeEvent records the policy inputs established before the
// exchange completed. ExchangedFrom is a hex SHA-256 digest.
type TokenExchangeEvent struct {
	Issued                  bool
	Client                  Client
	User                    User
	SubjectClientID         string
	Actor                   *Actor
	Scope                   Scope
	Resource, ExchangedFrom string
	ExpiresAt               *time.Time
	ErrorCode               string
}

// An audit observer cannot change a protocol outcome after it commits.
func emitGrantEvent[T any](ctx context.Context, observe func(context.Context, T), event T) {
	if observe == nil {
		return
	}
	defer func() { recover() }()
	observe(ctx, event)
}
