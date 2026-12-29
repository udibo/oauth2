package oauth2

import (
	"context"
	"errors"
	"time"
)

// RefreshTokenGrant rotates each refresh token atomically. Authenticated reuse
// of a spent token revokes its family.
type RefreshTokenGrant struct {
	// ResourceIndicators permits refresh of a bound token without repeating
	// the resource policy. Nil inherits the server's resource configuration.
	ResourceIndicators *bool
	// ReplayGrace allows an already-rotated token to be refused without
	// revoking a still-live family during the configured retry window.
	ReplayGrace time.Duration
	OnReuse     func(context.Context, RefreshFamilyEvent)
}

// GrantType returns RefreshTokenGrantType.
func (RefreshTokenGrant) GrantType() GrantType { return RefreshTokenGrantType }

// Exchange rotates a refresh token and issues a new token pair, revoking the
// family when a rotated-out token is replayed.
func (g RefreshTokenGrant) Exchange(ctx context.Context, s ServerServices, c *AuthenticatedClient, r GrantRequest) (*Token, error) {
	store := s.RefreshTokens
	value := r.Form.Get("refresh_token")
	if value == "" {
		return nil, oauthFailure("invalid_request")
	}
	if IsSecretPlaceholder(value) {
		return nil, oauthFailure("invalid_grant")
	}
	bound := func(t *Token) bool {
		return t != nil && t.Refresh != nil && t.User != nil && t.Client != nil && t.Client.ClientID() == c.Registration.Client.ClientID() && (t.Confirmation == nil || r.Confirmation != nil && t.Confirmation.Thumbprint == r.Confirmation.Thumbprint)
	}
	old, err := store.GetRefreshToken(ctx, value)
	if err != nil {
		return nil, err
	}
	if old == nil {
		spent, err := store.GetRevokedRefreshToken(ctx, value)
		if err != nil {
			return nil, err
		}
		if bound(spent) && spent.Refresh.FamilyID != "" {
			grace, err := g.withinGrace(ctx, s, spent, value)
			if err != nil {
				return nil, err
			}
			if grace {
				return nil, oauthFailure("invalid_grant")
			}
			revoked, err := store.RevokeFamily(ctx, spent.Refresh.FamilyID)
			if err != nil {
				return nil, err
			}
			emitGrantEvent(ctx, g.OnReuse, RefreshFamilyEvent{FamilyID: spent.Refresh.FamilyID, Client: spent.Client, User: spent.User, FamilyRevoked: revoked})
		}
		return nil, oauthFailure("invalid_grant")
	}
	if !bound(old) || StoredExpired(s.Clock(), old.Refresh.ExpiresAt, 0) {
		return nil, oauthFailure("invalid_grant")
	}
	sub := old.GrantSubject
	sub.Client = c.Registration.Client
	if old.Refresh.Scope.Present() {
		sub.Scope = old.Refresh.Scope
	}
	familyScope := sub.Scope
	if r.Form.Get("scope") != "" {
		subset, err := r.RequestedScope()
		if err != nil {
			return nil, err
		}
		if !sub.Scope.Contains(subset) {
			return nil, oauthFailure("invalid_scope")
		}
		sub.Scope = subset
	}
	enabled := s.ResourcePolicy != nil
	if g.ResourceIndicators != nil {
		enabled = *g.ResourceIndicators
	}
	if err := checkBoundResource(enabled, r.Form, old.Resource); err != nil {
		return nil, err
	}
	approved, err := approvedBoundScope(ctx, s.Policy, sub)
	if err != nil {
		return nil, err
	}
	if r.supported.Present() && !r.supported.Contains(approved) {
		return nil, oauthFailure("invalid_scope")
	}
	sub.Scope = approved
	previous := *old.Refresh
	previous.Scope = familyScope
	req := AccessTokenRequest{GrantSubject: sub, Resource: old.Resource, Authentication: copyAuth(old.Authentication), Actor: old.Actor, Confirmation: r.Confirmation}
	next, err := s.GenerateToken(ctx, req, TokenGenerationOptions{PreviousRefresh: &previous, AllowRefresh: true})
	if err != nil {
		return nil, err
	}
	if next.Refresh.Value.EqualString(value) {
		return nil, errors.New("refresh generator reused a credential")
	}
	if err := r.PrepareResponse(next); err != nil {
		return nil, err
	}
	ok, err := store.Rotate(ctx, value, *next)
	if err != nil {
		return nil, err
	}
	if !ok {
		// This request observed a live parent. Another caller won its claim.
		return nil, oauthFailure("invalid_grant")
	}
	if err := checkStoredResource(ctx, store, next, old.Resource); err != nil {
		return nil, err
	}
	return next, nil
}

func (g RefreshTokenGrant) withinGrace(ctx context.Context, s ServerServices, spent *Token, value string) (bool, error) {
	if g.ReplayGrace <= 0 || spent.Refresh.RotatedAt == nil {
		return false, nil
	}
	elapsed := s.Clock().Sub(*spent.Refresh.RotatedAt)
	const tolerance = 5 * time.Minute
	if elapsed < -tolerance || elapsed > g.ReplayGrace && elapsed-g.ReplayGrace > tolerance {
		return false, nil
	}
	within, err := s.RefreshTokens.IsWithinReplayGrace(ctx, value, g.ReplayGrace)
	if err != nil || !within {
		return false, err
	}
	return s.RefreshTokens.HasLiveRefreshToken(ctx, spent.Refresh.FamilyID)
}
