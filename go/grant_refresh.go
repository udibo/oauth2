package oauth2

import (
	"context"
	"errors"
)

// RefreshTokenGrant rotates each refresh token atomically. Authenticated reuse
// of a spent token revokes its family.
type RefreshTokenGrant struct{}

func (RefreshTokenGrant) GrantType() GrantType { return RefreshTokenGrantType }
func (RefreshTokenGrant) Exchange(ctx context.Context, s ServerServices, c *AuthenticatedClient, r GrantRequest) (*Token, error) {
	store := s.RefreshTokens
	value := r.Form.Get("refresh_token")
	if value == "" {
		return nil, oauthFailure("invalid_request")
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
			if _, err := store.RevokeFamily(ctx, spent.Refresh.FamilyID); err != nil {
				return nil, err
			}
		}
		return nil, oauthFailure("invalid_grant")
	}
	if !bound(old) || StoredExpired(s.Clock(), old.Refresh.ExpiresAt, 0) {
		return nil, oauthFailure("invalid_grant")
	}
	sub := old.GrantSubject
	if r.Form.Has("scope") {
		subset, err := r.RequestedScope()
		if err != nil {
			return nil, err
		}
		if !sub.Scope.Contains(subset) {
			return nil, oauthFailure("invalid_scope")
		}
		sub.Scope = subset
	}
	if err := checkBoundResource(s.ResourcePolicy, r.Form, old.Resource); err != nil {
		return nil, err
	}
	req := AccessTokenRequest{GrantSubject: sub, Resource: old.Resource, Authentication: copyAuth(old.Authentication), Actor: old.Actor, Confirmation: r.Confirmation}
	next, err := mintUserToken(ctx, s, req, old.Refresh, true)
	if err != nil {
		return nil, err
	}
	if next.Refresh.Value == value {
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
