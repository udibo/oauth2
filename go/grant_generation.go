package oauth2

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// TokenGenerationOptions describes refresh issuance and any absolute deadline
// inherited from the parent grant. A previous refresh credential keeps its
// original family ID and creation time across rotations.
type TokenGenerationOptions struct {
	AllowRefresh    bool
	PreviousRefresh *RefreshCredential
	FamilyExpiresAt *time.Time
}

// GenerateToken builds an unsaved credential with the resolved grant services.
// A client acting for itself never receives a refresh token. The earliest
// policy or inherited deadline applies before the generator signs the claims.
func (s ServerServices) GenerateToken(ctx context.Context, req AccessTokenRequest, opts TokenGenerationOptions) (*Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.Policy == nil || s.Generator == nil {
		return nil, errors.New("token generation requires a policy and generator")
	}
	if s.Clock == nil && (opts.AllowRefresh && req.User != nil || opts.FamilyExpiresAt != nil) {
		return nil, errors.New("refresh families require a clock")
	}
	if opts.PreviousRefresh != nil && (!opts.AllowRefresh || req.User == nil) {
		return nil, errors.New("rotation requires a user and refresh issuance")
	}
	if _, err := req.Subject(); err != nil {
		return nil, err
	}
	expiry, err := s.Policy.AccessTokenExpiresAt(ctx, req.GrantSubject)
	if err != nil {
		return nil, err
	}
	req.ExpiresAt = earlier(req.ExpiresAt, expiry)
	if req.User == nil {
		req.Authentication = nil
	}
	snapshot, err := cloneToken(Token{AccessTokenRequest: req})
	if err != nil {
		return nil, err
	}
	t := &snapshot
	ceiling := copyPtr(opts.FamilyExpiresAt)
	if ceiling != nil && StoredExpired(s.Clock(), ceiling, 0) {
		return nil, oauthFailure("invalid_grant")
	}
	if opts.AllowRefresh && req.User != nil {
		prior := opts.PreviousRefresh
		anchor := s.Clock()
		family := ""
		if prior != nil {
			if prior.FamilyCreatedAt == nil || prior.FamilyID == "" {
				return nil, errors.New("missing refresh family anchor")
			}
			anchor = *prior.FamilyCreatedAt
			family = prior.FamilyID
		} else {
			family = randomCredential()
		}
		refreshSubject := req.GrantSubject
		if prior != nil && prior.Scope.Present() {
			if !prior.Scope.Contains(req.Scope) {
				return nil, oauthFailure("invalid_scope")
			}
			refreshSubject.Scope = prior.Scope
		}
		familyLimit, err := s.Policy.RefreshTokenFamilyExpiresAt(ctx, refreshSubject, anchor)
		if err != nil {
			return nil, err
		}
		ceiling = earlier(ceiling, familyLimit)
		if ceiling != nil && StoredExpired(s.Clock(), ceiling, 0) {
			return nil, oauthFailure("invalid_grant")
		}
		expiry, err := s.Policy.RefreshTokenExpiresAt(ctx, refreshSubject)
		if err != nil {
			return nil, err
		}
		val, err := s.Generator.GenerateRefreshToken(ctx, refreshSubject)
		if err != nil {
			return nil, err
		}
		if val == "" {
			return nil, errors.New("empty refresh credential")
		}
		refresh, err := NewSecret(val)
		if err != nil {
			return nil, fmt.Errorf("refresh token generator: %w", err)
		}
		t.Refresh = &RefreshCredential{Value: refresh, FamilyID: family, FamilyCreatedAt: &anchor, ExpiresAt: copyPtr(earlier(expiry, ceiling))}
		if !req.Scope.Equal(refreshSubject.Scope) {
			t.Refresh.Scope = refreshSubject.Scope
		}
	}
	t.ExpiresAt = copyPtr(earlier(t.ExpiresAt, ceiling))
	access, err := s.Generator.GenerateAccessToken(ctx, t.AccessTokenRequest)
	if err != nil {
		return nil, err
	}
	if access == "" {
		return nil, errors.New("empty access credential")
	}
	if t.AccessToken, err = NewSecret(access); err != nil {
		return nil, fmt.Errorf("access token generator: %w", err)
	}
	return t, nil
}
