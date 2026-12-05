package oauth2

import (
	"context"
	"errors"
	"slices"
)

// PasswordGrant enables the legacy password grant for explicitly registered
// confidential clients. Authenticate verifies the credentials through the
// host's identity service and returns nil for an unknown user or bad password.
type PasswordGrant struct {
	Authenticate func(ctx context.Context, client Client, username, password string) (User, error)
}

func (PasswordGrant) GrantType() string { return "password" }
func (g PasswordGrant) Exchange(ctx context.Context, s ServerServices, c *AuthenticatedClient, r GrantRequest) (*Token, error) {
	if c.Method == AuthNone {
		return nil, oauthFailure("invalid_client")
	}
	username, password := r.Form.Get("username"), r.Form.Get("password")
	if username == "" || password == "" {
		return nil, oauthFailure("invalid_request")
	}
	user, err := g.Authenticate(ctx, c.Registration.Client, username, password)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, oauthFailure("invalid_grant")
	}
	other, err := s.Clients.LookupClient(ctx, user.UserID())
	if err != nil {
		return nil, err
	}
	if other != nil {
		return nil, errors.New("user and client IDs collide")
	}
	scope, err := ParseScope(r.Form.Get("scope"))
	if err != nil {
		return nil, err
	}
	sub := GrantSubject{Client: c.Registration.Client, User: user, Scope: scope}
	sub.Scope, err = approvedScope(ctx, s.Policy, sub)
	if err != nil {
		return nil, err
	}
	t, err := mintUserToken(ctx, s, AccessTokenRequest{GrantSubject: sub, Confirmation: r.Confirmation}, nil, s.RefreshTokens != nil && slices.Contains(c.Registration.GrantTypes, "refresh_token"))
	if err != nil {
		return nil, err
	}
	if err := s.Tokens.Save(ctx, *t); err != nil {
		return nil, err
	}
	return t, nil
}
