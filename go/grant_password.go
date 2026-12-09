package oauth2

import (
	"context"
	"errors"
)

// UserService resolves application users and verifies password credentials. An
// unknown ID, unknown login, or incorrect password returns a nil user.
type UserService interface {
	LookupUser(ctx context.Context, id string) (User, error)
	AuthenticateUser(ctx context.Context, username, password string) (User, error)
}

// PasswordGrant enables the legacy password grant for explicitly registered
// confidential clients. Authenticate verifies the credentials through the
// host's identity service and returns nil for an unknown user or bad password.
type PasswordGrant struct {
	GrantSettings
	Authenticate func(ctx context.Context, client Client, username, password string) (User, error)
}

// GrantType returns PasswordGrantType.
func (PasswordGrant) GrantType() GrantType { return PasswordGrantType }

// Exchange checks a username and password with the configured authenticator and
// issues a token.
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
	if err := validateUserID(ctx, s.Clients, user); err != nil {
		return nil, err
	}
	scope, err := r.RequestedScope()
	if err != nil {
		return nil, err
	}
	sub := GrantSubject{Client: c.Registration.Client, User: user, Scope: scope}
	sub.Scope, err = ResolveGrantScope(ctx, s.Policy, sub)
	if err != nil {
		return nil, err
	}
	t, err := s.GenerateToken(ctx, AccessTokenRequest{GrantSubject: sub, Confirmation: r.Confirmation}, TokenGenerationOptions{AllowRefresh: g.allowsRefresh(s, c)})
	if err != nil {
		return nil, err
	}
	if err := r.PrepareResponse(t); err != nil {
		return nil, err
	}
	if err := s.Tokens.Save(ctx, *t); err != nil {
		return nil, err
	}
	return t, nil
}

func validateUserID(ctx context.Context, clients ServerClients, user User) error {
	if user.UserID() == "" || clients == nil {
		return errors.New("missing user ID or client registry")
	}
	client, err := clients.LookupClient(ctx, user.UserID())
	if err != nil {
		return err
	}
	if client != nil {
		return errors.New("user and client IDs collide")
	}
	return nil
}
