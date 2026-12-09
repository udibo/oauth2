package bff

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/udibo/oauth2/go"
)

// TestSessions seeds and inspects browser sessions in integration tests. Use the
// same Handler that serves the application under test.
type TestSessions struct{ Handler *Handler }

// Create returns a cookie ready for http.Request.AddCookie. Zero session fields
// default to the handler clock, a new bearer token, and a one-hour token lifetime.
func (f TestSessions) Create(ctx context.Context, s Session) (*http.Cookie, error) {
	h := f.Handler
	now := h.opts.Clock()
	if s.CreatedAt == 0 {
		s.CreatedAt = now.UnixMilli()
	}
	if s.UpdatedAt == 0 {
		s.UpdatedAt = now.UnixMilli()
	}
	if s.Tokens.AccessToken.IsEmpty() {
		s.Tokens.AccessToken = oauth2.MustSecret(cookieID())
	}
	if s.Tokens.TokenType == "" {
		s.Tokens.TokenType = "Bearer"
	}
	if s.Tokens.AccessTokenExpiresAt == nil {
		end := now.Add(time.Hour).UnixMilli()
		s.Tokens.AccessTokenExpiresAt = &end
	}
	value, err := h.sessionStore(nil).Create(ctx, s)
	if err != nil {
		return nil, err
	}
	return &http.Cookie{Name: h.cookieName(sessionCookie), Value: value}, nil
}

// AuthenticatedSessionOptions binds the browser session to an access token in
// the same store that the application's resource server reads.
type AuthenticatedSessionOptions struct {
	Tokens   oauth2.TokenStore
	Subject  oauth2.GrantSubject
	Lifetime time.Duration
	Claims   map[string]json.RawMessage
}

// CreateAuthenticated saves an access token for o.Subject in o.Tokens and
// returns a session cookie bound to it, for tests of protected routes.
func (f TestSessions) CreateAuthenticated(ctx context.Context, o AuthenticatedSessionOptions) (*http.Cookie, error) {
	if o.Tokens == nil || o.Lifetime < 0 {
		return nil, errors.New("session fixture requires a token store and nonnegative lifetime")
	}
	if _, err := o.Subject.Subject(); err != nil {
		return nil, err
	}
	if o.Lifetime == 0 {
		o.Lifetime = time.Hour
	}
	end := f.Handler.opts.Clock().Add(o.Lifetime)
	ms := end.UnixMilli()
	token := oauth2.Token{AccessToken: oauth2.MustSecret(cookieID()), AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: o.Subject, ExpiresAt: &end}}
	cookie, err := f.Create(ctx, Session{User: o.Claims, Tokens: TokenBundle{AccessToken: token.AccessToken, AccessTokenExpiresAt: &ms, Scope: o.Subject.Scope}})
	if err != nil {
		return nil, err
	}
	if err := o.Tokens.Save(ctx, token); err != nil {
		cleanup := f.Handler.sessionStore(nil).Destroy(context.WithoutCancel(ctx), cookie.Value)
		return nil, errors.Join(err, cleanup)
	}
	return cookie, nil
}

// Read returns the session behind a cookie returned by Create or
// CreateAuthenticated.
func (f TestSessions) Read(ctx context.Context, cookie *http.Cookie) (*Session, error) {
	if cookie == nil || cookie.Name != f.Handler.cookieName(sessionCookie) {
		return nil, ErrSession
	}
	return f.Handler.sessionStore(nil).Read(ctx, cookie.Value)
}

// ForceTokenExpiry updates under the session's refresh lock. A zero time ages
// the token by one second. Use the returned cookie for subsequent requests.
func (f TestSessions) ForceTokenExpiry(ctx context.Context, cookie *http.Cookie, expires time.Time) (*http.Cookie, error) {
	if cookie == nil || cookie.Name != f.Handler.cookieName(sessionCookie) {
		return nil, ErrSession
	}
	next := *cookie
	store := f.Handler.sessionStore(func(value string) { next.Value = value })
	err := store.WithRefreshLock(ctx, cookie.Value, func(lease SessionLease) error {
		s, err := lease.Read(ctx)
		if err != nil {
			return err
		}
		if s == nil {
			return ErrSession
		}
		now := f.Handler.opts.Clock()
		if expires.IsZero() {
			expires = now.Add(-time.Second)
		}
		ms := expires.UnixMilli()
		s.Tokens.AccessTokenExpiresAt, s.UpdatedAt = &ms, now.UnixMilli()
		return lease.Update(ctx, *s)
	})
	if err != nil {
		return nil, err
	}
	return &next, nil
}
