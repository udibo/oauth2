// Package bfftest seeds and inspects sessions in browser integration tests.
package bfftest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/bff/internal/sessiontest"
)

var access = sessiontest.Bridge.(sessiontest.Access[*bff.Handler, bff.SessionStore])

// TestSessions seeds and inspects browser sessions in integration tests. Use the
// same bff.Handler that serves the application under test.
type TestSessions struct{ Handler *bff.Handler }

// Create returns a cookie ready for http.Request.AddCookie. Zero session fields
// default to the handler clock, a new bearer token, and a one-hour token lifetime.
func (f TestSessions) Create(ctx context.Context, s bff.Session) (*http.Cookie, error) {
	h := f.Handler
	now := access.Clock(h)
	if s.CreatedAt == 0 {
		s.CreatedAt = now.UnixMilli()
	}
	if s.UpdatedAt == 0 {
		s.UpdatedAt = now.UnixMilli()
	}
	if s.Tokens.AccessToken.IsEmpty() {
		s.Tokens.AccessToken = oauth2.MustSecret(access.NewID())
	}
	if s.Tokens.TokenType == "" {
		s.Tokens.TokenType = "Bearer"
	}
	if s.Tokens.AccessTokenExpiresAt == nil {
		end := now.Add(time.Hour).UnixMilli()
		s.Tokens.AccessTokenExpiresAt = &end
	}
	value, err := access.Store(h, nil).Create(ctx, s)
	if err != nil {
		return nil, err
	}
	return &http.Cookie{Name: access.CookieName(h), Value: value}, nil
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
	end := access.Clock(f.Handler).Add(o.Lifetime)
	ms := end.UnixMilli()
	token := oauth2.Token{AccessToken: oauth2.MustSecret(access.NewID()), AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: o.Subject, ExpiresAt: &end}}
	cookie, err := f.Create(ctx, bff.Session{User: o.Claims, Tokens: bff.TokenBundle{AccessToken: token.AccessToken, AccessTokenExpiresAt: &ms, Scope: o.Subject.Scope}})
	if err != nil {
		return nil, err
	}
	if err := o.Tokens.Save(ctx, token); err != nil {
		cleanup := access.Store(f.Handler, nil).Destroy(context.WithoutCancel(ctx), cookie.Value)
		return nil, errors.Join(err, cleanup)
	}
	return cookie, nil
}

// Read returns the session behind a cookie returned by Create or
// CreateAuthenticated.
func (f TestSessions) Read(ctx context.Context, cookie *http.Cookie) (*bff.Session, error) {
	if cookie == nil || cookie.Name != access.CookieName(f.Handler) {
		return nil, bff.ErrSession
	}
	return access.Store(f.Handler, nil).Read(ctx, cookie.Value)
}

// ForceTokenExpiry updates under the session's refresh lock. A zero time ages
// the token by one second. Use the returned cookie for subsequent requests.
func (f TestSessions) ForceTokenExpiry(ctx context.Context, cookie *http.Cookie, expires time.Time) (*http.Cookie, error) {
	if cookie == nil || cookie.Name != access.CookieName(f.Handler) {
		return nil, bff.ErrSession
	}
	next := *cookie
	store := access.Store(f.Handler, func(value string) { next.Value = value })
	err := store.WithRefreshLock(ctx, cookie.Value, func(lease bff.SessionLease) error {
		s, err := lease.Read(ctx)
		if err != nil {
			return err
		}
		if s == nil {
			return bff.ErrSession
		}
		now := access.Clock(f.Handler)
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
