package bff

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

// EncryptedCookieOptions keeps the session and pending PKCE records in
// authenticated browser cookies. Uses coordinates one-time operations without
// retaining the session, tokens or PKCE verifier.
type EncryptedCookieOptions struct {
	Keys *CookieKeys
	Uses CookieUses
}

// Each HTTP request owns its adapter and cookie writer. Keys and Uses are shared.
func sessionCookieKey(cookie string) ([32]byte, error) {
	if len(cookie) > 4096 {
		return [32]byte{}, ErrCookie
	}
	// The wire codec accepts padded and unpadded spellings. Coordination
	// must identify the authenticated bytes in every accepted encoding.
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(cookie, "="))
	if err != nil {
		return [32]byte{}, ErrCookie
	}
	return sha256.Sum256(append([]byte("session:"), raw...)), nil
}

type cookieSessions struct {
	name string
	EncryptedCookieOptions
	maxAge time.Duration
	write  func(string)
}

func (s *cookieSessions) Create(ctx context.Context, v Session) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return s.Keys.sealSession(s.name, v)
}

func (s *cookieSessions) Read(ctx context.Context, cookie string) (*Session, error) {
	var session *Session
	err := s.WithRefreshLock(ctx, cookie, func(l SessionLease) error {
		var err error
		session, err = l.Read(ctx)
		return err
	})
	if errors.Is(err, ErrSession) {
		return nil, nil
	}
	return session, err
}

func (s *cookieSessions) Destroy(ctx context.Context, cookie string) error {
	err := s.WithRefreshLock(ctx, cookie, func(l SessionLease) error { return l.Destroy(ctx) })
	if errors.Is(err, ErrSession) {
		return nil
	}
	return err
}

func (s *cookieSessions) Update(ctx context.Context, cookie string, v Session) error {
	return s.WithRefreshLock(ctx, cookie, func(l SessionLease) error { return l.Update(ctx, v) })
}

func (s *cookieSessions) WithRefreshLock(ctx context.Context, cookie string, fn func(SessionLease) error) error {
	v, err := s.Keys.OpenSession(cookie, s.maxAge)
	if err != nil {
		return ErrSession
	}
	key, err := sessionCookieKey(cookie)
	if err != nil {
		return ErrSession
	}
	expires := time.UnixMilli(v.CreatedAt).Add(s.maxAge)
	lease := cookieLease{name: s.name, keys: s.Keys, session: *v}
	var operationErr error
	err = s.Uses.Use(ctx, key, expires, func() bool {
		lease.active = true
		defer func() { lease.active = false }()
		operationErr = fn(&lease)
		return lease.spent
	})
	if err != nil {
		return err
	}
	if lease.replacement != "" {
		s.write(lease.replacement)
	}
	return operationErr
}

type cookieLease struct {
	name          string
	keys          *CookieKeys
	session       Session
	active, spent bool
	replacement   string
}

func (l *cookieLease) Read(ctx context.Context) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !l.active || l.spent {
		return nil, ErrSession
	}
	s := l.session
	return &s, nil
}
func (l *cookieLease) Update(ctx context.Context, v Session) error {
	if !l.active || l.spent {
		return ErrSession
	}
	// Upstream may have already rotated the refresh token. Even a failure
	// sealing its replacement must spend the old cookie.
	l.spent = true
	if err := ctx.Err(); err != nil {
		return err
	}
	v.CreatedAt = l.session.CreatedAt
	var err error
	l.replacement, err = l.keys.sealSession(l.name, v)
	return err
}
func (l *cookieLease) Destroy(ctx context.Context) error {
	if !l.active || l.spent {
		return ErrSession
	}
	l.spent = true
	return ctx.Err()
}
