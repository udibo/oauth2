package bff

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/udibo/oauth2/go"
)

// The sealed cookie authenticates the record for the requesting browser.
// The request key already binds issuer, client, redirect, state and session.
const sealedBrowserBinding = "sealed pending record"

type cookieRequests struct {
	EncryptedCookieOptions
	rows map[string]Pending
	// order lists the rows newest first, as the cookie carries them.
	order []string
}

func (s *cookieRequests) Set(ctx context.Context, key string, v oauth2.AuthRequestRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.forget(key)
	if len(s.order) >= 3 {
		oldest := s.order[len(s.order)-1]
		for _, candidate := range slices.Backward(s.order) {
			if s.rows[candidate].CreatedAt.Before(s.rows[oldest].CreatedAt) {
				oldest = candidate
			}
		}
		s.forget(oldest)
	}
	s.rows[key] = v
	s.order = slices.Insert(s.order, 0, key)
	return nil
}
func (s *cookieRequests) Get(ctx context.Context, key string) (*oauth2.AuthRequestRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	v, ok := s.rows[key]
	if !ok {
		return nil, nil
	}
	return &v, nil
}
func (s *cookieRequests) Take(ctx context.Context, key string) (*oauth2.AuthRequestRecord, error) {
	v, err := s.Get(ctx, key)
	if err != nil || v == nil {
		return nil, err
	}
	err = s.Uses.Use(ctx, sha256.Sum256([]byte("pending:"+key)), v.Expiry(), func() bool { return true })
	s.forget(key)
	if errors.Is(err, ErrSession) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}
func (s *cookieRequests) forget(key string) {
	delete(s.rows, key)
	s.order = slices.DeleteFunc(s.order, func(k string) bool { return k == key })
}
func (s *cookieRequests) sealed(name string) (string, error) {
	return s.Keys.sealPendingOrdered(name, s.order, s.rows)
}
func (s *cookieRequests) Delete(ctx context.Context, key string) error {
	_, err := s.Take(ctx, key)
	return err
}
func (s *cookieRequests) Clear(ctx context.Context) error {
	for key := range s.rows {
		if err := s.Delete(ctx, key); err != nil {
			return err
		}
	}
	return ctx.Err()
}
