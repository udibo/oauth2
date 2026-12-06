package bff

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/udibo/oauth2/go"
)

// The sealed cookie authenticates the record for the requesting browser.
// The request key already binds issuer, client, redirect, state and session.
const sealedBrowserBinding = "sealed pending record"

type cookieRequests struct {
	EncryptedCookieOptions
	rows map[string]Pending
}

func (s *cookieRequests) Set(ctx context.Context, key string, v oauth2.AuthRequestRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, exists := s.rows[key]; !exists && len(s.rows) >= 3 {
		var oldest string
		for candidate, row := range s.rows {
			if oldest == "" || row.CreatedAt < s.rows[oldest].CreatedAt || row.CreatedAt == s.rows[oldest].CreatedAt && candidate < oldest {
				oldest = candidate
			}
		}
		delete(s.rows, oldest)
	}
	s.rows[key] = v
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
	err = s.Uses.Use(ctx, sha256.Sum256([]byte("pending:"+key)), time.UnixMilli(v.CreatedAt).Add(10*time.Minute), func() bool { return true })
	delete(s.rows, key)
	if errors.Is(err, ErrSession) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return v, nil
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
