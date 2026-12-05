package bff

import (
	"context"
	"github.com/udibo/oauth2/go"
	"net/url"
	"strings"
	"unicode"
)

// returnPath only accepts paths on the configured origin, including when
// percent escapes or browser backslash handling would turn one into a host.
func returnPath(raw, fallback string) string {
	u, err := url.ParseRequestURI(raw)
	if err != nil || !strings.HasPrefix(raw, "/") || strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, "\\") || strings.Contains(raw, "#") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return fallback
	}
	return raw
}

// Each request owns its adapter. The return path is written and taken in the
// same operation as the verifier, including on separate BFF instances.
type loginRequests struct {
	oauth2.AuthRequestStorage
	returnTo string
}

func (s *loginRequests) Set(ctx context.Context, key string, r oauth2.AuthRequestRecord) error {
	r.ReturnTo = s.returnTo
	return s.AuthRequestStorage.Set(ctx, key, r)
}
func (s *loginRequests) Take(ctx context.Context, key string) (*oauth2.AuthRequestRecord, error) {
	r, err := s.AuthRequestStorage.Take(ctx, key)
	if err == nil && r != nil {
		s.returnTo = r.ReturnTo
	}
	return r, err
}
