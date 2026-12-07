package bff

import (
	"context"
	"net/url"
	"strings"
	"unicode"

	"github.com/udibo/oauth2/go"
)

// returnPath only accepts paths on the configured origin, including when
// percent escapes or browser backslash handling would turn one into a host.
func returnPath(raw, fallback string) string {
	return limitedReturnPath(raw, fallback, nil)
}

func limitedReturnPath(raw, fallback string, limit *int) string {
	if _, ok := resolvedReturnPath(raw, limit); !ok {
		return fallback
	}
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
	// A Strict session cookie can be absent on a cross-site callback.
	// The one-time server record retains the session presented at login.
	replacesSession  string
	presentedSession string
}

func (s *loginRequests) Set(ctx context.Context, key string, r oauth2.AuthRequestRecord) error {
	r.ReturnTo = s.returnTo
	replaces, err := oauth2.NewSecret(s.replacesSession)
	if err != nil {
		return errRequest
	}
	r.ReplacesSession = replaces
	return s.AuthRequestStorage.Set(ctx, key, r)
}
func (s *loginRequests) Take(ctx context.Context, key string) (*oauth2.AuthRequestRecord, error) {
	r, err := s.AuthRequestStorage.Take(ctx, key)
	if err == nil && r != nil {
		if !r.ReplacesSession.IsEmpty() && s.presentedSession != "" && !r.ReplacesSession.EqualString(s.presentedSession) {
			return nil, errRequest
		}
		s.returnTo = r.ReturnTo
		s.replacesSession = r.ReplacesSession.Expose()
	}
	return r, err
}
