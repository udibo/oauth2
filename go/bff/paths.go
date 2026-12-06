package bff

import (
	"errors"
	"path"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Paths configures origin-relative BFF endpoints. Empty fields use /auth paths.
type Paths struct{ Login, Callback, Session, Logout, Backchannel string }

func (p *Paths) resolve() error {
	seen := map[string]bool{}
	for _, v := range []struct {
		path     *string
		fallback string
	}{{&p.Login, "/auth/login"}, {&p.Callback, "/auth/callback"}, {&p.Session, "/auth/session"}, {&p.Logout, "/auth/logout"}, {&p.Backchannel, "/auth/backchannel"}} {
		if *v.path == "" {
			*v.path = v.fallback
		}
		s := *v.path
		if returnPath(s, "") == "" || path.Clean(s) != s || strings.ContainsAny(s, "?%") || seen[s] {
			return errors.New("BFF endpoints must have distinct canonical paths")
		}
		seen[s] = true
	}
	return nil
}

// CSRFOptions sets the custom header required on requests carrying a session.
// Value defaults to accepting any nonempty value.
type CSRFOptions struct{ Header, Value string }

func (o *CSRFOptions) resolve() error {
	if o.Header == "" {
		o.Header = "X-CSRF"
	}
	n := strings.ToLower(o.Header)
	if !httpguts.ValidHeaderFieldName(n) || !httpguts.ValidHeaderFieldValue(o.Value) || o.Value != "" && strings.TrimSpace(o.Value) == "" {
		return errors.New("invalid BFF CSRF header")
	}
	// Browser-controlled, CORS-safelisted and proxy metadata fields cannot
	// demonstrate that a browser sent a deliberate custom header.
	switch n {
	case "accept", "accept-charset", "accept-encoding", "accept-language", "access-control-request-headers", "access-control-request-method", "authorization", "cache-control", "connection", "content-length", "content-language", "content-type", "cookie", "cookie2", "date", "dnt", "expect", "forwarded", "host", "if-modified-since", "if-none-match", "keep-alive", "origin", "pragma", "range", "referer", "set-cookie", "te", "trailer", "transfer-encoding", "upgrade", "user-agent", "via", "x-http-method", "x-http-method-override", "x-method-override", "x-real-ip":
		return errors.New("BFF CSRF protection requires a custom header")
	}
	for _, prefix := range []string{"sec-", "proxy-", "access-control-", "x-forwarded-"} {
		if strings.HasPrefix(n, prefix) {
			return errors.New("reserved BFF CSRF header")
		}
	}
	return nil
}
