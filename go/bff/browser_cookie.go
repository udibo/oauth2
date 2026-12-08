package bff

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/udibo/oauth2/go"
)

// BrowserCookieOptions configures the session cookie and the path and domain
// of the separate, Lax pending-login cookie. HttpOnly is always set.
type BrowserCookieOptions struct {
	Name, Path, Domain string
	// Ephemeral omits Max-Age on the session cookie. The server still limits its lifetime.
	Ephemeral bool
}

func (o *BrowserCookieOptions) resolve(host string, secure bool) error {
	if o.Path == "" {
		o.Path = "/"
	}
	if !strings.HasPrefix(o.Path, "/") || strings.ContainsAny(o.Path, "?#;\\") {
		return errors.New("invalid BFF cookie path")
	}
	o.Domain = strings.TrimPrefix(strings.ToLower(o.Domain), ".")
	if o.Domain != "" && (oauth2.IsPublicSuffix(o.Domain) || !(strings.EqualFold(o.Domain, host) || strings.HasSuffix(strings.ToLower(host), "."+o.Domain))) {
		return errors.New("cookie domain must belong to the BFF origin")
	}
	if o.Name == "" {
		o.Name = o.defaultName(sessionCookie, secure)
	}
	n := strings.ToLower(o.Name)
	if strings.HasPrefix(n, "__host-") && (!secure || o.Domain != "" || o.Path != "/") || strings.HasPrefix(n, "__secure-") && !secure {
		return errors.New("inconsistent cookie prefix attributes")
	}
	if o.Name == o.defaultName(pendingCookie, secure) {
		return errors.New("session and login cookies require distinct names")
	}
	return (&http.Cookie{Name: o.Name, Path: o.Path, Domain: o.Domain}).Valid()
}
func (o BrowserCookieOptions) defaultName(name string, secure bool) string {
	if !secure || o.Domain != "" || o.Path != "/" {
		return strings.TrimPrefix(name, "__Host-")
	}
	return name
}

const browserCookieLimit = 4096

// SessionCookieTooLargeError reports the byte length of a name=value pair
// before the BFF sends it to the browser. It contains no credential material.
type SessionCookieTooLargeError struct{ Size, Limit int }

// Error reports the cookie size and the browser limit it exceeds.
func (e *SessionCookieTooLargeError) Error() string {
	return fmt.Sprintf("BFF cookie needs %d bytes (limit %d)", e.Size, e.Limit)
}
func checkCookieSize(name, value string) error {
	size := len(name) + 1 + len(value)
	if size > browserCookieLimit {
		return &SessionCookieTooLargeError{size, browserCookieLimit}
	}
	return nil
}

func validateSessionCookie(name, value string) error {
	if err := checkCookieSize(name, value); err != nil {
		return err
	}
	if value == "" {
		return errors.New("empty browser session cookie")
	}
	if err := (&http.Cookie{Name: name, Value: value}).Valid(); err != nil {
		return errors.New("invalid browser session cookie")
	}
	return nil
}
