// Package bff implements the browser-facing backend for an OAuth direct client.
package bff

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

// CookieValue returns the first well-formed cookie with the exact name.
func CookieValue(header, name string) (string, bool) {
	for pair := range strings.SplitSeq(header, ";") {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || strings.Trim(key, " \t") != name {
			continue
		}
		value = strings.Trim(value, " \t")
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		if strings.IndexFunc(value, func(c rune) bool { return c < 0x21 || c > 0x7e || c == '"' || c == ',' || c == ';' || c == '\\' }) >= 0 {
			continue
		}
		var result strings.Builder
		for len(value) > 0 {
			if value[0] == '%' && len(value) >= 3 {
				// Decode one Unicode scalar at a time. Preserve malformed escapes.
				matched := false
				for n := 1; n <= 4 && 3*n <= len(value) && value[3*n-3] == '%'; n++ {
					b, err := url.PathUnescape(value[:3*n])
					if err != nil {
						break
					}
					if utf8.ValidString(b) {
						result.WriteString(b)
						value = value[3*n:]
						matched = true
						break
					}
				}
				if matched {
					continue
				}
			}
			result.WriteByte(value[0])
			value = value[1:]
		}
		return result.String(), true
	}
	return "", false
}

// TokenBundle is the access token a session holds. To write it as JSON,
// store [TokenBundle.Stored].
type TokenBundle struct {
	AccessToken          oauth2.Secret
	AccessTokenExpiresAt *int64
	Scope                oauth2.Scope
	TokenType            string
	IDToken              oauth2.Secret
}

// StoredTokenBundle is the JSON form of a [TokenBundle], with its secrets as
// plain text. Treat it as a credential.
type StoredTokenBundle struct {
	AccessToken          string       `json:"accessToken"`
	AccessTokenExpiresAt *int64       `json:"accessTokenExpiresAt,omitempty"`
	Scope                oauth2.Scope `json:"scope,omitzero"`
	TokenType            string       `json:"tokenType"`
	IDToken              string       `json:"idToken,omitempty"`
}

// Stored exposes the bundle's secrets for a store to write.
func (t TokenBundle) Stored() StoredTokenBundle {
	return StoredTokenBundle{AccessToken: t.AccessToken.Expose(), AccessTokenExpiresAt: t.AccessTokenExpiresAt, Scope: t.Scope, TokenType: t.TokenType, IDToken: t.IDToken.Expose()}
}

// Restore wraps the stored secrets again, refusing [oauth2.SecretPlaceholder].
func (t StoredTokenBundle) Restore() (TokenBundle, error) {
	access, err := oauth2.NewSecret(t.AccessToken)
	if err != nil {
		return TokenBundle{}, err
	}
	id, err := oauth2.NewSecret(t.IDToken)
	if err != nil {
		return TokenBundle{}, err
	}
	return TokenBundle{AccessToken: access, AccessTokenExpiresAt: t.AccessTokenExpiresAt, Scope: t.Scope, TokenType: t.TokenType, IDToken: id}, nil
}

// Session is one signed-in browser session. To write it as JSON, store
// [Session.Stored] and read it back with [StoredSession.Restore].
type Session struct {
	// Logout identifies the verified OP principal at login.
	Logout       *LogoutBinding
	Tokens       TokenBundle
	RefreshToken oauth2.Secret
	User         map[string]json.RawMessage
	SID          string
	CreatedAt    int64
	UpdatedAt    int64
}

// StoredSession is the JSON form of a [Session], with its secrets as plain
// text. Treat it as a credential.
type StoredSession struct {
	Logout       *LogoutBinding             `json:"logout,omitempty"`
	Tokens       StoredTokenBundle          `json:"tokens"`
	RefreshToken string                     `json:"refreshToken,omitempty"`
	User         map[string]json.RawMessage `json:"user,omitempty"`
	SID          string                     `json:"sid,omitempty"`
	CreatedAt    int64                      `json:"createdAt"`
	UpdatedAt    int64                      `json:"updatedAt"`
}

// Stored exposes the session's secrets for a store to write.
func (s Session) Stored() StoredSession {
	return StoredSession{Logout: s.Logout, Tokens: s.Tokens.Stored(), RefreshToken: s.RefreshToken.Expose(), User: s.User, SID: s.SID, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt}
}

// Restore wraps the stored secrets again, refusing [oauth2.SecretPlaceholder].
func (s StoredSession) Restore() (Session, error) {
	tokens, err := s.Tokens.Restore()
	if err != nil {
		return Session{}, err
	}
	refresh, err := oauth2.NewSecret(s.RefreshToken)
	if err != nil {
		return Session{}, err
	}
	return Session{Logout: s.Logout, Tokens: tokens, RefreshToken: refresh, User: s.User, SID: s.SID, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt}, nil
}

func encodeSession(s Session) ([]byte, error) { return json.Marshal(s.Stored()) }

func decodeSession(data []byte) (Session, error) {
	var stored StoredSession
	if err := json.Unmarshal(data, &stored); err != nil {
		return Session{}, err
	}
	return stored.Restore()
}

// Pending is the authorization record carried in a sealed browser cookie.
type Pending = oauth2.AuthRequestRecord

// CookieKeys seals and opens the BFF's session and pending-login cookies.
// Create them with NewCookieKeys.
type CookieKeys struct {
	session, requests []*oauthcrypto.SealKey
	clock             func() time.Time
}

// NewCookieKeys derives distinct keys for sessions and pending authorization
// requests. The first secret seals new values. Older secrets are read-only.
func NewCookieKeys(secrets [][]byte, keyContext string, clock func() time.Time) (*CookieKeys, error) {
	if len(secrets) == 0 || clock == nil || !utf8.ValidString(keyContext) {
		return nil, errors.New("missing cookie keys or clock, or invalid context")
	}
	suffix := ""
	if keyContext != "" {
		suffix = ":context:" + keyContext
	}
	k := &CookieKeys{clock: clock}
	for _, secret := range secrets {
		if len(secret) < 32 {
			return nil, errors.New("cookie secret requires at least 32 bytes")
		}
		for _, label := range []string{"session-cookie", "auth-request-cookie"} {
			info := "udibo:oauth2:bff:" + label + ":v1" + suffix
			if len(info) > 1024 {
				return nil, errors.New("cookie key context too long")
			}
			key, err := oauthcrypto.DeriveSealKey(secret, info)
			if err != nil {
				return nil, err
			}
			if label == "session-cookie" {
				k.session = append(k.session, key)
			} else {
				k.requests = append(k.requests, key)
			}
		}
	}
	return k, nil
}

// ErrCookie reports a cookie that does not open with any configured key or has
// expired.
var ErrCookie = errors.New("invalid or expired BFF cookie")

func openCookie(keys []*oauthcrypto.SealKey, value string, out any) error {
	if value == "" || len(value) > 4096 {
		return ErrCookie
	}
	for _, key := range keys {
		if data, err := key.Open(value); err == nil {
			if json.Unmarshal(data, out) != nil {
				return ErrCookie
			}
			return nil
		}
	}
	return ErrCookie
}
func sealCookie(key *oauthcrypto.SealKey, name string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	value := key.Seal(b)
	if err := checkCookieSize(name, value); err != nil {
		return "", err
	}
	return value, nil
}

type envelope struct {
	IssuedAt *int64        `json:"issuedAt"`
	Data     StoredSession `json:"data"`
}

// SealSession encrypts s for a session cookie with the newest key.
func (k *CookieKeys) SealSession(s Session) (string, error) {
	return k.sealSession(sessionCookie, s)
}
func (k *CookieKeys) sealSession(name string, s Session) (string, error) {
	if s.Tokens.AccessToken.IsEmpty() || s.Tokens.TokenType == "" {
		return "", ErrCookie
	}
	return sealCookie(k.session[0], name, envelope{new(k.clock().UnixMilli()), s.Stored()})
}

// OpenSession decrypts a session cookie and refuses one older than maxAge.
func (k *CookieKeys) OpenSession(value string, maxAge time.Duration) (*Session, error) {
	var e envelope
	if maxAge <= 0 || openCookie(k.session, value, &e) != nil || e.IssuedAt == nil || e.Data.Tokens.AccessToken == "" || e.Data.Tokens.TokenType == "" {
		return nil, ErrCookie
	}
	data, err := e.Data.Restore()
	if err != nil {
		return nil, ErrCookie
	}
	issued := time.UnixMilli(*e.IssuedAt)
	now := k.clock()
	if now.Before(issued) || now.UnixMilli() >= issued.Add(maxAge).UnixMilli() {
		return nil, ErrCookie
	}
	return &data, nil
}

// SealPending encrypts the pending authorization requests for the login-state
// cookie.
func (k *CookieKeys) SealPending(p map[string]Pending) (string, error) {
	return k.sealPending(pendingCookie, p)
}
func (k *CookieKeys) sealPending(name string, p map[string]Pending) (string, error) {
	stored := make(map[string]oauth2.StoredAuthRequestRecord, len(p))
	for state, v := range p {
		stored[state] = v.Stored()
	}
	return sealCookie(k.requests[0], name, stored)
}

// OpenPending decrypts the login-state cookie.
func (k *CookieKeys) OpenPending(value string) (map[string]Pending, error) {
	var stored map[string]oauth2.StoredAuthRequestRecord
	if openCookie(k.requests, value, &stored) != nil || stored == nil {
		return nil, ErrCookie
	}
	p := make(map[string]Pending, len(stored))
	for state, v := range stored {
		row, err := v.Restore()
		if err != nil {
			return nil, ErrCookie
		}
		p[state] = row
	}
	now := k.clock()
	for state, v := range p {
		created := time.UnixMilli(v.CreatedAt)
		if state == "" || v.CodeVerifier.IsEmpty() || now.Before(created) || !now.Before(v.Expiry()) {
			delete(p, state)
		}
	}
	return p, nil
}
