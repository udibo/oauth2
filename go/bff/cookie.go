// Package bff connects browser sessions to an OAuth 2.0 client on a Go server.
//
// Mount a [Handler] at /auth/ and use [Handler.Protect] on your API routes.
// The [sign-in guide] walks through the callback. The [protected route example]
// checks that a signed-in user with the read scope can view a report but
// cannot access the admin route.
//
// [sign-in guide]: https://www.udibo.com/docs/oauth2/go/guides/add-sign-in
// [protected route example]: https://pkg.go.dev/github.com/udibo/oauth2/go/bff#example-Handler.Protect
package bff

import (
	"bytes"

	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/url"
	"slices"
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
	AccessTokenExpiresAt *time.Time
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
	return StoredTokenBundle{AccessToken: t.AccessToken.Expose(), AccessTokenExpiresAt: storedMillis(t.AccessTokenExpiresAt), Scope: t.Scope, TokenType: t.TokenType, IDToken: t.IDToken.Expose()}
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
	return TokenBundle{AccessToken: access, AccessTokenExpiresAt: restoreMillis(t.AccessTokenExpiresAt), Scope: t.Scope, TokenType: t.TokenType, IDToken: id}, nil
}

// Session is one signed-in browser session. To write it as JSON, store
// [Session.Stored] and read it back with [StoredSession.Restore].
type Session struct {
	// Logout identifies the verified OP principal at login.
	Logout       *LogoutBinding
	Tokens       TokenBundle
	RefreshToken oauth2.Secret
	User         map[string]json.RawMessage `json:"-"`
	SID          oauth2.Secret
	// Issuer and Subject are the iss and sub of the ID token the session
	// signed in with. A refreshed ID token is checked against them when the
	// session no longer holds that ID token, as in an encrypted-cookie
	// session.
	Issuer    string
	Subject   string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// String omits user claims, which may also carry the OP session ID.
func (Session) String() string { return "bff.Session{" + oauth2.SecretPlaceholder + "}" }

// GoString redacts a session in a Go-syntax dump.
func (s Session) GoString() string { return s.String() }

// StoredLogoutBinding is the explicit JSON form of the verified logout binding.
type StoredLogoutBinding struct {
	Issuer   string `json:"iss"`
	ClientID string `json:"aud"`
	Subject  string `json:"sub,omitempty"`
	SID      string `json:"sid,omitempty"`
}

// StoredSession is the JSON form of a [Session], with its secrets as plain
// text. Treat it as a credential.
type StoredSession struct {
	Logout       *StoredLogoutBinding       `json:"logout,omitempty"`
	Tokens       StoredTokenBundle          `json:"tokens"`
	RefreshToken string                     `json:"refreshToken,omitempty"`
	User         map[string]json.RawMessage `json:"user,omitempty"`
	SID          string                     `json:"sid,omitempty"`
	Issuer       string                     `json:"iss,omitempty"`
	Subject      string                     `json:"sub,omitempty"`
	CreatedAt    int64                      `json:"createdAt"`
	UpdatedAt    int64                      `json:"updatedAt"`
}

// Stored exposes the session's secrets for a store to write.
func (s Session) Stored() StoredSession {
	var logout *StoredLogoutBinding
	if b := s.Logout; b != nil {
		logout = &StoredLogoutBinding{Issuer: b.Issuer, ClientID: b.ClientID, Subject: b.Subject}
		if b.SID != nil {
			logout.SID = b.SID.Expose()
		}
	}
	return StoredSession{Logout: logout, Tokens: s.Tokens.Stored(), RefreshToken: s.RefreshToken.Expose(), User: s.User, SID: s.SID.Expose(), Issuer: s.Issuer, Subject: s.Subject, CreatedAt: s.CreatedAt.UnixMilli(), UpdatedAt: s.UpdatedAt.UnixMilli()}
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
	sid, err := oauth2.NewSecret(s.SID)
	if err != nil {
		return Session{}, err
	}
	var logout *LogoutBinding
	if b := s.Logout; b != nil {
		logout = &LogoutBinding{Issuer: b.Issuer, ClientID: b.ClientID, LogoutSubject: oauth2.LogoutSubject{Subject: b.Subject}}
		if b.SID != "" {
			value, err := oauth2.NewSecret(b.SID)
			if err != nil {
				return Session{}, err
			}
			logout.SID = &value
		}
	}
	return Session{Logout: logout, Tokens: tokens, RefreshToken: refresh, User: s.User, SID: sid, Issuer: s.Issuer, Subject: s.Subject, CreatedAt: time.UnixMilli(s.CreatedAt), UpdatedAt: time.UnixMilli(s.UpdatedAt)}, nil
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

const maxSealedSessionWithIDToken = 3800

// SealSession encrypts s for a session cookie with the newest key. It keeps
// the ID token while the sealed value stays within 3,800 characters; past
// that, such as with an ID token signed with ML-DSA, it leaves the ID token
// out and the session keeps its claims, so it still fits one cookie.
func (k *CookieKeys) SealSession(s Session) (string, error) {
	return k.sealSession(sessionCookie, s)
}
func (k *CookieKeys) sealSession(name string, s Session) (string, error) {
	if s.Tokens.AccessToken.IsEmpty() || s.Tokens.TokenType == "" {
		return "", ErrCookie
	}
	sealed := envelope{new(k.clock().UnixMilli()), s.Stored()}
	if sealed.Data.Tokens.IDToken != "" {
		b, err := json.Marshal(sealed)
		if err != nil {
			return "", err
		}
		if value := k.session[0].Seal(b); len(value) <= maxSealedSessionWithIDToken {
			return value, nil
		}
		if sealed.Data.Subject == "" {
			sealed.Data.Issuer, sealed.Data.Subject = idTokenPrincipal(s.Tokens.IDToken)
		}
		sealed.Data.Tokens.IDToken = ""
	}
	return sealCookie(k.session[0], name, sealed)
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
	return k.sealPendingOrdered(name, newestFirst(p), p)
}

// Rows are written newest first, so a reader that keeps the object's member
// order can evict the oldest of rows created in the same millisecond.
func (k *CookieKeys) sealPendingOrdered(name string, order []string, p map[string]Pending) (string, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, state := range order {
		if i > 0 {
			b.WriteByte(',')
		}
		key, err := json.Marshal(state)
		if err != nil {
			return "", err
		}
		row, err := json.Marshal(p[state].Stored())
		if err != nil {
			return "", err
		}
		b.Write(key)
		b.WriteByte(':')
		b.Write(row)
	}
	b.WriteByte('}')
	value := k.requests[0].Seal(b.Bytes())
	if err := checkCookieSize(name, value); err != nil {
		return "", err
	}
	return value, nil
}

func newestFirst(p map[string]Pending) []string {
	order := slices.Collect(maps.Keys(p))
	slices.SortFunc(order, func(a, b string) int {
		if c := p[b].CreatedAt.Compare(p[a].CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return order
}

// OpenPending decrypts the login-state cookie.
func (k *CookieKeys) OpenPending(value string) (map[string]Pending, error) {
	_, p, err := k.openPendingOrdered(value)
	return p, err
}

func (k *CookieKeys) openPendingOrdered(value string) ([]string, map[string]Pending, error) {
	if value == "" || len(value) > 4096 {
		return nil, nil, ErrCookie
	}
	for _, key := range k.requests {
		if data, err := key.Open(value); err == nil {
			return k.readPending(data)
		}
	}
	return nil, nil, ErrCookie
}

func (k *CookieKeys) readPending(data []byte) ([]string, map[string]Pending, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, ErrCookie
	}
	var order []string
	p := map[string]Pending{}
	now := k.clock()
	for dec.More() {
		t, err := dec.Token()
		state, ok := t.(string)
		if err != nil || !ok {
			return nil, nil, ErrCookie
		}
		var stored oauth2.StoredAuthRequestRecord
		if dec.Decode(&stored) != nil {
			return nil, nil, ErrCookie
		}
		if _, seen := p[state]; seen {
			delete(p, state)
			order = slices.DeleteFunc(order, func(s string) bool { return s == state })
		}
		row, err := stored.Restore()
		if err != nil {
			return nil, nil, ErrCookie
		}
		if state == "" || row.CodeVerifier.IsEmpty() || now.Before(row.CreatedAt) || !now.Before(row.Expiry()) {
			continue
		}
		p[state] = row
		order = append(order, state)
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, nil, ErrCookie
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, ErrCookie
	}
	return order, p, nil
}

func storedMillis(value *time.Time) *int64 {
	if value == nil {
		return nil
	}
	return new(value.UnixMilli())
}
func restoreMillis(value *int64) *time.Time {
	if value == nil {
		return nil
	}
	return new(time.UnixMilli(*value))
}
