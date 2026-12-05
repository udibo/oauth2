// Package bff implements the browser-facing backend for an OAuth direct client.
package bff

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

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

type TokenBundle struct {
	AccessToken          string `json:"accessToken"`
	AccessTokenExpiresAt *int64 `json:"accessTokenExpiresAt,omitempty"`
	Scope                string `json:"scope,omitempty"`
	TokenType            string `json:"tokenType"`
	IDToken              string `json:"idToken,omitempty"`
}
type Session struct {
	Tokens       TokenBundle                `json:"tokens"`
	RefreshToken string                     `json:"refreshToken,omitempty"`
	User         map[string]json.RawMessage `json:"user,omitempty"`
	SID          string                     `json:"sid,omitempty"`
	CreatedAt    int64                      `json:"createdAt"`
	UpdatedAt    int64                      `json:"updatedAt"`
}

// Pending is the authorization record carried in a sealed browser cookie.
type Pending struct {
	CodeVerifier    string `json:"codeVerifier"`
	ReturnTo        string `json:"returnTo,omitempty"`
	Scope           string `json:"scope,omitempty"`
	MaxAge          *int64 `json:"maxAge"`
	ScopeForwarded  bool   `json:"scopeForwarded,omitempty"`
	ReplacesSession string `json:"replacesSession,omitempty"`
	CreatedAt       int64  `json:"createdAt"`
	// MaxAgeAbsent distinguishes a legacy record that omitted maxAge from a
	// record that explicitly carried null. A numeric MaxAge takes precedence.
	MaxAgeAbsent bool `json:"-"`
	// ScopeForwardedSet preserves an explicit false. A true ScopeForwarded
	// is always encoded, including for records constructed by older callers.
	ScopeForwardedSet bool `json:"-"`
}

// pendingWire overrides just the fields whose absence changes callback policy.
type pendingFields Pending

type pendingWire struct {
	pendingFields
	MaxAge         json.RawMessage `json:"maxAge,omitempty"`
	ScopeForwarded json.RawMessage `json:"scopeForwarded,omitempty"`
}

func (p Pending) MarshalJSON() ([]byte, error) {
	w := pendingWire{pendingFields: pendingFields(p)}
	if p.MaxAge != nil || !p.MaxAgeAbsent {
		w.MaxAge, _ = json.Marshal(p.MaxAge)
	}
	if p.ScopeForwarded || p.ScopeForwardedSet {
		w.ScopeForwarded, _ = json.Marshal(p.ScopeForwarded)
	}
	return json.Marshal(w)
}

func (p *Pending) UnmarshalJSON(data []byte) error {
	var w pendingWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	row := Pending(w.pendingFields)
	row.MaxAgeAbsent = w.MaxAge == nil
	if !row.MaxAgeAbsent {
		if err := json.Unmarshal(w.MaxAge, &row.MaxAge); err != nil {
			return err
		}
	}
	if w.ScopeForwarded != nil {
		switch string(w.ScopeForwarded) {
		case "true":
			row.ScopeForwarded = true
		case "false":
		default:
			return errors.New("invalid scopeForwarded")
		}
		row.ScopeForwardedSet = true
	}
	*p = row
	return nil
}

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
func sealCookie(key *oauthcrypto.SealKey, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	value := key.Seal(b)
	if len(value) > 4096 {
		return "", errors.New("cookie exceeds 4096 bytes")
	}
	return value, nil
}

type envelope struct {
	IssuedAt *int64  `json:"issuedAt"`
	Data     Session `json:"data"`
}

func (k *CookieKeys) SealSession(s Session) (string, error) {
	if s.Tokens.AccessToken == "" || s.Tokens.TokenType == "" {
		return "", ErrCookie
	}
	return sealCookie(k.session[0], envelope{new(k.clock().UnixMilli()), s})
}
func (k *CookieKeys) OpenSession(value string, maxAge time.Duration) (*Session, error) {
	var e envelope
	if maxAge <= 0 || openCookie(k.session, value, &e) != nil || e.IssuedAt == nil || e.Data.Tokens.AccessToken == "" || e.Data.Tokens.TokenType == "" {
		return nil, ErrCookie
	}
	issued := time.UnixMilli(*e.IssuedAt)
	now := k.clock()
	if now.Before(issued) || now.UnixMilli() >= issued.Add(maxAge).UnixMilli() {
		return nil, ErrCookie
	}
	return &e.Data, nil
}
func (k *CookieKeys) SealPending(p map[string]Pending) (string, error) {
	return sealCookie(k.requests[0], p)
}
func (k *CookieKeys) OpenPending(value string) (map[string]Pending, error) {
	var p map[string]Pending
	if openCookie(k.requests, value, &p) != nil || p == nil {
		return nil, ErrCookie
	}
	now := k.clock()
	for state, v := range p {
		created := time.UnixMilli(v.CreatedAt)
		if state == "" || v.CodeVerifier == "" || now.Before(created) || now.UnixMilli() >= created.Add(10*time.Minute).UnixMilli() {
			delete(p, state)
		}
	}
	return p, nil
}
