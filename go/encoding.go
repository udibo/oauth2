package oauth2

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"unicode/utf8"
)

var formEscapes = strings.NewReplacer("~", "%7E", "%2A", "*")

// BasicAuth encodes an OAuth client ID and secret as an Authorization header.
func BasicAuth(clientID, secret string) string {
	form := func(s string) string { return formEscapes.Replace(url.QueryEscape(s)) }
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(form(clientID)+":"+form(secret)))
}

// ParseBasicAuth reads credentials from a Basic header.
func ParseBasicAuth(header string) (id, secret string, ok bool) {
	scheme, encoded, found := strings.Cut(strings.Trim(header, " "), " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	encoded = strings.TrimLeft(encoded, " ")
	if strings.ContainsAny(encoded, "\r\n") {
		return "", "", false
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return "", "", false
	}
	// The reference decodes Basic to ISO-8859-1 before form-decoding UTF-8.
	var raw strings.Builder
	for _, b := range data {
		raw.WriteRune(rune(b))
	}
	user, pass, found := strings.Cut(raw.String(), ":")
	if !found || user == "" || strings.ContainsAny(pass, "\r\n") {
		return "", "", false
	}
	decode := func(s string) string {
		v, err := url.QueryUnescape(s)
		if err != nil || !utf8.ValidString(v) {
			return s
		}
		return v
	}
	return decode(user), decode(pass), true
}

// NewVerifier creates a PKCE verifier containing 256 random bits.
func NewVerifier() string {
	var secret [32]byte
	rand.Read(secret[:])
	return base64.RawURLEncoding.EncodeToString(secret[:])
}

// ValidVerifier checks the RFC 7636 verifier grammar.
func ValidVerifier(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	return true
}

// S256Challenge computes the unpadded PKCE challenge.
func S256Challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// ParseScope parses RFC 6749 scope tokens in first-seen order.
func ParseScope(s string) ([]string, error) {
	tokens := []string{}
	if s == "" {
		return tokens, nil
	}
	seen := make(map[string]bool)
	for _, token := range strings.Split(s, " ") {
		if token == "" || strings.IndexFunc(token, func(c rune) bool { return c < 0x21 || c > 0x7e || c == '"' || c == '\\' }) >= 0 {
			e, _ := NewError(ErrorOptions{Code: "invalid_scope", Message: "invalid scope token"})
			return nil, e
		}
		if !seen[token] {
			seen[token] = true
			tokens = append(tokens, token)
		}
	}
	return tokens, nil
}
