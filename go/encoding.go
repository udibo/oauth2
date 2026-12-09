package oauth2

import (
	"crypto/sha256"
	"crypto/subtle"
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
	return randomCredential()
}

const (
	// MinVerifierLength is the shortest PKCE code verifier RFC 7636 allows.
	MinVerifierLength = 43
	// MaxVerifierLength is the longest PKCE code verifier RFC 7636 allows.
	MaxVerifierLength = 128
)

// ChallengeMethod transforms a verifier for storage and comparison.
type ChallengeMethod func(string) string

// ChallengeMethods contains application-defined transforms. S256 is built in.
type ChallengeMethods map[string]ChallengeMethod

// Lookup returns the transform for name. An empty name and S256 select
// S256Challenge; an unknown name returns nil.
func (m ChallengeMethods) Lookup(name string) ChallengeMethod {
	if name == "" || name == "S256" {
		return S256Challenge
	}
	return m[name]
}

// ValidCodeChallenge checks the wire grammar for standard challenge methods.
// Custom formats belong to their registered transform.
func ValidCodeChallenge(challenge, method string) bool {
	if method == "" || method == "S256" || method == "plain" {
		return ValidVerifier(challenge)
	}
	return challenge != ""
}

// VerifyCodeChallenge compares a verifier with a stored challenge using the
// built-in S256 transform. Unknown methods are refused.
func VerifyCodeChallenge(verifier, challenge, method string) bool {
	return ChallengeMethods(nil).verify(verifier, challenge, method)
}

func (m ChallengeMethods) verify(verifier, challenge, method string) bool {
	transform := m.Lookup(method)
	if transform == nil || challenge == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(transform(verifier)), []byte(challenge)) == 1
}

// ValidVerifier checks the RFC 7636 verifier grammar.
func ValidVerifier(s string) bool {
	if len(s) < MinVerifierLength || len(s) > MaxVerifierLength {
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

// canonicalCompactJWS reports whether value has three segments, each the one
// unpadded base64url spelling of its bytes (RFC 7515 section 2). Refusing
// other spellings keeps one token from having several strings that verify.
func canonicalCompactJWS(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if !canonicalBase64URL(part) {
			return false
		}
	}
	return true
}

func canonicalBase64URL(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	if len(value)%4 == 1 {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil
}
