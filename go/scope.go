package oauth2

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
)

// ErrScopeSyntax indicates invalid RFC 6749 scope syntax.
var ErrScopeSyntax = errors.New("invalid OAuth scope syntax")

// Scope is an immutable ordered set of RFC 6749 scope tokens. Its zero value
// represents an omitted scope. ParseScope("") returns a present, empty set.
type Scope struct {
	tokens  []string
	members map[string]struct{}
}

// NewScope validates individual tokens and removes duplicates in first-seen order.
func NewScope(tokens ...string) (Scope, error) {
	s := emptyScope(len(tokens))
	for _, token := range tokens {
		if token == "" || strings.IndexFunc(token, func(c rune) bool { return c < 0x21 || c > 0x7e || c == '"' || c == '\\' }) >= 0 {
			return Scope{}, ErrScopeSyntax
		}
		s.add(token)
	}
	return s, nil
}

func emptyScope(capacity int) Scope {
	return Scope{tokens: make([]string, 0, capacity), members: make(map[string]struct{}, capacity)}
}

// add is used only while constructing a new set.
func (s *Scope) add(token string) {
	if !s.Has(token) {
		s.tokens = append(s.tokens, token)
		s.members[token] = struct{}{}
	}
}

func ParseScope(value string) (Scope, error) {
	if value == "" {
		return NewScope()
	}
	return NewScope(strings.Split(value, " ")...)
}

func scopeParameter(form url.Values) (Scope, error) {
	if !form.Has("scope") {
		return Scope{}, nil
	}
	scope, err := ParseScope(form.Get("scope"))
	if err != nil {
		return Scope{}, oauthFailure("invalid_scope")
	}
	return scope, nil
}

func (s Scope) Present() bool         { return s.tokens != nil }
func (s Scope) Len() int              { return len(s.tokens) }
func (s Scope) Tokens() []string      { return slices.Clone(s.tokens) }
func (s Scope) String() string        { return strings.Join(s.tokens, " ") }
func (s Scope) Has(token string) bool { _, ok := s.members[token]; return ok }
func (s Scope) Contains(required Scope) bool {
	for _, token := range required.tokens {
		if !s.Has(token) {
			return false
		}
	}
	return true
}
func (s Scope) Equal(other Scope) bool {
	return s.Present() == other.Present() && s.Len() == other.Len() && s.Contains(other)
}

// Union preserves the order of the left operand followed by new tokens on the right.
func (s Scope) Union(other Scope) Scope {
	if !other.Present() {
		return s
	}
	if !s.Present() {
		return other
	}
	out := emptyScope(s.Len() + other.Len())
	for _, v := range s.tokens {
		out.add(v)
	}
	for _, v := range other.tokens {
		out.add(v)
	}
	return out
}

// Intersection preserves the left operand's order. An omitted operand yields
// an omitted result.
func (s Scope) Intersection(other Scope) Scope {
	if !s.Present() || !other.Present() {
		return Scope{}
	}
	out := emptyScope(min(s.Len(), other.Len()))
	for _, v := range s.tokens {
		if other.Has(v) {
			out.add(v)
		}
	}
	return out
}

// Difference removes other’s tokens, preserving the left operand's order and presence.
func (s Scope) Difference(other Scope) Scope {
	if !s.Present() || other.Len() == 0 {
		return s
	}
	out := emptyScope(s.Len())
	for _, token := range s.tokens {
		if !other.Has(token) {
			out.add(token)
		}
	}
	return out
}

func (s Scope) MarshalJSON() ([]byte, error) {
	if !s.Present() {
		return []byte("null"), nil
	}
	return json.Marshal(s.String())
}

func (s *Scope) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		*s = Scope{}
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	parsed, err := ParseScope(value)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}
