package bff

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/textlen"
)

const maxListedSignIns = 3

// loginState is the pending cookie's value when pending requests are kept on
// the server: the browser binding, a digest of each pending state and, between
// parallel Strict sign-ins, the session the last callback opened.
type loginState struct {
	binding string
	pending []string
	session oauth2.Secret
}

func parseLoginState(value string) loginState {
	parts := strings.Split(value, ".")
	s := loginState{binding: parts[0]}
	for _, part := range parts[1:] {
		if encoded, ok := strings.CutPrefix(part, "s:"); ok {
			id, err := base64.RawURLEncoding.DecodeString(encoded)
			if err == nil && textlen.UTF16(string(id)) <= maxRecordedSessionIDLength {
				s.session, _ = oauth2.NewSecret(string(id))
			}
		} else if part != "" {
			s.pending = append(s.pending, part)
		}
	}
	return s
}

func stateDigest(state string) string {
	sum := sha256.Sum256([]byte(state))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *loginState) add(state string) {
	s.pending = append(s.pending, stateDigest(state))
	s.pending = s.pending[max(0, len(s.pending)-maxListedSignIns):]
}

func (s *loginState) remove(state string) {
	digest := stateDigest(state)
	s.pending = slices.DeleteFunc(s.pending, func(v string) bool { return v == digest })
}

func (s loginState) encodeCookie() string {
	parts := append([]string{s.binding}, s.pending...)
	if !s.session.IsEmpty() {
		parts = append(parts, "s:"+base64.RawURLEncoding.EncodeToString([]byte(s.session.Expose())))
	}
	return strings.Join(parts, ".")
}
