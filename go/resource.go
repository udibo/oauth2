package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// IntrospectionTokenReader verifies opaque credentials against a trusted
// RFC 7662 endpoint. Configure Issuer and Audience to require those claims.
type IntrospectionTokenReader struct {
	Client           *DirectClient
	Lookup           ModelLookup
	Issuer, Audience string
}

func hasAudience(raw json.RawMessage, expected string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == expected
	}
	var many []*string
	if json.Unmarshal(raw, &many) != nil {
		return false
	}
	found := false
	for _, value := range many {
		if value == nil || *value == "" {
			return false
		}
		found = found || *value == expected
	}
	return found
}
func numericDate(raw json.RawMessage) (time.Time, bool) {
	// Match the range of the reference implementation’s ECMAScript Date.
	var value *float64
	if json.Unmarshal(raw, &value) != nil || value == nil || math.Abs(*value) > 8640000000000 {
		return time.Time{}, false
	}
	whole, frac := math.Modf(*value)
	return time.Unix(int64(whole), int64(frac*1e9)), true
}
func actorClaim(raw json.RawMessage, depth int) (*Actor, bool) {
	if raw == nil {
		return nil, true
	}
	if depth > 8 {
		return nil, false
	}
	fields, err := readMembers(raw)
	if err != nil {
		return nil, false
	}
	a := &Actor{Subject: memberString(fields, "sub"), ClientID: memberString(fields, "client_id")}
	if a.Subject == "" || a.ClientID == "" {
		return nil, false
	}
	inner, ok := actorClaim(fields["act"], depth+1)
	a.Actor = inner
	return a, ok
}

// GetToken returns nil for an inactive token or one with malformed claims.
// Introspection or model lookup failures take the ordinary error channel.
func (r *IntrospectionTokenReader) GetToken(ctx context.Context, access string) (*Token, error) {
	if r.Client == nil || r.Lookup.Client == nil {
		return nil, errors.New("introspection reader requires client and model lookup")
	}
	data, err := r.Client.Introspect(ctx, access)
	if err != nil {
		e, _ := NewError(ErrorOptions{Code: "temporarily_unavailable", Cause: err})
		return nil, e
	}
	if !bytes.Equal(data["active"], []byte("true")) {
		return nil, nil
	}
	typ := memberString(data, "token_type")
	if !strings.EqualFold(typ, "Bearer") && !strings.EqualFold(typ, "DPoP") {
		return nil, nil
	}
	if r.Issuer != "" && r.Issuer != memberString(data, "iss") {
		return nil, nil
	}
	if r.Audience != "" && !hasAudience(data["aud"], r.Audience) {
		return nil, nil
	}
	t := &Token{AccessToken: access, Claims: data}
	now := r.Client.options.Clock()
	if v := data["exp"]; v != nil {
		exp, ok := numericDate(v)
		if !ok || StoredExpired(now, &exp, 0) {
			return nil, nil
		}
		t.ExpiresAt = &exp
	}
	if v := data["nbf"]; v != nil {
		nbf, ok := numericDate(v)
		if !ok || now.Before(nbf) {
			return nil, nil
		}
	}
	if v := data["cnf"]; v != nil {
		cnf, err := readMembers(v)
		if err != nil {
			return nil, nil
		}
		jkt := memberString(cnf, "jkt")
		if jkt == "" {
			return nil, nil
		}
		t.Confirmation = &Confirmation{Thumbprint: jkt}
	}
	if strings.EqualFold(typ, "DPoP") && t.Confirmation == nil {
		return nil, nil
	}
	var valid bool
	t.Actor, valid = actorClaim(data["act"], 1)
	if !valid {
		return nil, nil
	}
	if v := data["scope"]; v != nil {
		var scope *string
		if json.Unmarshal(v, &scope) != nil || scope == nil {
			return nil, nil
		}
		t.Scope, err = ParseScope(*scope)
		if err != nil {
			return nil, nil
		}
	}
	id := memberString(data, "client_id")
	if id == "" {
		return nil, nil
	}
	t.Client, err = r.Lookup.Client(ctx, id)
	if err != nil {
		return nil, err
	}
	if t.Client == nil || t.Client.ClientID() != id {
		return nil, nil
	}
	if v := data["sub"]; v != nil {
		sub := memberString(data, "sub")
		if sub == "" {
			return nil, nil
		}
		if sub != id {
			if r.Lookup.User == nil {
				return nil, nil
			}
			t.User, err = r.Lookup.User(ctx, sub)
			if err != nil {
				return nil, err
			}
			if t.User == nil || t.User.UserID() != sub {
				return nil, nil
			}
		}
	}
	return t, nil
}

var bearerHeader = regexp.MustCompile(`^ *[Bb][Ee][Aa][Rr][Ee][Rr] +([A-Za-z0-9._~+/-]+=*) *$`)

type tokenContextKey struct{}

// RequestToken retrieves the token accepted by BearerHandler.
func RequestToken(ctx context.Context) (*Token, bool) {
	t, ok := ctx.Value(tokenContextKey{}).(*Token)
	return t, ok
}

// BearerHandler protects next with an Authorization-header bearer credential.
// Sender-constrained credentials always require their proof and are refused by
// this bearer-only handler.
func BearerHandler(reader TokenReader, clock Clock, required []string, next http.Handler) http.Handler {
	if reader == nil || clock == nil || next == nil {
		panic("oauth2: missing bearer handler dependency")
	}
	scopes := slices.Clone(required)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := func(code string, bare bool) {
			e, _ := NewError(ErrorOptions{Code: code})
			if e.StatusCode() == 401 || e.StatusCode() == 403 {
				challenge := `Bearer realm="resource"`
				if !bare {
					challenge += `, error="` + e.Code() + `"`
				}
				w.Header().Set("WWW-Authenticate", challenge)
			}
			_ = e.Write(w, OAuthFormat)
		}
		headers := r.Header.Values("Authorization")
		if len(headers) == 0 {
			fail("invalid_token", true)
			return
		}
		if len(headers) != 1 || r.URL.Query().Has("access_token") {
			fail("invalid_request", false)
			return
		}
		match := bearerHeader.FindStringSubmatch(headers[0])
		if match == nil {
			fail("invalid_token", false)
			return
		}
		t, err := reader.GetToken(r.Context(), match[1])
		if err != nil {
			_ = ProtocolError(err).Write(w, OAuthFormat)
			return
		}
		if t == nil || t.Confirmation != nil || t.Client == nil || StoredExpired(clock(), t.ExpiresAt, 0) {
			fail("invalid_token", false)
			return
		}
		if _, err = t.Subject(); err != nil {
			fail("invalid_token", false)
			return
		}
		for _, scope := range scopes {
			if !slices.Contains(t.Scope, scope) {
				fail("insufficient_scope", false)
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenContextKey{}, t)))
	})
}
