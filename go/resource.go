package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// IntrospectionTokenReader verifies opaque credentials against a trusted
// RFC 7662 endpoint. Configure Issuer and Audience to require those claims.
// Share one reader by pointer: it must not be copied after its first use.
type IntrospectionTokenReader struct {
	Client *DirectClient
	Lookup ModelLookup
	// Project receives verified introspection claims and can resolve application
	// models using extension fields. Each callback takes precedence over its
	// corresponding ID lookup. A projected identity must match its claim.
	Project ClaimProjection
	// Timeout defaults to five seconds. MaxResponseBytes defaults to 64 KiB.
	Timeout          time.Duration
	MaxResponseBytes int64
	Issuer, Audience string
	// CacheTTL reuses an active answer for the same token for up to this long
	// instead of calling the endpoint again. Zero, the default, introspects every
	// request; MaxIntrospectionCacheTTL is the most. A reused answer is checked
	// and projected again on every request, and never outlives the token's exp.
	// The cache is keyed by a SHA-256 digest, never the token. For up to CacheTTL,
	// a token the authorization server revoked, or whose user lost a permission,
	// still authenticates here, so keep it short where that matters.
	CacheTTL time.Duration
	// CacheMaxEntries bounds the cached answers, dropping the oldest first. Zero
	// selects DefaultIntrospectionCacheMaxEntries.
	CacheMaxEntries int

	cache introspectionCache
}

// ClaimProjection constructs application models from a verified claim set.
type ClaimProjection struct {
	Client func(context.Context, map[string]json.RawMessage) (Client, error)
	User   func(context.Context, map[string]json.RawMessage) (User, error)
}

func (p ClaimProjection) lookup(fallback ModelLookup, data map[string]json.RawMessage) ModelLookup {
	// Application callbacks get independent snapshots so an extension decoder
	// cannot overwrite protocol evidence or another callback's inputs.
	snapshot := func() map[string]json.RawMessage { return cloneClaims(data) }
	if p.Client != nil {
		fallback.Client = func(ctx context.Context, _ string) (Client, error) { return p.Client(ctx, snapshot()) }
	}
	if p.User != nil {
		fallback.User = func(ctx context.Context, _ string) (User, error) { return p.User(ctx, snapshot()) }
	}
	return fallback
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
	if depth > maxActorChainDepth {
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
	if IsSecretPlaceholder(access) {
		return nil, nil
	}
	if r.Client == nil || (r.Lookup.Client == nil && r.Project.Client == nil) {
		return nil, errors.New("introspection reader requires client and model lookup")
	}
	if r.Timeout < 0 || r.MaxResponseBytes < 0 || r.MaxResponseBytes == math.MaxInt64 {
		return nil, errors.New("invalid introspection request limits")
	}
	if err := r.checkCacheLimits(); err != nil {
		return nil, err
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	limit := r.MaxResponseBytes
	if limit == 0 {
		limit = 65536
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	data, err := r.cached(access, func() (map[string]json.RawMessage, error) {
		return r.Client.introspect(requestCtx, access, limit)
	})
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
	t := &Token{AccessToken: secret(access), Claims: data}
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
	return tokenFromClaims(ctx, t, r.Project.lookup(r.Lookup, data), typ)
}

func tokenFromClaims(ctx context.Context, t *Token, lookup ModelLookup, typ string) (*Token, error) {
	data := t.Claims
	var err error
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
	t.Client, err = lookup.Client(ctx, id)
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
			if lookup.User == nil {
				return nil, nil
			}
			t.User, err = lookup.User(ctx, sub)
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

var dpopHeader = regexp.MustCompile(`^ *[Dd][Pp][Oo][Pp] +([A-Za-z0-9._~+/-]+=*) *$`)
var bearerHeader = regexp.MustCompile(`^ *[Bb][Ee][Aa][Rr][Ee][Rr] +([A-Za-z0-9._~+/-]+=*) *$`)

type tokenContextKey struct{}

// RequestToken retrieves the token accepted by BearerHandler.
func RequestToken(ctx context.Context) (*Token, bool) {
	t, ok := ctx.Value(tokenContextKey{}).(*Token)
	return t, ok
}

// ScopeRequirement decides which authenticated tokens may use a resource.
// Satisfies defaults to exact set containment and runs after token and DPoP
// verification. Applications may supply their own permission hierarchy here.
type ScopeRequirement struct {
	Required  Scope
	Satisfies func(granted, required Scope) bool
}

func (s ScopeRequirement) allows(granted Scope) bool {
	if s.Required.Len() == 0 {
		return true
	}
	if granted.Len() == 0 {
		return false
	}
	if s.Satisfies != nil {
		return s.Satisfies(granted, s.Required)
	}
	return granted.Contains(s.Required)
}

// BearerHandler protects next with an Authorization-header bearer credential.
func BearerHandler(reader TokenReader, clock Clock, required []string, next http.Handler) http.Handler {
	scopes, err := NewScope(required...)
	requirement := ScopeRequirement{Required: scopes}
	if err != nil {
		return protectedHandler(reader, clock, func(Scope) bool { return false }, next, "", nil, resourceProtection{realm: defaultRealm})
	}
	return requirement.BearerHandler(reader, clock, next)
}

// BearerHandler protects next with a bearer access token that meets s.
func (s ScopeRequirement) BearerHandler(reader TokenReader, clock Clock, next http.Handler) http.Handler {
	return protectedHandler(reader, clock, s.allows, next, "", nil, resourceProtection{realm: defaultRealm})
}

// DPoPHandler accepts bearer credentials and verifies sender-constrained ones
// against the configured public origin. Inbound Host and forwarded headers
// cannot change the expected proof target.
func DPoPHandler(reader TokenReader, clock Clock, required []string, next http.Handler, origin string, replay DPoPReplayStore) (http.Handler, error) {
	scopes, err := NewScope(required...)
	if err != nil {
		return nil, err
	}
	return (ScopeRequirement{Required: scopes}).DPoPHandler(reader, clock, next, origin, replay)
}

// DPoPHandler is like BearerHandler and also verifies DPoP-bound tokens against
// origin.
func (s ScopeRequirement) DPoPHandler(reader TokenReader, clock Clock, next http.Handler, origin string, replay DPoPReplayStore) (http.Handler, error) {
	if replay == nil {
		return nil, errors.New("DPoP replay store required")
	}
	base, err := resourceDPoPOrigin(origin)
	if err != nil {
		return nil, err
	}
	return protectedHandler(reader, clock, s.allows, next, base, &DPoPVerifier{Clock: clock, Replay: replay}, resourceProtection{realm: defaultRealm}), nil
}

func protectedHandler(reader TokenReader, clock Clock, allows func(Scope) bool, next http.Handler, origin string, verifier *DPoPVerifier, settings resourceProtection) http.Handler {
	if reader == nil || clock == nil || next == nil {
		panic("oauth2: missing bearer handler dependency")
	}
	return resourceMiddleware(func(ctx context.Context, r *http.Request) (*Token, *Error) {
		return verifyResource(ctx, r, reader, clock, allows, origin, verifier, settings)
	}, settings.format, next)
}

type resourceCheck func(context.Context, *http.Request) (*Token, *Error)

func resourceMiddleware(check resourceCheck, format ErrorFormat, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, failure := check(r.Context(), r)
		if failure != nil {
			_ = failure.Write(w, format)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenContextKey{}, token)))
	})
}

func verifyResource(ctx context.Context, r *http.Request, reader TokenReader, clock Clock, allows func(Scope) bool, origin string, verifier *DPoPVerifier, settings resourceProtection) (*Token, *Error) {
	if err := checkRequestHost(r); err != nil {
		return nil, ProtocolError(err)
	}
	failure := func(code string, _ bool) *Error {
		h := make(http.Header)
		status := errorCodes[code].status
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			plain, _ := NewError(ErrorOptions{Code: code})
			scope := ""
			if code == "insufficient_scope" {
				scope = settings.requiredScope
			}
			h.Set("WWW-Authenticate", bearerChallenge(settings.realm, code, plain.problem.Detail(), scope, verifier != nil))
		}
		e, _ := NewError(ErrorOptions{Code: code, Headers: h})
		return e
	}
	headers := r.Header.Values("Authorization")
	if len(headers) > 1 || r.URL.Query().Has("access_token") {
		return nil, failure("invalid_request", false)
	}
	var credential string
	var ok, bound bool
	if len(headers) == 1 {
		credential, ok = ParseBearerHeader(headers[0])
		if !ok && verifier != nil {
			credential, bound = ParseDPoPHeader(headers[0])
			ok = bound
		}
	}
	if !ok && settings.formLimit > 0 {
		credential, ok = resourceFormToken(r, settings.formLimit)
	}
	if !ok {
		return nil, failure("access_denied", true)
	}
	if IsSecretPlaceholder(credential) {
		return nil, failure("invalid_token", false)
	}
	t, err := reader.GetToken(ctx, credential)
	if err != nil {
		return nil, ProtocolError(err)
	}
	if t == nil || bound != (t.Confirmation != nil) && !(settings.acceptBound && !bound) || t.Client == nil || StoredExpired(clock(), t.ExpiresAt, settings.skew) {
		return nil, failure("invalid_token", false)
	}
	if bound {
		proofs := r.Header.Values("DPoP")
		if len(proofs) != 1 || t.Confirmation.Thumbprint == "" {
			return nil, failure("invalid_token", false)
		}
		target := settings.proofTarget
		if settings.resolveTarget != nil {
			target, err = settings.resolveTarget(ctx, r)
			if err != nil {
				return nil, ProtocolError(err)
			}
			if target == "" {
				return nil, ProtocolError(errors.New("empty DPoP target"))
			}
		} else if target == "" {
			target = origin + r.URL.EscapedPath()
		}
		_, err := verifier.Verify(ctx, proofs[0], r.Method, target, credential, t.Confirmation.Thumbprint)
		if err != nil {
			refusal := ProtocolError(err)
			switch refusal.Code() {
			case "use_dpop_nonce":
				h := refusal.problem.Headers()
				h.Set("WWW-Authenticate", `DPoP realm="`+settings.realm+`", algs="ES256", error="use_dpop_nonce"`)
				unauthorized, _ := newError(ErrorOptions{Code: refusal.Code(), Headers: h}, http.StatusUnauthorized)
				return nil, unauthorized
			case "invalid_dpop_proof":
				return nil, failure("invalid_token", false)
			default:
				return nil, refusal
			}
		}
	}
	if _, err = t.Subject(); err != nil {
		return nil, failure("invalid_token", false)
	}
	if !allows(t.Scope) {
		return nil, failure("insufficient_scope", false)
	}
	if settings.requireUser && t.User == nil {
		return nil, failure("invalid_token", false)
	}
	return t, nil
}

var (
	bearerChallengeCodes = map[string]bool{"invalid_request": true, "invalid_token": true, "insufficient_scope": true}
	dpopChallengeCodes   = map[string]bool{"invalid_request": true, "invalid_token": true, "insufficient_scope": true, "invalid_dpop_proof": true, "use_dpop_nonce": true}
)

// bearerChallenge builds the RFC 6750 section 3 challenge, followed by the
// RFC 9449 DPoP challenge when DPoP is enabled, as spec/errors.yaml describes.
func bearerChallenge(realm, code, description, scope string, dpop bool) string {
	description = challengeDescription(description)
	if !challengeScope(scope) {
		scope = ""
	}
	params := func(codes map[string]bool, extra ...string) string {
		parts := append([]string{`realm="` + realm + `"`}, extra...)
		if codes[code] {
			parts = append(parts, `error="`+code+`"`)
			if description != "" {
				parts = append(parts, `error_description="`+description+`"`)
			}
		}
		if scope != "" {
			parts = append(parts, `scope="`+scope+`"`)
		}
		return strings.Join(parts, ", ")
	}
	out := "Bearer " + params(bearerChallengeCodes)
	if dpop {
		out += ", DPoP " + params(dpopChallengeCodes, `algs="ES256"`)
	}
	return out
}

func challengeDescription(text string) string {
	var b strings.Builder
	for _, r := range text {
		switch {
		case r < 0x20 || r == 0x7f:
		case r == '"':
			b.WriteByte('\'')
		case r == '\\' || r > 0x7e:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func challengeScope(scope string) bool {
	if scope == "" {
		return false
	}
	for _, r := range scope {
		if r != ' ' && (r < 0x21 || r == '"' || r == '\\' || r > 0x7e) {
			return false
		}
	}
	return true
}
