package oauth2

import (
	"bytes"
	"context"
	"errors"
	"github.com/udibo/oauth2/go/internal/formurl"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ResourceContext supplies the token reader and trusted public origin for one
// resource. DPoP verification uses Origin together with the request path.
type ResourceContext struct {
	Tokens TokenReader
	Origin string
}

// ResourceServerOptions configures a protected handler. Supply Services or
// Resolve. MaxTokenBodyBytes defaults to 16 KiB for form-encoded POST bodies.
type ResourceServerOptions struct {
	// DPoPURL resolves the trusted public target when a proxy rewrites paths.
	// Returning an empty target or an error refuses the request.
	DPoPURL           func(context.Context, *http.Request, ResourceContext) (string, error)
	ProofPolicy       DPoPProofPolicy
	Nonce             DPoPNoncePolicy
	Services          *ResourceContext
	Resolve           func(context.Context, *http.Request) (ResourceContext, error)
	Clock             Clock
	Scope             ScopeRequirement
	Replay            DPoPReplayStore
	Realm             string
	ClockSkew         time.Duration
	MaxTokenBodyBytes int64
	ErrorFormat       ErrorFormat
	// AcceptBoundTokensAsBearer accepts a DPoP-bound token (one with a
	// Confirmation, the cnf.jkt claim) presented as Bearer when Replay is
	// nil. Off by default: a bound token is meant to be used only with a
	// proof of its key (RFC 9449 section 7.1), so a stolen one must not work
	// as a plain bearer token. Ignored when Replay is set, which always
	// refuses a bound token presented as Bearer.
	AcceptBoundTokensAsBearer bool
}

// NewResourceHandler protects next with a static or request-scoped reader.
func NewResourceHandler(o ResourceServerOptions, next http.Handler) (http.Handler, error) {
	if next == nil {
		return nil, errors.New("resource handler required")
	}
	server, err := NewResourceServer(o)
	if err != nil {
		return nil, err
	}
	return server.Protect(next), nil
}

// ResourceServer verifies credentials for a resource and its middleware.
type ResourceServer struct {
	check     resourceCheck
	format    ErrorFormat
	satisfies func(Scope, Scope) bool
}

// Authenticate returns the verified token or the protocol error, including its
// challenge headers. A form credential remains readable by subsequent handlers.
func (s *ResourceServer) Authenticate(ctx context.Context, r *http.Request) (*Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || r.URL == nil {
		return nil, errors.New("resource request required")
	}
	t, e := s.check(ctx, r)
	if e != nil {
		return nil, e
	}
	return t, nil
}

// HasScope applies the server's scope policy to an authenticated token.
func (s *ResourceServer) HasScope(token *Token, required Scope) bool {
	return token != nil && (ScopeRequirement{Required: required, Satisfies: s.satisfies}).allows(token.Scope)
}

// Protect makes the verified token available through RequestToken.
func (s *ResourceServer) Protect(next http.Handler) http.Handler {
	if next == nil {
		panic("oauth2: resource handler required")
	}
	return resourceMiddleware(s.check, s.format, next)
}

// NewResourceServer requires exactly one of Services or Resolve, and a clock.
func NewResourceServer(o ResourceServerOptions) (*ResourceServer, error) {
	if (o.Services == nil) == (o.Resolve == nil) || o.Clock == nil {
		return nil, errors.New("one resource configuration and a clock are required")
	}
	policy, err := o.ProofPolicy.snapshot(o.Replay, o.Nonce)
	if err != nil {
		return nil, err
	}
	if o.ClockSkew < 0 || o.MaxTokenBodyBytes < 0 || o.MaxTokenBodyBytes == math.MaxInt64 || (o.ErrorFormat != OAuthFormat && o.ErrorFormat != ProblemDetailsFormat) {
		return nil, errors.New("invalid resource verification options")
	}
	if o.Realm == "" {
		o.Realm = defaultRealm
	}
	for _, r := range o.Realm {
		if r < 32 || r > 126 {
			return nil, errors.New("resource realm must be printable ASCII")
		}
	}
	realm := quoteRealm(o.Realm)
	if o.MaxTokenBodyBytes == 0 {
		o.MaxTokenBodyBytes = defaultMaxTokenBodyBytes
	}
	settings := resourceProtection{realm: realm, requiredScope: o.Scope.Required.String(), format: o.ErrorFormat, skew: o.ClockSkew, formLimit: o.MaxTokenBodyBytes, acceptBound: o.AcceptBoundTokensAsBearer && o.Replay == nil}
	build := func(s ResourceContext) (resourceCheck, error) {
		if s.Tokens == nil {
			return nil, errors.New("resource token reader required")
		}
		var verifier *DPoPVerifier
		var origin string
		if o.Replay != nil {
			var err error
			if o.DPoPURL == nil {
				origin, err = resourceDPoPOrigin(s.Origin)
			}
			if err != nil {
				return nil, err
			}
			verifier = &DPoPVerifier{Clock: o.Clock, Replay: o.Replay, Policy: policy, Nonce: o.Nonce}
		}
		local := settings
		if o.DPoPURL != nil {
			local.resolveTarget = func(ctx context.Context, r *http.Request) (string, error) { return o.DPoPURL(ctx, r, s) }
		}
		return func(ctx context.Context, r *http.Request) (*Token, *Error) {
			return verifyResource(ctx, r, s.Tokens, o.Clock, o.Scope.allows, origin, verifier, local)
		}, nil
	}
	server := &ResourceServer{format: o.ErrorFormat, satisfies: o.Scope.Satisfies}
	if o.Services != nil {
		server.check, err = build(*o.Services)
		if err != nil {
			return nil, err
		}
	} else {
		server.check = func(ctx context.Context, r *http.Request) (*Token, *Error) {
			if err := checkRequestHost(r); err != nil {
				return nil, ProtocolError(err)
			}
			s, err := o.Resolve(ctx, r)
			if err != nil {
				return nil, ProtocolError(err)
			}
			check, err := build(s)
			if err != nil {
				return nil, ProtocolError(err)
			}
			return check(ctx, r)
		}
	}
	return server, nil
}

type resourceProtection struct {
	requireUser   bool
	resolveTarget func(context.Context, *http.Request) (string, error)
	proofTarget   string
	realm         string
	requiredScope string
	format        ErrorFormat
	skew          time.Duration
	formLimit     int64
	acceptBound   bool
}

func resourceDPoPOrigin(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("public DPoP origin required")
	}
	return u.Scheme + "://" + u.Host, nil
}

// ParseBearerHeader and ParseDPoPHeader recognize a single Authorization field.
func ParseBearerHeader(field string) (string, bool) {
	return parseCredentialHeader(bearerHeader.FindStringSubmatch(field))
}

// ParseDPoPHeader returns the token from an Authorization field that uses the
// DPoP scheme.
func ParseDPoPHeader(field string) (string, bool) {
	return parseCredentialHeader(dpopHeader.FindStringSubmatch(field))
}
func parseCredentialHeader(match []string) (string, bool) {
	if len(match) == 0 {
		return "", false
	}
	return match[1], true
}

// A downstream handler may still read the complete form and close the original body.
type replayedForm struct {
	io.Reader
	io.Closer
}

func resourceFormToken(r *http.Request, limit int64) (string, bool) {
	if r.Method != http.MethodPost || r.Body == nil || r.ContentLength > limit || len(r.Header.Values("Content-Type")) != 1 {
		return "", false
	}
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	r.Body = replayedForm{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
	if err != nil || int64(len(body)) > limit {
		return "", false
	}
	form := formurl.Values(string(body))
	if len(form["access_token"]) != 1 {
		return "", false
	}
	return ParseBearerHeader("Bearer " + form.Get("access_token"))
}

// defaultMaxTokenBodyBytes is spec/defaults.yaml max_token_body_bytes.
const defaultMaxTokenBodyBytes = 16 << 10

const defaultRealm = "Service"

func quoteRealm(realm string) string {
	return strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(realm)
}
