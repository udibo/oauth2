package oauth2

import (
	"bytes"
	"context"
	"errors"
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
}

// NewResourceHandler protects next with a static or request-scoped reader.
func NewResourceHandler(o ResourceServerOptions, next http.Handler) (http.Handler, error) {
	if (o.Services == nil) == (o.Resolve == nil) || o.Clock == nil || next == nil {
		return nil, errors.New("one resource configuration, a clock and a handler are required")
	}
	policy, err := o.ProofPolicy.snapshot(o.Replay, o.Nonce)
	if err != nil {
		return nil, err
	}
	if o.ClockSkew < 0 || o.MaxTokenBodyBytes < 0 || o.MaxTokenBodyBytes == math.MaxInt64 || (o.ErrorFormat != OAuthFormat && o.ErrorFormat != ProblemDetailsFormat) {
		return nil, errors.New("invalid resource verification options")
	}
	if o.Realm == "" {
		o.Realm = "Service"
	}
	for _, r := range o.Realm {
		if r < 32 || r > 126 {
			return nil, errors.New("resource realm must be printable ASCII")
		}
	}
	realm := strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(o.Realm)
	if o.MaxTokenBodyBytes == 0 {
		o.MaxTokenBodyBytes = 16 << 10
	}
	settings := resourceProtection{realm: realm, format: o.ErrorFormat, skew: o.ClockSkew, formLimit: o.MaxTokenBodyBytes}
	build := func(s ResourceContext) (http.Handler, error) {
		if s.Tokens == nil {
			return nil, errors.New("resource token reader required")
		}
		var verifier *DPoPVerifier
		var origin string
		if o.Replay != nil {
			var err error
			origin, err = resourceDPoPOrigin(s.Origin)
			if err != nil {
				return nil, err
			}
			verifier = &DPoPVerifier{Clock: o.Clock, Replay: o.Replay, Policy: policy, Nonce: o.Nonce}
		}
		return protectedHandler(s.Tokens, o.Clock, o.Scope.allows, next, origin, verifier, settings), nil
	}
	if o.Services != nil {
		return build(*o.Services)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := o.Resolve(r.Context(), r)
		if err == nil {
			var h http.Handler
			h, err = build(s)
			if err == nil {
				h.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		_ = ProtocolError(err).Write(w, o.ErrorFormat)
	}), nil
}

type resourceProtection struct {
	requireUser bool
	proofTarget string
	realm       string
	format      ErrorFormat
	skew        time.Duration
	formLimit   int64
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
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form["access_token"]) != 1 {
		return "", false
	}
	return ParseBearerHeader("Bearer " + form.Get("access_token"))
}
