// Package oauth2 implements OAuth 2.0 and OpenID Connect clients,
// resource servers and authorization servers for Go's net/http.
//
// Use [DirectClient] to call an API, [ResourceServer] to protect one,
// or [AuthorizationServer] to issue tokens. Start with the [Go quickstart]
// to run a token request against a local issuer. For browser sign-in,
// follow the [authorization code flow with PKCE].
//
// Before setting up an issuer, [compare hosting options] to decide who
// operates sign-in and stores user accounts.
//
// [Go quickstart]: https://www.udibo.com/docs/oauth2/go/quickstart
// [authorization code flow with PKCE]: https://www.udibo.com/docs/oauth2/go/guides/add-sign-in
// [compare hosting options]: https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity
package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"

	httperror "github.com/udibo/http-error/go"
)

// ErrorFormat selects the error body returned by a protocol endpoint.
type ErrorFormat int

const (
	// OAuthFormat writes an RFC 6749 error object.
	OAuthFormat ErrorFormat = iota
	// ProblemDetailsFormat writes an RFC 9457 Problem Details object that keeps
	// the OAuth error members.
	ProblemDetailsFormat
)

// ErrorOptions supplies an OAuth error's code, internal diagnostic message,
// public error URI, extensions and response headers.
type ErrorOptions struct {
	// Status overrides the standard status for a local OAuth error. Zero selects the default.
	Status     int
	Code       string
	Message    string
	URI        string
	Extensions map[string]json.RawMessage
	Headers    http.Header
	Cause      error
}

// Error is a protocol error. Its diagnostic cause is available to errors.Is and errors.As.
type Error struct {
	problem           *httperror.Error
	code, uri         string
	upstream          bool
	protocol          *Error
	upstreamStatus    int
	upstreamCode      string
	retryAfterSeconds *int
}

// UpstreamStatus returns a refused permission check's HTTP status, or zero.
func (e *Error) UpstreamStatus() int { return e.upstreamStatus }

// UpstreamCode returns a refused permission check's short error identifier, or "".
func (e *Error) UpstreamCode() string { return e.upstreamCode }

// RetryAfterSeconds reports a single numeric delay supplied with a refusal.
func (e *Error) RetryAfterSeconds() (int, bool) {
	if e.retryAfterSeconds == nil {
		return 0, false
	}
	return *e.retryAfterSeconds, true
}

// NewError creates a protocol error using the status and title in spec/errors.yaml.
func NewError(o ErrorOptions) (*Error, error) {
	if o.Status != 0 && (o.Status < 400 || o.Status > 599) {
		return nil, fmt.Errorf("invalid OAuth error status %d", o.Status)
	}
	return newError(o, o.Status)
}

func newError(o ErrorOptions, status int) (*Error, error) {
	info, ok := errorCodes[o.Code]
	if !ok {
		return nil, fmt.Errorf("unknown OAuth error code %q", o.Code)
	}
	if status != 0 {
		info.status = status
	}
	ext := make(map[string]json.RawMessage, len(o.Extensions)+2)
	maps.Copy(ext, o.Extensions)
	code, _ := json.Marshal(o.Code)
	ext["error"] = code
	if o.URI != "" {
		uri, _ := json.Marshal(o.URI)
		ext["error_uri"] = uri
	} else if raw, ok := ext["error_uri"]; ok {
		if err := json.Unmarshal(raw, &o.URI); err != nil {
			return nil, fmt.Errorf("error_uri: %w", err)
		}
	}
	h := o.Headers.Clone()
	if h == nil {
		h = make(http.Header)
	}
	for name := range h {
		if http.CanonicalHeaderKey(name) == "Content-Type" {
			delete(h, name)
		}
	}
	options := httperror.Options{Status: &info.status, Title: info.title, Message: o.Message, Type: o.URI, Extensions: ext, Headers: h, Cause: o.Cause}
	problem, err := httperror.New(options)
	if err != nil {
		return nil, err
	}
	local := &Error{problem: problem, code: o.Code, uri: o.URI}
	// Keep the directly serialized error intact. The service boundary uses a
	// separate immutable problem so both wire formats apply the same filter.
	count := len(h)
	for name := range h {
		switch http.CanonicalHeaderKey(name) {
		case "Www-Authenticate", "Cache-Control", "Pragma":
			continue
		case "Retry-After":
			if o.Code == "temporarily_unavailable" {
				continue
			}
		case "Dpop-Nonce":
			if o.Code == "use_dpop_nonce" {
				continue
			}
		}
		delete(h, name)
	}
	if len(h) != count {
		options.Cause = local
		filtered, err := httperror.New(options)
		if err != nil {
			return nil, err
		}
		local.protocol = &Error{problem: filtered, code: o.Code, uri: o.URI}
	}
	return local, nil
}

// upstreamError is the constructor for protocol errors from client exchanges.
// Only callers that have checked the code against errorCodes use it.
func upstreamError(code, message string, cause error) *Error {
	e, _ := NewError(ErrorOptions{Code: code, Message: message, Cause: cause})
	e.upstream = true
	return e
}

// finishClientExchange classifies failures at the public client boundary.
// A transport's own timeout is an upstream failure. Cancellation by this
// caller is returned directly, including a deadline on its context.
func finishClientExchange(ctx context.Context, failure *error) {
	err := *failure
	if err == nil {
		return
	}
	if stopped := ctx.Err(); stopped != nil && errors.Is(err, stopped) {
		*failure = stopped
		return
	}
	if errors.Is(err, context.Canceled) {
		*failure = context.Canceled
		return
	}
	if e, ok := err.(*Error); ok && e != nil && e.IsUpstream() {
		return
	}
	code := "server_error"
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		code = "temporarily_unavailable"
	}
	*failure = upstreamError(code, "client exchange failed", err)
}

// IsUpstream reports whether this error describes the client's own exchange.
func (e *Error) IsUpstream() bool { return e.upstream }

// ProtocolError converts a service failure into a public endpoint error.
// Only a directly returned local OAuth error controls the response. Wrapped
// and upstream errors remain available as the unexposed cause.
func ProtocolError(err error) *Error {
	if e, ok := err.(*Error); ok && e != nil && !e.upstream {
		if e.protocol != nil {
			return e.protocol
		}
		return e
	}
	return privateServerError(err)
}

func privateServerError(err error) *Error {
	e, _ := NewError(ErrorOptions{Code: "server_error", Message: "unexpected error", Cause: err})
	return e
}

// At fixed-answer endpoints an application's direct local 4xx refusal selects
// only the endpoint's public outcome. All application details remain private.
func fixedServiceError(ctx context.Context, err error, refusal string) error {
	if stopped := ctx.Err(); stopped != nil {
		return stopped
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if e, ok := err.(*Error); ok && e != nil && !e.upstream && e.StatusCode() < 500 {
		if refusal == "" {
			return nil
		}
		return oauthFailure(refusal)
	}
	return privateServerError(err)
}

// Error returns the OAuth error code and description.
func (e *Error) Error() string { return e.problem.Error() }

// Unwrap returns the underlying HTTP error.
func (e *Error) Unwrap() error { return e.problem }

// StatusCode returns the HTTP response status.
func (e *Error) StatusCode() int { return e.problem.StatusCode() }

// Code returns the OAuth error code.
func (e *Error) Code() string { return e.code }

// Write writes either supported error format and preserves repeated response headers.
func (e *Error) Write(w http.ResponseWriter, format ErrorFormat) error {
	if e.upstream {
		return ProtocolError(e).Write(w, format)
	}
	switch format {
	case ProblemDetailsFormat:
		return e.problem.Write(w)
	case OAuthFormat:
		resp := struct {
			Code        string `json:"error"`
			Description string `json:"error_description,omitempty"`
			URI         string `json:"error_uri,omitempty"`
		}{e.code, e.problem.Detail(), e.uri}
		body, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		maps.Copy(w.Header(), e.problem.Headers())
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		w.WriteHeader(e.StatusCode())
		_, err = w.Write(body)
		return err
	default:
		return fmt.Errorf("unknown OAuth error format %d", format)
	}
}
