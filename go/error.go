// Package oauth2 implements the Udibo OAuth 2.0 protocol contracts.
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
	OAuthFormat ErrorFormat = iota
	ProblemDetailsFormat
)

// ErrorOptions supplies an OAuth error's code, internal diagnostic message,
// public error URI, extensions and response headers.
type ErrorOptions struct {
	Code       string
	Message    string
	URI        string
	Extensions map[string]json.RawMessage
	Headers    http.Header
	Cause      error
}

// Error is a protocol error. Its diagnostic cause is available to errors.Is and errors.As.
type Error struct {
	problem   *httperror.Error
	code, uri string
	upstream  bool
}

// NewError creates a protocol error using the status and title in spec/errors.yaml.
func NewError(o ErrorOptions) (*Error, error) {
	return newError(o, 0)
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
	problem, err := httperror.New(httperror.Options{Status: &info.status, Title: info.title, Message: o.Message, Type: o.URI, Extensions: ext, Headers: h, Cause: o.Cause})
	if err != nil {
		return nil, err
	}
	return &Error{problem: problem, code: o.Code, uri: o.URI}, nil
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

func (e *Error) Error() string { return e.problem.Error() }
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
