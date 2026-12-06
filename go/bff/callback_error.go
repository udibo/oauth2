package bff

import "errors"

// CallbackError supplies a fixed public description and a server-side cause.
// The cause may contain sensitive upstream diagnostics and must stay private.
type CallbackError struct {
	Code, Description string
	Cause             error
}

type callbackRefusal struct {
	code  string
	cause error
}

func (e *callbackRefusal) Error() string { return e.code }
func (e *callbackRefusal) Unwrap() error { return e.cause }
func callbackFailure(err error) CallbackError {
	var large *SessionCookieTooLargeError
	var refused *callbackRefusal
	switch {
	case errors.As(err, &large):
		return CallbackError{"server_error", "the browser session exceeds the cookie limit", err}
	case errors.As(err, &refused):
		return CallbackError{refused.code, "the authorization server refused the sign-in", refused.cause}
	case errors.Is(err, errRequest):
		return CallbackError{"invalid_request", "invalid sign-in callback", err}
	default:
		return CallbackError{"invalid_grant", "sign-in could not complete", err}
	}
}
