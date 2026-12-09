package identity

import (
	"context"
	"time"
)

// IdentityEvent reports an account outcome to a server-side observer. Its
// identifier, email and reason can reveal account existence. Credentials,
// delivered links and raw provider error messages are excluded.
type IdentityEvent struct {
	Kind, UserID, Identifier, Email string
	Reason                          FailureReason
	Flow, VerifierID                string
	// Hook names the delivery hook a delivery.failed event reports, as the
	// TypeScript hook name such as "sendPasswordReset".
	Hook string
	// Error is the failure message a delivery.failed or
	// credential_mint.failed event carries, for logs.
	Error                     string
	RetryAfter                time.Duration
	Failures, SessionsRevoked int
	LockedUntil               time.Time
	Invalidated               bool
	// Enforced indicates whether the reported lockout or rate limit is in enforcing mode.
	Enforced bool
}

// FailureReason says why a sign-in failed, for events and logs only. Never show
// it to the user.
type FailureReason string

const (
	// UnknownIdentifier reports that no account matched.
	UnknownIdentifier FailureReason = "unknown_identifier"
	// NoPassword reports an account without a password.
	NoPassword FailureReason = "no_password"
	// WrongPassword reports a wrong password.
	WrongPassword FailureReason = "wrong_password"
	// PasswordNotChecked reports a sign-in refused before the password was
	// checked, such as by a lockout.
	PasswordNotChecked FailureReason = "not_checked"
	// UnknownEmail reports that no account has the address.
	UnknownEmail FailureReason = "unknown_email"
)

// IdentityEventHook receives identity events. It must not block for long.
type IdentityEventHook func(context.Context, IdentityEvent)

// AccountLockoutPolicy reserves and releases attempts atomically for each user.
type AccountLockoutPolicy interface {
	Status(context.Context, string) (LockoutStatus, error)
	ReserveAttempt(context.Context, string) (LockoutStatus, error)
	ReleaseAttempt(context.Context, string) error
	Reset(context.Context, string) error
}

func (s *Service[P, U]) emit(ctx context.Context, e IdentityEvent) {
	if s.o.OnEvent == nil {
		return
	}
	// Observer failure cannot reverse an already committed account operation.
	defer func() { _ = recover() }()
	s.o.OnEvent(ctx, e)
}

func (s *Service[P, U]) requireLimit(ctx context.Context, l *RateLimiter, key string, event IdentityEvent) error {
	if l == nil {
		return nil
	}
	err := l.Require(ctx, key)
	limited, ok := err.(*AccountError)
	if !ok {
		return err
	}
	if limited.Cause != nil {
		return limiterFailure(limited, s.o.LogOnly)
	}
	event.Enforced = !s.o.LogOnly
	event.RetryAfter = limited.RetryAfter
	s.emit(ctx, event)
	if !event.Enforced {
		return nil
	}
	return err
}

// limiterFailure admits the attempt in log-only mode and keeps an
// AccountError the store returned.
func limiterFailure(limited *AccountError, logOnly bool) error {
	if cause, ok := limited.Cause.(*AccountError); ok {
		return cause
	}
	if logOnly {
		return nil
	}
	return limited
}

// deliveryHooks names the delivery hook of each token purpose.
var deliveryHooks = map[string]string{
	PurposePasswordReset:     "sendPasswordReset",
	PurposeEmailVerification: "sendEmailVerification",
	PurposeAccountUnlock:     "sendAccountUnlock",
	PurposeSignIn:            "sendSignInLink",
}

// mintFailureFlows are the flows that answer a token store failure like an
// unknown address, so credential_mint.failed is their only signal.
var mintFailureFlows = map[string]bool{"password_reset": true, "signin_link": true, "signin_code": true}

func mailFlow(purpose string) string {
	switch purpose {
	case PurposePasswordReset:
		return "password_reset"
	case PurposeEmailVerification:
		return "email_verification"
	case PurposeSignIn:
		return "signin_link"
	case PurposeAccountUnlock:
		return "account_unlock"
	default:
		return purpose
	}
}
