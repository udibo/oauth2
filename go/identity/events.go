package identity

import (
	"context"
	"errors"
	"time"
)

// IdentityEvent reports an account outcome to a server-side observer. Its
// identifier, email and reason can reveal account existence. Credentials,
// delivered links and raw provider error messages are excluded.
type IdentityEvent struct {
	Kind, UserID, Identifier, Email string
	Reason                          FailureReason
	Flow, VerifierID                string
	RetryAfter                      time.Duration
	Failures, SessionsRevoked       int
	LockedUntil                     time.Time
	Invalidated                     bool
	// Enforced indicates whether the reported lockout or rate limit is in enforcing mode.
	Enforced bool
}

type FailureReason string

const (
	UnknownIdentifier  FailureReason = "unknown_identifier"
	NoPassword         FailureReason = "no_password"
	WrongPassword      FailureReason = "wrong_password"
	PasswordNotChecked FailureReason = "not_checked"
	UnknownEmail       FailureReason = "unknown_email"
)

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
	var limited *AccountError
	if errors.As(err, &limited) {
		event.Enforced = !s.o.LogOnly || err != limited
		event.RetryAfter = limited.RetryAfter
		s.emit(ctx, event)
		if !event.Enforced {
			return nil
		}
	}
	return err
}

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
