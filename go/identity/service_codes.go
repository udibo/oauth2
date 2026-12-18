package identity

import (
	"context"
	"errors"
	"github.com/udibo/oauth2/go"
	"strings"
	"time"
)

// CodeDeliveryMessage carries the one-time code to the stored address.
type CodeDeliveryMessage struct {
	To, Subject string
	Code        oauth2.Secret
	ExpiresAt   time.Time
}

func (s *Service[P, U]) codeOptions() (*MailOptions, error) {
	m := s.o.Mail
	if m == nil || m.OTP == nil || m.DeliverCode == nil {
		return nil, errors.New("sign-in codes require an OTP service and delivery")
	}
	return m, nil
}

// RequestSignInCode emails a one-time sign-in code when email belongs to an
// account. It reveals nothing about whether the account exists.
func (s *Service[P, U]) RequestSignInCode(ctx context.Context, email string) error {
	m, err := s.codeOptions()
	if err != nil {
		return err
	}
	email = strings.TrimSpace(email)
	if l := m.SignInCodeLimiter; l != nil {
		if err := s.requireLimit(ctx, l, OTPRateKey(PurposeSignIn, email), IdentityEvent{Kind: "signin_code.rate_limited", Email: email}); err != nil {
			return err
		}
	}
	start := time.Now()
	return s.holdToFloor(ctx, start, s.requestSignInCode(ctx, m, email))
}

func (s *Service[P, U]) requestSignInCode(ctx context.Context, m *MailOptions, email string) error {
	u, found, err := s.o.Users.FindByEmail(ctx, email)
	if err != nil {
		return err
	}
	unmailed := IdentityEvent{Kind: "signin_code.requested", Email: email}
	if !found {
		s.emit(ctx, unmailed)
		return nil
	}
	address, err := s.o.Users.EmailOf(ctx, u)
	if err != nil {
		s.emit(ctx, IdentityEvent{Kind: "credential_mint.failed", Flow: "signin_code", Error: err.Error()})
		return ctx.Err()
	}
	if strings.TrimSpace(address) == "" || u.UserID() == "" {
		s.emit(ctx, unmailed)
		return ctx.Err()
	}
	_, err = m.OTP.RequestForSubject(ctx, address, PurposeSignIn, u.UserID(), func(ctx context.Context, code string, issued IssuedOTP) error {
		return m.DeliverCode(ctx, CodeDeliveryMessage{To: address, Subject: u.UserID(), Code: oauth2.MustSecret(code), ExpiresAt: issued.ExpiresAt})
	})
	if err != nil {
		var delivery *codeDeliveryError
		if !errors.As(err, &delivery) {
			s.emit(ctx, IdentityEvent{Kind: "credential_mint.failed", Flow: "signin_code", Error: err.Error()})
			return ctx.Err()
		}
		s.emit(ctx, IdentityEvent{Kind: "delivery.failed", Hook: "sendSignInCode", Error: delivery.Error(), Invalidated: delivery.invalidated})
	}
	s.emit(ctx, IdentityEvent{Kind: "signin_code.requested", Email: email, UserID: u.UserID()})
	return ctx.Err()
}

// VerifySignInCode returns an empty user ID for every public refusal, including
// expiry and exhausted attempts. Refusals are held to the failed-sign-in floor
// from account lookup through event dispatch. Successful verification spends
// the code without waiting for the floor.
func (s *Service[P, U]) VerifySignInCode(ctx context.Context, email, code string) (string, error) {
	m, err := s.codeOptions()
	if err != nil {
		return "", err
	}
	email = strings.TrimSpace(email)
	key := OTPRateKey(PurposeSignIn, email)
	if l := m.SignInCodeLimiter; l != nil {
		if err := s.requireLimit(ctx, l, key, IdentityEvent{Kind: "signin_code.rate_limited", Email: email}); err != nil {
			return "", err
		}
	}
	start := time.Now()
	u, found, err := s.o.Users.FindByEmail(ctx, email)
	if err != nil {
		return "", err
	}
	lookup := email
	if found {
		address, err := s.o.Users.EmailOf(ctx, u)
		found = err == nil && strings.TrimSpace(address) != "" && u.UserID() != ""
		if found {
			lookup = address
		}
	}
	var subject string
	if found {
		subject = u.UserID()
	}
	status, err := m.OTP.VerifyForSubject(ctx, lookup, PurposeSignIn, subject, code)
	if err != nil {
		return "", err
	}
	if !found || status != OTPSuccess {
		reason := FailureReason(status)
		if !found {
			reason = UnknownEmail
		}
		s.emit(ctx, IdentityEvent{Kind: "signin_code.failed", Email: email, Reason: reason})
		return "", s.holdToFloor(ctx, start, nil)
	}
	if l := m.SignInCodeLimiter; l != nil {
		_ = l.Store.Reset(ctx, key)
	}
	s.emit(ctx, IdentityEvent{Kind: "signin_code.verified", UserID: u.UserID()})
	return u.UserID(), ctx.Err()
}
