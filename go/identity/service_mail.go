package identity

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go"
	"net/url"
	"strings"
	"time"
)

// DeliveryMessage contains a single-use credential and its intended recipient.
// Deliver should send or enqueue the message and return an error on failure.
type DeliveryMessage struct {
	Purpose, To, Subject string
	Token                oauth2.Secret
	URL, Binding         string
	ExpiresAt            time.Time
}

// MailOptions enables password reset and email verification. The user store
// remains responsible for atomic password replacement and session revocation.
type MailOptions struct {
	DeliverCode func(context.Context, CodeDeliveryMessage) error
	// SignInCodeLimiter counts sign-in code requests and checks per email.
	// Each mail flow's limiter falls back to ServiceOptions.RateLimiter, and
	// with neither set to a process-local limiter of ten per fifteen minutes
	// per address. Instances behind a load balancer need a limiter over a
	// shared store.
	SignInCodeLimiter                              *RateLimiter
	BaseURL                                        string
	SignInLinkTTL, AccountUnlockTTL                time.Duration
	SignInLinkLimiter, AccountUnlockLimiter        *RateLimiter
	Tokens                                         TokenFlow
	Deliver                                        func(context.Context, DeliveryMessage) error
	PasswordResetTTL, EmailVerificationTTL         time.Duration
	PasswordResetLimiter, EmailVerificationLimiter *RateLimiter
	RevokeSessions                                 func(context.Context, string) (int, error)
	OTP                                            *EmailOTP
}

func (s *Service[P, U]) mail() (*MailOptions, error) {
	m := s.o.Mail
	if m == nil || m.Tokens.Store == nil || m.Tokens.Clock == nil || m.Deliver == nil {
		return nil, errors.New("identity mail requires token storage, clock and delivery")
	}
	return m, nil
}

func (s *Service[P, U]) issueMail(ctx context.Context, purpose, to, subject, binding string, ttl time.Duration) error {
	m := s.o.Mail
	flow := mailFlow(purpose)
	address, err := json.Marshal(to)
	if err != nil {
		return err
	}
	data := map[string]json.RawMessage{"email": address}
	if binding != "" {
		b, err := json.Marshal(binding)
		if err != nil {
			return err
		}
		data[SignInLinkBindingParam] = b
	}
	token, err := m.Tokens.Create(ctx, TokenOptions{Purpose: purpose, Subject: subject, Data: data, Lifetime: ttl, ReplacePending: true})
	if err != nil {
		s.emit(ctx, IdentityEvent{Kind: "credential_mint.failed", Flow: flow})
		return err
	}
	message := DeliveryMessage{Purpose: purpose, To: to, Subject: subject, Token: token.Token, ExpiresAt: token.ExpiresAt}
	message.Binding = binding
	if m.BaseURL != "" {
		link, err := TokenURL(m.BaseURL, actionPaths[purpose], token.Token.Expose(), "token")
		if err != nil {
			return err
		}
		if binding != "" {
			u, err := url.Parse(link)
			if err != nil {
				return err
			}
			q := u.Query()
			q.Set(SignInLinkBindingParam, binding)
			u.RawQuery = q.Encode()
			link = u.String()
		}
		message.URL = link
	}
	if err = m.Deliver(ctx, message); err != nil {
		spent, invalidateErr := m.Tokens.Consume(context.WithoutCancel(ctx), purpose, token.Token.Expose())
		s.emit(ctx, IdentityEvent{Kind: "delivery.failed", Flow: flow, Invalidated: spent != nil && invalidateErr == nil})
		if invalidateErr != nil {
			return errors.Join(err, invalidateErr)
		}
		return ctx.Err()
	}
	return nil
}

// RequestPasswordReset emails a reset link when email belongs to an account. It
// reveals nothing about whether the account exists.
func (s *Service[P, U]) RequestPasswordReset(ctx context.Context, email string) error {
	m, err := s.mail()
	if err != nil {
		return err
	}
	ttl := m.PasswordResetTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	return s.requestByEmail(ctx, email, PurposePasswordReset, "", ttl, m.PasswordResetLimiter, "pwreset:")
}

func (s *Service[P, U]) requestByEmail(ctx context.Context, email, purpose, binding string, ttl time.Duration, limiter *RateLimiter, prefix string) error {
	email = strings.TrimSpace(email)
	if limiter != nil {
		if err := s.requireLimit(ctx, limiter, prefix+foldEmail(email), IdentityEvent{Kind: mailFlow(purpose) + ".rate_limited", Email: email}); err != nil {
			return err
		}
	}
	start := s.o.Clock()
	return s.holdToFloor(ctx, start, s.mailByEmail(ctx, email, purpose, binding, ttl))
}

// holdToFloor delays a successful answer until the failed sign-in floor has
// passed since start, so a known address answers no slower than an unknown one.
func (s *Service[P, U]) holdToFloor(ctx context.Context, start time.Time, err error) error {
	if err != nil {
		return err
	}
	if delay := s.floor - s.o.Clock().Sub(start); delay > 0 {
		return s.o.Wait(ctx, delay)
	}
	return ctx.Err()
}

func (s *Service[P, U]) mailByEmail(ctx context.Context, email, purpose, binding string, ttl time.Duration) error {
	user, found, err := s.o.Users.FindByEmail(ctx, email)
	if err != nil {
		return err
	}
	event := IdentityEvent{Kind: mailFlow(purpose) + ".requested", Email: email}
	if found {
		event.UserID = user.UserID()
	}
	s.emit(ctx, event)
	if !found {
		return nil
	}
	to, err := s.o.Users.EmailOf(ctx, user)
	if err != nil || strings.TrimSpace(to) == "" || user.UserID() == "" {
		return ctx.Err()
	}
	// An account-specific mint or delivery failure has the same public result
	// as a missing account. Cancellation still belongs to the request.
	_ = s.issueMail(ctx, purpose, to, user.UserID(), binding, ttl)
	return ctx.Err()
}

func issuedEmail(r *TokenFlowRecord) (string, bool) {
	var address string
	err := json.Unmarshal(r.Data["email"], &address)
	return address, err == nil && strings.TrimSpace(address) != ""
}

// ResetPassword spends a reset token and sets the new password. It reports
// false when the token is invalid, expired or spent.
func (s *Service[P, U]) ResetPassword(ctx context.Context, token, password string) (done bool, failure error) {
	m, err := s.mail()
	if err != nil {
		return false, err
	}
	if err = s.o.Policy.Require(ctx, password); err != nil {
		return false, err
	}
	event := IdentityEvent{Kind: "password_reset.failed", Reason: "invalid_token"}
	defer func() {
		if done || event.UserID != "" || failure == nil {
			s.emit(ctx, event)
		}
	}()
	status, r, err := m.Tokens.Inspect(ctx, PurposePasswordReset, token)
	if err != nil || status != TokenValid {
		return false, err
	}
	address, ok := issuedEmail(r)
	if !ok {
		return false, nil
	}
	u, found, err := s.o.Users.FindByEmail(ctx, address)
	if err != nil || !found || u.UserID() != r.Subject {
		return false, err
	}
	spent, err := m.Tokens.Consume(ctx, PurposePasswordReset, token)
	if err != nil || spent == nil {
		return false, err
	}
	event.UserID = r.Subject
	event.Reason = "credential_write_failed"
	next, err := s.o.Passwords.Hash(ctx, password)
	if err != nil {
		return false, err
	}
	event.SessionsRevoked, err = s.o.Users.ResetCredential(ctx, r.Subject, next)
	if err != nil {
		return false, err
	}
	_ = m.Tokens.Store.DeleteBySubject(ctx, PurposeSignIn, r.Subject)
	if m.OTP != nil {
		_ = m.OTP.o.Store.Invalidate(ctx, foldEmail(address), PurposeSignIn)
	}
	if m.RevokeSessions != nil {
		event.Reason = "session_revocation_failed"
		n, err := m.RevokeSessions(ctx, r.Subject)
		if err != nil {
			return false, err
		}
		event.SessionsRevoked += n
	}
	if s.o.Lockout != nil {
		event.Reason = "lockout_reset_failed"
		if err = s.o.Lockout.Reset(ctx, r.Subject); err != nil {
			return false, err
		}
	}
	event.Kind = "password_reset.completed"
	event.Reason = ""
	return true, ctx.Err()
}

// RequestEmailVerification sends a link to a stored address. The caller
// supplies the signed-in user's ID.
func (s *Service[P, U]) RequestEmailVerification(ctx context.Context, id, email string) error {
	m, err := s.mail()
	if err != nil {
		return err
	}
	if l := m.EmailVerificationLimiter; l != nil {
		if err := s.requireLimit(ctx, l, "verifyemail:"+id, IdentityEvent{Kind: "email_verification.rate_limited", Email: email, UserID: id}); err != nil {
			return err
		}
	}
	ttl := m.EmailVerificationTTL
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	s.emit(ctx, IdentityEvent{Kind: "email_verification.requested", UserID: id, Email: email})
	return s.issueMail(ctx, PurposeEmailVerification, email, id, "", ttl)
}

// VerifiedEmail describes the address verified for the signed-in account.
type VerifiedEmail struct{ UserID, Email string }

// VerifyEmail spends an email verification token for the signed-in user and
// returns the verified user's ID.
func (s *Service[P, U]) VerifyEmail(ctx context.Context, token, sessionUserID string) (string, error) {
	result, err := s.VerifyEmailAddress(ctx, token, sessionUserID)
	if err != nil {
		return "", err
	}
	return result.UserID, nil
}

// VerifyEmailAddress returns the exact address bound to the consumed link.
func (s *Service[P, U]) VerifyEmailAddress(ctx context.Context, token, sessionUserID string) (result *VerifiedEmail, failure error) {
	defer func() {
		var e *AccountError
		if errors.As(failure, &e) {
			switch e.Code {
			case "token_expired":
				s.emit(ctx, IdentityEvent{Kind: "email_verification.failed", Reason: "expired"})
			case "token_invalid":
				s.emit(ctx, IdentityEvent{Kind: "email_verification.failed", Reason: "invalid"})
			}
		}
	}()
	m, err := s.mail()
	if err != nil {
		return nil, err
	}
	status, r, err := m.Tokens.Inspect(ctx, PurposeEmailVerification, token)
	if err != nil {
		return nil, err
	}
	if status == TokenExpired {
		return nil, &AccountError{Code: "token_expired"}
	}
	if status != TokenValid {
		return nil, &AccountError{Code: "token_invalid"}
	}
	if sessionUserID == "" {
		return nil, &AccountError{Code: "sign_in_required"}
	}
	if sessionUserID != r.Subject {
		return nil, &AccountError{Code: "wrong_account"}
	}
	address, ok := issuedEmail(r)
	if !ok {
		return nil, &AccountError{Code: "token_invalid"}
	}
	owner, found, err := s.o.Users.FindByEmail(ctx, address)
	if err != nil {
		return nil, err
	}
	if !found || owner.UserID() != r.Subject {
		return nil, &AccountError{Code: "token_invalid"}
	}
	if err := s.o.Users.MarkEmailVerified(ctx, r.Subject, &address); err != nil {
		return nil, err
	}
	spent, err := m.Tokens.Consume(ctx, PurposeEmailVerification, token)
	if err != nil {
		return nil, err
	}
	if spent == nil {
		return nil, &AccountError{Code: "token_invalid"}
	}
	s.emit(ctx, IdentityEvent{Kind: "email_verification.completed", UserID: r.Subject, Email: address})
	return &VerifiedEmail{UserID: r.Subject, Email: address}, nil
}
