package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
)

// DeliveryMessage contains a single-use credential and its intended recipient.
// Deliver should send or enqueue the message and return an error on failure.
type DeliveryMessage struct {
	Purpose, To, Subject, Token string
	URL, Binding                string
	ExpiresAt                   time.Time
}

// MailOptions enables password reset and email verification. The user store
// remains responsible for atomic password replacement and session revocation.
type MailOptions struct {
	DeliverCode                                    func(context.Context, CodeDeliveryMessage) error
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

func (m *MailOptions) issue(ctx context.Context, purpose, to, subject, binding string, ttl time.Duration) error {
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
		return err
	}
	message := DeliveryMessage{Purpose: purpose, To: to, Subject: subject, Token: token.Token, ExpiresAt: token.ExpiresAt}
	message.Binding = binding
	if m.BaseURL != "" {
		link, err := TokenURL(m.BaseURL, actionPaths[purpose], token.Token, "token")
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
		_, invalidateErr := m.Tokens.Consume(context.WithoutCancel(ctx), purpose, token.Token)
		if invalidateErr != nil {
			return errors.Join(err, invalidateErr)
		}
		return ctx.Err()
	}
	return nil
}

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
		if err := limiter.Require(ctx, prefix+foldEmail(email)); err != nil {
			return err
		}
	}
	user, found, err := s.o.Users.FindByEmail(ctx, email)
	if err != nil || !found {
		return err
	}
	to, err := s.o.Users.EmailOf(ctx, user)
	if err != nil || strings.TrimSpace(to) == "" || user.UserID() == "" {
		return ctx.Err()
	}
	// An account-specific mint or delivery failure has the same public result
	// as a missing account. Cancellation still belongs to the request.
	_ = s.o.Mail.issue(ctx, purpose, to, user.UserID(), binding, ttl)
	return ctx.Err()
}

func issuedEmail(r *TokenFlowRecord) (string, bool) {
	var address string
	err := json.Unmarshal(r.Data["email"], &address)
	return address, err == nil && strings.TrimSpace(address) != ""
}

func (s *Service[P, U]) ResetPassword(ctx context.Context, token, password string) (bool, error) {
	m, err := s.mail()
	if err != nil {
		return false, err
	}
	if err = s.o.Policy.Require(ctx, password); err != nil {
		return false, err
	}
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
	next, err := s.o.Passwords.Hash(ctx, password)
	if err != nil {
		return false, err
	}
	if _, err = s.o.Users.ResetCredential(ctx, r.Subject, next); err != nil {
		return false, err
	}
	_ = m.Tokens.Store.DeleteBySubject(ctx, PurposeSignIn, r.Subject)
	if m.OTP != nil {
		_ = m.OTP.o.Store.Invalidate(ctx, foldEmail(address), PurposeSignIn)
	}
	if m.RevokeSessions != nil {
		if _, err = m.RevokeSessions(ctx, r.Subject); err != nil {
			return false, err
		}
	}
	if s.o.Lockout != nil {
		if err = s.o.Lockout.Reset(ctx, r.Subject); err != nil {
			return false, err
		}
	}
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
		if err := l.Require(ctx, "verifyemail:"+id); err != nil {
			return err
		}
	}
	ttl := m.EmailVerificationTTL
	if ttl == 0 {
		ttl = 24 * time.Hour
	}
	return m.issue(ctx, PurposeEmailVerification, email, id, "", ttl)
}

func (s *Service[P, U]) VerifyEmail(ctx context.Context, token, sessionUserID string) (string, error) {
	m, err := s.mail()
	if err != nil {
		return "", err
	}
	status, r, err := m.Tokens.Inspect(ctx, PurposeEmailVerification, token)
	if err != nil {
		return "", err
	}
	if status == TokenExpired {
		return "", &AccountError{Code: "token_expired"}
	}
	if status != TokenValid {
		return "", &AccountError{Code: "token_invalid"}
	}
	if sessionUserID == "" {
		return "", &AccountError{Code: "sign_in_required"}
	}
	if sessionUserID != r.Subject {
		return "", &AccountError{Code: "wrong_account"}
	}
	address, ok := issuedEmail(r)
	if !ok {
		return "", &AccountError{Code: "token_invalid"}
	}
	owner, found, err := s.o.Users.FindByEmail(ctx, address)
	if err != nil {
		return "", err
	}
	if !found || owner.UserID() != r.Subject {
		return "", &AccountError{Code: "token_invalid"}
	}
	if err := s.o.Users.MarkEmailVerified(ctx, r.Subject, &address); err != nil {
		return "", err
	}
	spent, err := m.Tokens.Consume(ctx, PurposeEmailVerification, token)
	if err != nil {
		return "", err
	}
	if spent == nil {
		return "", &AccountError{Code: "token_invalid"}
	}
	return r.Subject, nil
}
