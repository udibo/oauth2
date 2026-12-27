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
	SignInCodeLimiter                              *DefaultRateLimiter
	BaseURL                                        string
	SignInLinkTTL, AccountUnlockTTL                time.Duration
	SignInLinkLimiter, AccountUnlockLimiter        *DefaultRateLimiter
	Tokens                                         TokenFlow
	Deliver                                        func(context.Context, DeliveryMessage) error
	PasswordResetTTL, EmailVerificationTTL         time.Duration
	PasswordResetLimiter, EmailVerificationLimiter *DefaultRateLimiter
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

// issueMail mints a token and delivers it, then emits requested. A delivery
// failure is reported before requested; a mint failure fails the request
// without it.
func (s *Service[P, U]) issueMail(ctx context.Context, purpose, to, subject, binding string, ttl time.Duration, requested IdentityEvent) error {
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
		if mintFailureFlows[flow] {
			s.emit(ctx, IdentityEvent{Kind: "credential_mint.failed", Flow: flow, Error: err.Error()})
		}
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
		s.emit(ctx, IdentityEvent{Kind: "delivery.failed", Hook: deliveryHooks[purpose], Error: err.Error(), Invalidated: spent != nil && invalidateErr == nil})
		s.emit(ctx, requested)
		if invalidateErr != nil {
			return errors.Join(err, invalidateErr)
		}
		return ctx.Err()
	}
	s.emit(ctx, requested)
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

func (s *Service[P, U]) requestByEmail(ctx context.Context, email, purpose, binding string, ttl time.Duration, limiter *DefaultRateLimiter, prefix string) error {
	email = strings.TrimSpace(email)
	if limiter != nil {
		if err := s.requireLimit(ctx, limiter, prefix+foldEmail(email), IdentityEvent{Kind: mailFlow(purpose) + ".rate_limited", Email: email}); err != nil {
			return err
		}
	}
	start := time.Now()
	return s.holdToFloor(ctx, start, s.mailByEmail(ctx, email, purpose, binding, ttl))
}

// holdToFloor delays a successful answer until the failed sign-in floor has
// passed since start, so a known address answers no slower than an unknown one.
func (s *Service[P, U]) holdToFloor(ctx context.Context, start time.Time, err error) error {
	if err != nil {
		return err
	}
	if delay := s.floor - time.Since(start); delay > 0 {
		return s.o.Wait(ctx, delay)
	}
	return ctx.Err()
}

func (s *Service[P, U]) mailByEmail(ctx context.Context, email, purpose, binding string, ttl time.Duration) error {
	user, found, err := s.o.Users.FindByEmail(ctx, email)
	if err != nil {
		return err
	}
	unmailed := IdentityEvent{Kind: mailFlow(purpose) + ".requested", Email: email}
	if !found {
		s.emit(ctx, unmailed)
		return nil
	}
	to, err := s.o.Users.EmailOf(ctx, user)
	if err != nil {
		s.emit(ctx, IdentityEvent{Kind: "credential_mint.failed", Flow: mailFlow(purpose), Error: err.Error()})
		return ctx.Err()
	}
	if strings.TrimSpace(to) == "" || user.UserID() == "" {
		s.emit(ctx, unmailed)
		return ctx.Err()
	}
	requested := unmailed
	requested.UserID = user.UserID()
	// An account-specific mint or delivery failure has the same public result
	// as a missing account. Cancellation still belongs to the request.
	_ = s.issueMail(ctx, purpose, to, user.UserID(), binding, ttl, requested)
	return ctx.Err()
}

func issuedEmail(r *TokenFlowRecord) (string, bool) {
	var address string
	err := json.Unmarshal(r.Data["email"], &address)
	return address, err == nil && strings.TrimSpace(address) != ""
}

// ResetPassword spends a reset token and sets the new password, returning the
// ID of the account whose password changed. It returns "" when the token is
// invalid, expired or spent.
func (s *Service[P, U]) ResetPassword(ctx context.Context, token, password string) (userID string, failure error) {
	m, err := s.mail()
	if err != nil {
		return "", err
	}
	if err = s.o.Policy.Require(ctx, password); err != nil {
		return "", err
	}
	event := IdentityEvent{Kind: "password_reset.failed", Reason: "invalid_token"}
	defer func() {
		if userID != "" || event.UserID != "" || failure == nil {
			s.emit(ctx, event)
		}
	}()
	status, r, err := m.Tokens.Inspect(ctx, PurposePasswordReset, token)
	if err != nil || status != TokenValid {
		return "", err
	}
	address, ok := issuedEmail(r)
	if !ok {
		return "", nil
	}
	u, found, err := s.o.Users.FindByEmail(ctx, address)
	if err != nil || !found || u.UserID() != r.Subject {
		return "", err
	}
	spent, err := m.Tokens.Consume(ctx, PurposePasswordReset, token)
	if err != nil || spent == nil {
		return "", err
	}
	event.UserID = r.Subject
	event.Reason = "credential_write_failed"
	next, err := s.o.Passwords.Hash(ctx, password)
	if err != nil {
		return "", err
	}
	event.SessionsRevoked, err = s.o.Users.ResetCredential(ctx, r.Subject, next)
	if err != nil {
		return "", err
	}
	_ = m.Tokens.Store.DeleteBySubject(ctx, PurposeSignIn, r.Subject)
	if m.OTP != nil {
		_ = m.OTP.o.Store.Invalidate(ctx, foldEmail(address), PurposeSignIn)
	}
	if m.RevokeSessions != nil {
		event.Reason = "session_revocation_failed"
		n, err := m.RevokeSessions(ctx, r.Subject)
		if err != nil {
			return "", err
		}
		event.SessionsRevoked += n
	}
	if s.o.Lockout != nil {
		event.Reason = "lockout_reset_failed"
		if err = s.o.Lockout.Reset(ctx, r.Subject); err != nil {
			return "", err
		}
	}
	event.Kind = "password_reset.completed"
	event.Reason = ""
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return r.Subject, nil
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
	return s.issueMail(ctx, PurposeEmailVerification, email, id, "", ttl, IdentityEvent{Kind: "email_verification.requested", UserID: id, Email: email})
}

// VerifyEmailStatus is the outcome of VerifyEmail.
type VerifyEmailStatus string

const (
	// VerifyEmailSuccess verified the address the link was sent to.
	VerifyEmailSuccess VerifyEmailStatus = "success"
	// VerifyEmailExpired answers a link past its lifetime, so the UI can offer
	// a fresh one.
	VerifyEmailExpired VerifyEmailStatus = "expired"
	// VerifyEmailInvalid answers an unknown, spent or no longer matching link.
	VerifyEmailInvalid VerifyEmailStatus = "invalid"
	// VerifyEmailSignInRequired answers a live link presented without a
	// session. The link stays unspent for the account it was minted for.
	VerifyEmailSignInRequired VerifyEmailStatus = "sign-in-required"
	// VerifyEmailWrongAccount answers a live link presented by another
	// account's session. The link stays unspent.
	VerifyEmailWrongAccount VerifyEmailStatus = "wrong-account"
)

// VerifyEmailResult is the outcome of VerifyEmail. UserID and Email are set
// only on VerifyEmailSuccess: Email is the exact address bound to the link.
type VerifyEmailResult struct {
	Status        VerifyEmailStatus
	UserID, Email string
}

// VerifyEmail spends an email verification token for the signed-in user,
// whose ID the caller reads from its session ("" when there is none). A
// refused link is a result status, not an error; the error reports only a
// store or configuration failure.
func (s *Service[P, U]) VerifyEmail(ctx context.Context, token, sessionUserID string) (VerifyEmailResult, error) {
	m, err := s.mail()
	if err != nil {
		return VerifyEmailResult{}, err
	}
	refused := func(status VerifyEmailStatus) (VerifyEmailResult, error) {
		switch status {
		case VerifyEmailExpired:
			s.emit(ctx, IdentityEvent{Kind: "email_verification.failed", Reason: "expired"})
		case VerifyEmailInvalid:
			s.emit(ctx, IdentityEvent{Kind: "email_verification.failed", Reason: "invalid"})
		}
		return VerifyEmailResult{Status: status}, nil
	}
	status, r, err := m.Tokens.Inspect(ctx, PurposeEmailVerification, token)
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if status == TokenExpired {
		return refused(VerifyEmailExpired)
	}
	if status != TokenValid {
		return refused(VerifyEmailInvalid)
	}
	if sessionUserID == "" {
		return refused(VerifyEmailSignInRequired)
	}
	if sessionUserID != r.Subject {
		return refused(VerifyEmailWrongAccount)
	}
	address, ok := issuedEmail(r)
	if !ok {
		return refused(VerifyEmailInvalid)
	}
	owner, found, err := s.o.Users.FindByEmail(ctx, address)
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if !found || owner.UserID() != r.Subject {
		return refused(VerifyEmailInvalid)
	}
	if err := s.o.Users.MarkEmailVerified(ctx, r.Subject, &address); err != nil {
		return VerifyEmailResult{}, err
	}
	spent, err := m.Tokens.Consume(ctx, PurposeEmailVerification, token)
	if err != nil {
		return VerifyEmailResult{}, err
	}
	if spent == nil {
		return refused(VerifyEmailInvalid)
	}
	s.emit(ctx, IdentityEvent{Kind: "email_verification.completed", UserID: r.Subject, Email: address})
	return VerifyEmailResult{Status: VerifyEmailSuccess, UserID: r.Subject, Email: address}, nil
}
