package identity

import (
	"cmp"
	"context"
	"errors"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// PasswordHasher stores and verifies native credentials. PBKDF2PasswordHasher
// supplies the default algorithm and work factors.
type PasswordHasher interface {
	Hash(context.Context, string) (PasswordCredential, error)
	Verify(context.Context, string, PasswordCredential) (bool, error)
	NeedsRehash(PasswordCredential) bool
}

// ServiceOptions connects password identity to the application's account model.
type ServiceOptions[P any, U oauth2.User] struct {
	Users           UserStore[P, U]
	Clock           oauth2.Clock
	Passwords       PasswordHasher
	Policy          PasswordPolicy
	Imported        ImportedCredentials
	LegacyVerifiers []LegacyPasswordVerifier
	Lockout         AccountLockout
	OnEvent         IdentityEventHook
	// RateLimiter supplies the default window for all flows. A flow-specific
	// limiter overrides it.
	RateLimiter *DefaultRateLimiter
	// LogOnly records configured throttling and lockout decisions while still
	// requiring successful credential verification and a healthy lockout store.
	// A failing rate-limit store admits the attempt without an event.
	LogOnly             bool
	SignInLimiter       *DefaultRateLimiter
	NormalizeIdentifier func(string) string
	// A resolver may provision an unknown user. The service independently
	// looks up the submitted identifier and verifies its native credential.
	ResolveUnknownIdentifier func(context.Context, string, string) (U, bool, error)
	Mail                     *MailOptions
	// FailedSignInFloor is the shortest time a refused sign-in, every password
	// reset, sign-in link and sign-in code request, and every invalid sign-in
	// code check takes to answer (250 ms when nil). Hooks should hand off and
	// return within it.
	// It is measured in real elapsed time, never Clock, because it is a
	// timing defence.
	FailedSignInFloor *time.Duration
	// Wait overrides the cancellable timer used for a rejected sign-in.
	Wait func(context.Context, time.Duration) error
}

// Service authenticates application-defined accounts. A rejected SignIn
// returns an empty ID. Session creation belongs to the caller.
type Service[P any, U oauth2.User] struct {
	o     ServiceOptions[P, U]
	floor time.Duration
}

// NewService checks o and returns a service. Users and Clock are required.
func NewService[P any, U oauth2.User](o ServiceOptions[P, U]) (*Service[P, U], error) {
	if o.Users == nil || o.Clock == nil {
		return nil, errors.New("identity service requires a user store and clock")
	}
	if len(o.LegacyVerifiers) > 0 && o.Imported == nil {
		return nil, errors.New("imported password verifiers require an imported credential store")
	}
	if m := o.Mail; m != nil && ((m.Deliver != nil && (m.Tokens.Store == nil || m.Tokens.Clock == nil)) || (m.DeliverCode != nil && m.OTP == nil) ||
		m.PasswordResetTTL < 0 || m.EmailVerificationTTL < 0 || m.AccountUnlockTTL < 0 || m.SignInLinkTTL < 0) {
		return nil, errors.New("invalid identity mail configuration")
	}
	if m := o.Mail; m != nil && m.BaseURL != "" {
		if _, err := TokenURL(m.BaseURL, "/", "token", ""); err != nil {
			return nil, err
		}
	}
	if o.Passwords == nil {
		o.Passwords = PBKDF2PasswordHasher{}
	}
	floor := 250 * time.Millisecond
	if o.FailedSignInFloor != nil {
		floor = *o.FailedSignInFloor
	}
	if floor < 0 {
		return nil, errors.New("negative sign-in delay")
	}
	if o.Wait == nil {
		o.Wait = waitForSignIn
	}
	o.SignInLimiter = cmp.Or(o.SignInLimiter, o.RateLimiter)
	if m := o.Mail; m != nil {
		m = new(*m)
		o.Mail = m
		// Every mail flow sends to an address the caller names, and a new code
		// resets its own guess count, so each flow is bounded per address even
		// when the application configures no limiter.
		local := cmp.Or(o.RateLimiter, &DefaultRateLimiter{Store: NewMemoryRateLimitStore(), Clock: o.Clock})
		m.SignInCodeLimiter = cmp.Or(m.SignInCodeLimiter, local)
		m.SignInLinkLimiter = cmp.Or(m.SignInLinkLimiter, local)
		m.AccountUnlockLimiter = cmp.Or(m.AccountUnlockLimiter, local)
		m.PasswordResetLimiter = cmp.Or(m.PasswordResetLimiter, local)
		m.EmailVerificationLimiter = cmp.Or(m.EmailVerificationLimiter, local)
	}
	o.LegacyVerifiers = boundBuiltInVerifiers(o.LegacyVerifiers)
	return &Service[P, U]{o: o, floor: floor}, nil
}

func waitForSignIn(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SignUp checks the password policy, hashes the password and creates the user
// from profile. It returns the new user's ID.
func (s *Service[P, U]) SignUp(ctx context.Context, password string, profile P) (string, error) {
	if err := s.o.Policy.Require(ctx, password); err != nil {
		return "", err
	}
	c, err := s.o.Passwords.Hash(ctx, password)
	if err != nil {
		return "", err
	}
	u, err := s.o.Users.Create(ctx, profile, c)
	if err != nil {
		return "", err
	}
	id := u.UserID()
	if id == "" {
		return "", errors.New("user store returned an empty ID")
	}
	s.emit(ctx, IdentityEvent{Kind: "sign_up", UserID: id})
	return id, nil
}

func (s *Service[P, U]) canonical(identifier string) string {
	identifier = strings.Trim(identifier, identifierSpaces)
	if s.o.NormalizeIdentifier != nil {
		return strings.Trim(s.o.NormalizeIdentifier(identifier), identifierSpaces)
	}
	return identifier
}

func (s *Service[P, U]) window(identifier string) string {
	if s.o.NormalizeIdentifier == nil {
		identifier = cases.Lower(language.Und).String(identifier)
	}
	return "signin:" + identifier
}

// ResetSignInThrottle clears the sign-in rate limit for identifier.
func (s *Service[P, U]) ResetSignInThrottle(ctx context.Context, identifier string) error {
	if s.o.SignInLimiter == nil {
		return nil
	}
	return s.o.SignInLimiter.Store.Reset(ctx, s.window(s.canonical(identifier)))
}

// SignIn checks identifier and password and returns the user's ID, or an
// AccountError. Failures take the same minimum time whether or not the account
// exists.
func (s *Service[P, U]) SignIn(ctx context.Context, identifier, password string) (string, error) {
	start := time.Now()
	identifier = s.canonical(identifier)
	window := s.window(identifier)
	if l := s.o.SignInLimiter; l != nil {
		if err := s.requireLimit(ctx, l, window, IdentityEvent{Kind: "sign_in.rate_limited", Identifier: identifier}); err != nil {
			return "", err
		}
	}
	var user U
	var found bool
	var err error
	// An empty identifier names no account, even one a store keeps under "".
	if identifier != "" {
		if user, found, err = s.o.Users.FindByIdentifier(ctx, identifier); err != nil {
			return "", err
		}
	}
	var id string
	var ok bool
	var lockout IdentityEvent
	failure := IdentityEvent{Kind: "sign_in.failed", Identifier: identifier, Reason: UnknownIdentifier}
	if found {
		id = user.UserID()
		if id == "" {
			return "", errors.New("user store returned an empty ID")
		}
		failure.UserID = id
		failure.Reason = WrongPassword
		ok, err = s.authenticate(ctx, id, password, &failure, &lockout)
	} else if resolve := s.o.ResolveUnknownIdentifier; resolve != nil && identifier != "" {
		resolved, got, resolveErr := resolve(ctx, identifier, password)
		if errors.Is(resolveErr, ErrPasswordNotChecked) {
			failure.Reason = PasswordNotChecked
		}
		if got && resolveErr == nil && resolved.UserID() != "" {
			id = resolved.UserID()
			current, exists, lookupErr := s.o.Users.FindByIdentifier(ctx, identifier)
			if lookupErr != nil {
				return "", lookupErr
			}
			if exists && current.UserID() == id {
				ok, err = s.verifyCurrent(ctx, id, password)
				if ok && s.o.Lockout != nil {
					status, lockErr := s.o.Lockout.Status(ctx, id)
					locked := lockErr == nil && status.Locked
					if locked && s.o.LogOnly {
						s.emit(ctx, IdentityEvent{Kind: "sign_in.locked", Identifier: identifier, UserID: id})
					}
					if locked && !s.o.LogOnly {
						failure = IdentityEvent{Kind: "sign_in.locked", Identifier: identifier, UserID: id, Enforced: true}
					}
					ok, err = !locked || s.o.LogOnly, lockErr
				}
			}
		}
	}
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !ok {
		if !found {
			if _, err := s.o.Passwords.Hash(ctx, password); err != nil {
				return "", err
			}
		}
		s.emit(ctx, failure)
		if lockout.Kind != "" {
			s.emit(ctx, lockout)
		}
		if delay := s.floor - time.Since(start); delay > 0 {
			return "", s.o.Wait(ctx, delay)
		}
		return "", nil
	}
	if l := s.o.SignInLimiter; l != nil {
		if err := l.Reset(ctx, window); err != nil {
			return "", err
		}
	}
	if s.o.Lockout != nil {
		if err := s.o.Lockout.Reset(ctx, id); err != nil {
			return "", err
		}
	}
	s.emit(ctx, IdentityEvent{Kind: "sign_in.succeeded", Identifier: identifier, UserID: id})
	return id, nil
}

// authenticate checks the password for a found account. It sets *lockout to
// the lockout event a wrong password triggers, which SignIn emits after the
// failure it explains.
func (s *Service[P, U]) authenticate(ctx context.Context, id, password string, failure, lockout *IdentityEvent) (ok bool, err error) {
	hash, err := s.o.Users.GetCredential(ctx, id)
	if err != nil {
		return false, err
	}
	var legacy *string
	if hash == nil && len(s.o.LegacyVerifiers) > 0 {
		legacy, err = s.o.Imported.GetLegacyCredential(ctx, id)
		if err != nil {
			return false, err
		}
	}
	if hash == nil && (legacy == nil || *legacy == "") {
		failure.Reason = NoPassword
		_, err := s.o.Passwords.Hash(ctx, password)
		return false, err
	}
	if l := s.o.Lockout; l != nil {
		res, err := l.ReserveAttempt(ctx, id)
		if err != nil {
			return false, err
		}
		if res.JustLocked {
			defer func() {
				if !ok && err == nil && failure.Reason == WrongPassword {
					*lockout = IdentityEvent{Kind: "lockout", UserID: id, Identifier: failure.Identifier, Failures: res.Failures, LockedUntil: res.LockedUntil, Enforced: !s.o.LogOnly}
				}
			}()
		}
		if res.Locked && !res.JustLocked && s.o.LogOnly {
			s.emit(ctx, IdentityEvent{Kind: "sign_in.locked", Identifier: failure.Identifier, UserID: id})
		}
		if res.Locked && !res.JustLocked && !s.o.LogOnly {
			failure.Enforced = true
			failure.Kind = "sign_in.locked"
			failure.Reason = ""
			if err := l.ReleaseAttempt(ctx, id); err != nil {
				return false, err
			}
			_, err = s.o.Passwords.Hash(ctx, password)
			return false, err
		}
	}
	var verifierID string
	if hash != nil {
		ok, err := s.o.Passwords.Verify(ctx, password, *hash)
		if !ok || err != nil {
			return false, err
		}
		if !s.o.Passwords.NeedsRehash(*hash) {
			return true, nil
		}
	} else {
		verifier := FindLegacyVerifier(s.o.LegacyVerifiers, *legacy)
		ok, err := verifySelectedLegacy(ctx, verifier, password, *legacy)
		if ok && err == nil {
			verifierID = verifier.ID()
		}
		if !ok || err != nil {
			if errors.Is(err, ErrPasswordNotChecked) {
				failure.Reason = PasswordNotChecked
				err = nil
				if s.o.Lockout != nil {
					err = s.o.Lockout.ReleaseAttempt(ctx, id)
				}
			}
			if err != nil {
				return false, err
			}
			_, err = s.o.Passwords.Hash(ctx, password)
			return false, err
		}
	}
	next, err := s.o.Passwords.Hash(ctx, password)
	if err != nil {
		return false, err
	}
	replaced, err := s.o.Users.ReplaceCredential(ctx, id, hash, next, legacy)
	if err != nil {
		// The password is proven; a failed rehash or upgrade write only
		// leaves the old hash in place for the next sign-in.
		return true, ctx.Err()
	}
	if !replaced {
		return s.verifyCurrent(ctx, id, password)
	}
	if legacy != nil {
		// The native credential is authoritative even if cleanup fails.
		_ = s.o.Imported.ClearLegacyCredential(ctx, id)
		s.emit(ctx, IdentityEvent{Kind: "password.upgraded", UserID: id, VerifierID: verifierID})
	}
	return true, ctx.Err()
}

func (s *Service[P, U]) verifyCurrent(ctx context.Context, id, password string) (bool, error) {
	current, err := s.o.Users.GetCredential(ctx, id)
	if err != nil || current == nil {
		return false, err
	}
	return s.o.Passwords.Verify(ctx, password, *current)
}
