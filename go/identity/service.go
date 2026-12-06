package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// CredentialHasher stores and verifies native credentials. PasswordHasher
// supplies the default algorithm and work factors.
type CredentialHasher interface {
	Hash(context.Context, string) (PasswordCredential, error)
	Verify(context.Context, string, PasswordCredential) (bool, error)
	NeedsRehash(PasswordCredential) bool
}

// ServiceOptions connects password identity to the application's account model.
type ServiceOptions[P any, U oauth2.User] struct {
	Users               UserStore[P, U]
	Clock               oauth2.Clock
	Passwords           CredentialHasher
	Policy              PasswordPolicy
	Imported            ImportedCredentials
	LegacyVerifiers     []LegacyPasswordVerifier
	Lockout             *AccountLockout
	SignInLimiter       *RateLimiter
	NormalizeIdentifier func(string) string
	// A resolver may provision an unknown user. The service independently
	// looks up the submitted identifier and verifies its native credential.
	ResolveUnknownIdentifier func(context.Context, string, string) (U, bool, error)
	Mail                     *MailOptions
	FailedSignInFloor        *time.Duration
	// Wait overrides the cancellable timer used for a rejected sign-in.
	Wait func(context.Context, time.Duration) error
}

// Service authenticates application-defined accounts. A rejected SignIn
// returns an empty ID. Session creation belongs to the caller.
type Service[P any, U oauth2.User] struct {
	o     ServiceOptions[P, U]
	floor time.Duration
}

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
		o.Passwords = PasswordHasher{}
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
	o.LegacyVerifiers = slices.Clone(o.LegacyVerifiers)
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
	return id, nil
}

func (s *Service[P, U]) canonical(identifier string) string {
	// ECMAScript trim excludes U+0085 and includes U+FEFF.
	const spaces = "\x09\x0a\x0b\x0c\x0d \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
	identifier = strings.Trim(identifier, spaces)
	if s.o.NormalizeIdentifier != nil {
		return strings.Trim(s.o.NormalizeIdentifier(identifier), spaces)
	}
	return identifier
}

func (s *Service[P, U]) window(identifier string) string {
	if s.o.NormalizeIdentifier == nil {
		identifier = cases.Lower(language.Und).String(identifier)
	}
	return "signin:" + identifier
}

func (s *Service[P, U]) ResetSignInThrottle(ctx context.Context, identifier string) error {
	if s.o.SignInLimiter == nil {
		return nil
	}
	return s.o.SignInLimiter.Store.Reset(ctx, s.window(s.canonical(identifier)))
}

func (s *Service[P, U]) SignIn(ctx context.Context, identifier, password string) (string, error) {
	start := s.o.Clock()
	identifier = s.canonical(identifier)
	window := s.window(identifier)
	if l := s.o.SignInLimiter; l != nil {
		if err := l.Require(ctx, window); err != nil {
			return "", err
		}
	}
	user, found, err := s.o.Users.FindByIdentifier(ctx, identifier)
	if err != nil {
		return "", err
	}
	var id string
	var ok bool
	if found {
		id = user.UserID()
		if id == "" {
			return "", errors.New("user store returned an empty ID")
		}
		ok, err = s.authenticate(ctx, id, password)
	} else if resolve := s.o.ResolveUnknownIdentifier; resolve != nil {
		resolved, got, resolveErr := resolve(ctx, identifier, password)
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
					ok, err = !status.Locked, lockErr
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
		if delay := s.floor - s.o.Clock().Sub(start); delay > 0 {
			return "", s.o.Wait(ctx, delay)
		}
		return "", nil
	}
	if l := s.o.SignInLimiter; l != nil {
		if err := l.Store.Reset(ctx, window); err != nil {
			return "", err
		}
	}
	if s.o.Lockout != nil {
		if err := s.o.Lockout.Reset(ctx, id); err != nil {
			return "", err
		}
	}
	return id, nil
}

func (s *Service[P, U]) authenticate(ctx context.Context, id, password string) (bool, error) {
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
		_, err := s.o.Passwords.Hash(ctx, password)
		return false, err
	}
	if l := s.o.Lockout; l != nil {
		res, err := l.ReserveAttempt(ctx, id)
		if err != nil {
			return false, err
		}
		if res.Locked && !res.JustLocked {
			if err := l.ReleaseAttempt(ctx, id); err != nil {
				return false, err
			}
			_, err = s.o.Passwords.Hash(ctx, password)
			return false, err
		}
	}
	if hash != nil {
		ok, err := s.o.Passwords.Verify(ctx, password, *hash)
		if !ok || err != nil {
			return false, err
		}
		if !s.o.Passwords.NeedsRehash(*hash) {
			return true, nil
		}
	} else {
		ok, err := VerifyLegacyPassword(ctx, s.o.LegacyVerifiers, password, *legacy)
		if !ok || err != nil {
			if errors.Is(err, ErrPasswordNotChecked) {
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
		return false, err
	}
	if !replaced {
		return s.verifyCurrent(ctx, id, password)
	}
	if legacy != nil {
		// The native credential is authoritative even if cleanup fails.
		_ = s.o.Imported.ClearLegacyCredential(ctx, id)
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
