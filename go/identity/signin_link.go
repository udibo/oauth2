package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SignInLinkBindingParam is the query parameter that carries a sign-in link's
// browser binding.
const SignInLinkBindingParam = "binding"

var browserNonce = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")

// SignInLinkBinding keeps the secret nonce in the requesting browser. Only
// Binding travels in email and is stored with the one-time token.
type SignInLinkBinding struct {
	Nonce   oauth2.Secret
	Binding string
}

// NewSignInLinkBinding derives a binding from nonce, or from a new random nonce
// when nonce is not a valid 43-character value.
func NewSignInLinkBinding(nonce string) SignInLinkBinding {
	if !browserNonce.MatchString(nonce) {
		nonce = randomFlowToken()
	}
	sum := sha256.Sum256([]byte(nonce))
	return SignInLinkBinding{oauth2.MustSecret(nonce), base64.RawURLEncoding.EncodeToString(sum[:])}
}

// VerifySignInLinkBinding reports whether binding was derived from nonce.
func VerifySignInLinkBinding(nonce, binding string) bool {
	return browserNonce.MatchString(nonce) && subtle.ConstantTimeCompare([]byte(binding), []byte(NewSignInLinkBinding(nonce).Binding)) == 1
}

var actionPaths = map[string]string{
	PurposePasswordReset: "/reset-password", PurposeEmailVerification: "/verify-email", PurposeSignIn: "/signin-link", PurposeAccountUnlock: "/unlock-account",
}

// TokenURL builds a link on the configured web origin. A relative path can
// use the base's path prefix. An empty parameter selects "token".
func TokenURL(base, path, token, param string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("invalid action URL base")
	}
	ref, err := url.Parse(path)
	if err != nil || ref.IsAbs() || ref.Host != "" || strings.Contains(path, "\\") {
		return "", errors.New("invalid action URL path")
	}
	u = u.ResolveReference(ref)
	if param == "" {
		param = "token"
	}
	q := u.Query()
	q.Set(param, token)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// SignInLinkOptions controls RequestSignInLink. A zero Lifetime selects the
// service default or 15 minutes.
type SignInLinkOptions struct {
	Lifetime time.Duration
	Binding  string
}

// ConsumeSignInLinkOptions controls ConsumeSignInLink. Nonce is the requesting
// browser's secret.
type ConsumeSignInLinkOptions struct {
	Nonce          string
	RequireBinding bool
}

// LinkStatus is the result of spending a link token.
type LinkStatus string

const (
	// LinkSuccess reports a valid link, now spent.
	LinkSuccess LinkStatus = "success"
	// LinkExpired reports a link past its lifetime.
	LinkExpired LinkStatus = "expired"
	// LinkInvalid reports an unknown or spent link.
	LinkInvalid LinkStatus = "invalid"
	// LinkOtherBrowser reports a bound link opened in a browser other than the
	// one that requested it.
	LinkOtherBrowser LinkStatus = "other-browser"
)

// LinkResult is the outcome of spending a link and, on success, its user and
// address.
type LinkResult struct {
	Status        LinkStatus
	UserID, Email string
}

// RequestSignInLink emails a one-time sign-in link when email belongs to an
// account. It reveals nothing about whether the account exists.
func (s *Service[P, U]) RequestSignInLink(ctx context.Context, email string, o SignInLinkOptions) error {
	m, err := s.mail()
	if err != nil {
		return err
	}
	if o.Lifetime < 0 || o.Binding != "" && !browserNonce.MatchString(o.Binding) {
		return errors.New("invalid sign-in link options")
	}
	ttl := o.Lifetime
	if ttl == 0 {
		ttl = m.SignInLinkTTL
	}
	if ttl == 0 {
		ttl = 15 * time.Minute
	}
	return s.requestByEmail(ctx, email, PurposeSignIn, o.Binding, ttl, m.SignInLinkLimiter, "pwless:")
}

// ConsumeSignInLink spends a sign-in link token. With RequireBinding, the link
// only works in the browser that requested it.
func (s *Service[P, U]) ConsumeSignInLink(ctx context.Context, token string, o ConsumeSignInLinkOptions) (LinkResult, error) {
	v, err := s.consumeAddressed(ctx, PurposeSignIn, token, o)
	if err == nil {
		s.emitLink(ctx, "signin_link", "consumed", v)
	}
	return v, err
}

// RequestAccountUnlock emails an unlock link to a locked user.
func (s *Service[P, U]) RequestAccountUnlock(ctx context.Context, id, email string) error {
	m, err := s.mail()
	if err != nil {
		return err
	}
	if l := m.AccountUnlockLimiter; l != nil {
		if err := s.requireLimit(ctx, l, "unlock:"+id, IdentityEvent{Kind: "account_unlock.rate_limited", UserID: id, Email: email}); err != nil {
			return err
		}
	}
	ttl := m.AccountUnlockTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	s.emit(ctx, IdentityEvent{Kind: "account_unlock.requested", UserID: id, Email: email})
	return s.issueMail(ctx, PurposeAccountUnlock, email, id, "", ttl)
}

// UnlockAccount spends an unlock token and clears the user's lockout.
func (s *Service[P, U]) UnlockAccount(ctx context.Context, token string) (LinkResult, error) {
	result, err := s.consumeAddressed(ctx, PurposeAccountUnlock, token, ConsumeSignInLinkOptions{})
	if err == nil && result.Status == LinkSuccess && s.o.Lockout != nil {
		if err := s.o.Lockout.Reset(ctx, result.UserID); err != nil {
			return LinkResult{}, err
		}
	}
	if err == nil {
		s.emitLink(ctx, "account_unlock", "completed", result)
	}
	return result, err
}

func (s *Service[P, U]) consumeAddressed(ctx context.Context, purpose, token string, o ConsumeSignInLinkOptions) (LinkResult, error) {
	m, err := s.mail()
	if err != nil {
		return LinkResult{}, err
	}
	status, r, err := m.Tokens.Inspect(ctx, purpose, token)
	if err != nil {
		return LinkResult{}, err
	}
	if status == TokenExpired {
		return LinkResult{Status: LinkExpired}, nil
	}
	invalid := LinkResult{Status: LinkInvalid}
	if status != TokenValid {
		return invalid, nil
	}
	email, ok := issuedEmail(r)
	if !ok {
		return invalid, nil
	}
	user, found, err := s.o.Users.FindByEmail(ctx, email)
	if err != nil || !found || user.UserID() != r.Subject {
		return invalid, err
	}
	if purpose == PurposeSignIn {
		raw, present := r.Data[SignInLinkBindingParam]
		if present {
			var binding string
			if json.Unmarshal(raw, &binding) != nil || !VerifySignInLinkBinding(o.Nonce, binding) {
				return LinkResult{Status: LinkOtherBrowser}, nil
			}
		} else if o.RequireBinding {
			return LinkResult{Status: LinkOtherBrowser}, nil
		}
	}
	won, err := m.Tokens.Consume(ctx, purpose, token)
	if err != nil || won == nil {
		return invalid, err
	}
	return LinkResult{Status: LinkSuccess, UserID: r.Subject, Email: email}, nil
}

func (s *Service[P, U]) emitLink(ctx context.Context, flow, success string, v LinkResult) {
	if v.Status == LinkSuccess {
		s.emit(ctx, IdentityEvent{Kind: flow + "." + success, UserID: v.UserID})
		return
	}
	s.emit(ctx, IdentityEvent{Kind: flow + ".failed", Reason: FailureReason(strings.ReplaceAll(string(v.Status), "-", "_"))})
}
