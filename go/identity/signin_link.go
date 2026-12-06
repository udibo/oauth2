package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const SignInLinkBindingParam = "binding"

var browserNonce = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")

// SignInLinkBinding keeps the secret nonce in the requesting browser. Only
// Binding travels in email and is stored with the one-time token.
type SignInLinkBinding struct{ Nonce, Binding string }

func NewSignInLinkBinding(nonce string) SignInLinkBinding {
	if !browserNonce.MatchString(nonce) {
		nonce = randomFlowToken()
	}
	sum := sha256.Sum256([]byte(nonce))
	return SignInLinkBinding{nonce, base64.RawURLEncoding.EncodeToString(sum[:])}
}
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

type SignInLinkOptions struct {
	Lifetime time.Duration
	Binding  string
}
type ConsumeSignInLinkOptions struct {
	Nonce          string
	RequireBinding bool
}

type LinkStatus string

const (
	LinkSuccess      LinkStatus = "success"
	LinkExpired      LinkStatus = "expired"
	LinkInvalid      LinkStatus = "invalid"
	LinkOtherBrowser LinkStatus = "other-browser"
)

type LinkResult struct {
	Status        LinkStatus
	UserID, Email string
}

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

func (s *Service[P, U]) ConsumeSignInLink(ctx context.Context, token string, o ConsumeSignInLinkOptions) (LinkResult, error) {
	return s.consumeAddressed(ctx, PurposeSignIn, token, o)
}

func (s *Service[P, U]) RequestAccountUnlock(ctx context.Context, id, email string) error {
	m, err := s.mail()
	if err != nil {
		return err
	}
	if l := m.AccountUnlockLimiter; l != nil {
		if err := l.Require(ctx, "unlock:"+id); err != nil {
			return err
		}
	}
	ttl := m.AccountUnlockTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	return m.issue(ctx, PurposeAccountUnlock, email, id, "", ttl)
}

func (s *Service[P, U]) UnlockAccount(ctx context.Context, token string) (LinkResult, error) {
	result, err := s.consumeAddressed(ctx, PurposeAccountUnlock, token, ConsumeSignInLinkOptions{})
	if err == nil && result.Status == LinkSuccess && s.o.Lockout != nil {
		if err := s.o.Lockout.Reset(ctx, result.UserID); err != nil {
			return LinkResult{}, err
		}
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
