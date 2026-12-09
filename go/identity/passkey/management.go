package passkey

import (
	"context"
	"errors"
	"time"
)

// Event carries identifiers and the public outcome without credential secrets.
// MultiDevice is set on passkey.registered; RetryAfter and Enforced on
// passkey.verify.rate_limited, where Enforced is false in log-only mode.
type Event struct {
	Type, UserID, CredentialID, Reason  string
	UserVerified, MultiDevice, Enforced bool
	RetryAfter                          time.Duration
}

func (s *Service) emit(ctx context.Context, e Event) {
	if s.opts.OnEvent != nil {
		// Auditing cannot reverse a committed credential change.
		defer func() { _ = recover() }()
		s.opts.OnEvent(ctx, e)
	}
}
func (s *Service) report(ctx context.Context, stage, user, id string, v *Verification, err error) {
	if s.opts.OnEvent == nil {
		return
	}
	if v != nil && err == nil {
		name := "passkey.verify.succeeded"
		if stage == "registration" {
			name = "passkey.registered"
		}
		s.emit(ctx, Event{Type: name, UserID: v.UserID, CredentialID: v.CredentialID, UserVerified: v.UserVerified, MultiDevice: stage == "registration" && v.Credential.MultiDevice})
		return
	}
	var reason string
	switch {
	case errors.Is(err, ErrExpired):
		reason = "expired_challenge"
	case errors.Is(err, ErrDuplicate):
		reason = "duplicate"
	case errors.Is(err, ErrUnknown):
		reason = "unknown_passkey"
	case errors.Is(err, ErrSignCount):
		reason = "sign_count"
	case errors.Is(err, ErrLimit):
		reason = "limit_reached"
	case errors.Is(err, ErrReplay):
		reason = "replayed"
	case errors.Is(err, ErrInvalid):
		reason = "invalid"
	default:
		return
	}
	if stage == "registration" {
		id = ""
	}
	s.emit(ctx, Event{Type: "passkey." + stage + ".failed", UserID: user, CredentialID: id, Reason: reason})
}

// List returns a user's passkeys, oldest first. An empty rp includes all relying parties.
func (s *Service) List(ctx context.Context, user, rp string) ([]Credential, error) {
	return s.opts.Store.List(ctx, user, rp)
}

// Rename sets the display name of the user's passkey id. It reports false when
// the user has no such passkey.
func (s *Service) Rename(ctx context.Context, user, id, name string) (bool, error) {
	ok, err := s.opts.Store.Rename(ctx, user, id, credentialName(name))
	if ok && err == nil {
		s.emit(ctx, Event{Type: "passkey.renamed", UserID: user, CredentialID: id})
	}
	return ok, err
}

// Remove deletes the user's passkey id. It reports false when the user has no
// such passkey.
func (s *Service) Remove(ctx context.Context, user, id string) (bool, error) {
	ok, err := s.opts.Store.Remove(ctx, user, id)
	if ok && err == nil {
		s.emit(ctx, Event{Type: "passkey.removed", UserID: user, CredentialID: id})
	}
	return ok, err
}
