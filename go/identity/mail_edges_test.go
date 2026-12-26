package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type mailFixture struct {
	svc    *identity.Service[memProfile, memUser]
	tokens identity.TokenFlow
	sent   []identity.DeliveryMessage
	events []identity.IdentityEvent
	revoke func(context.Context, string) (int, error)
	userID string
}

func newMailFixture(t *testing.T) *mailFixture {
	t.Helper()
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	f := &mailFixture{tokens: identity.TokenFlow{Store: identity.NewMemoryTokenFlowStore(), Clock: clock}}
	svc, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{
		Users: newMemUsers(), Clock: clock,
		OnEvent: func(_ context.Context, e identity.IdentityEvent) { f.events = append(f.events, e) },
		Mail: &identity.MailOptions{
			Tokens:  f.tokens,
			Deliver: func(_ context.Context, m identity.DeliveryMessage) error { f.sent = append(f.sent, m); return nil },
			RevokeSessions: func(ctx context.Context, id string) (int, error) {
				if f.revoke == nil {
					return 0, nil
				}
				return f.revoke(ctx, id)
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	if f.userID, err = svc.SignUp(t.Context(), "correct horse battery staple", memProfile{Login: "ada", Email: "ada@example.com"}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *mailFixture) mint(t *testing.T, purpose, subject string, data map[string]json.RawMessage) string {
	t.Helper()
	tok, err := f.tokens.Create(t.Context(), identity.TokenOptions{Purpose: purpose, Subject: subject, Data: data, Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return tok.Token.Expose()
}

func TestPasswordResetRevokesSessionsThroughTheHook(t *testing.T) {
	f := newMailFixture(t)
	ctx := t.Context()
	f.revoke = func(context.Context, string) (int, error) { return 3, nil }
	if err := f.svc.RequestPasswordReset(ctx, "ada@example.com"); err != nil || len(f.sent) != 1 {
		t.Fatal(err, len(f.sent))
	}
	id, err := f.svc.ResetPassword(ctx, f.sent[0].Token.Expose(), "another long passphrase here")
	if err != nil || id != f.userID {
		t.Fatal(id, err)
	}
	last := f.events[len(f.events)-1]
	if last.Kind != "password_reset.completed" || last.SessionsRevoked < 3 {
		t.Fatal(last)
	}
	down := errors.New("session store down")
	f.revoke = func(context.Context, string) (int, error) { return 0, down }
	if err := f.svc.RequestPasswordReset(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	if id, err := f.svc.ResetPassword(ctx, f.sent[len(f.sent)-1].Token.Expose(), "a third long passphrase now"); id != "" || !errors.Is(err, down) {
		t.Fatal(id, err)
	}
	last = f.events[len(f.events)-1]
	if last.Kind != "password_reset.failed" || last.Reason != "session_revocation_failed" {
		t.Fatal(last)
	}
}

func TestMailTokensWithoutAnAddressAreRefused(t *testing.T) {
	f := newMailFixture(t)
	ctx := t.Context()
	noEmail := map[string]json.RawMessage{"email": json.RawMessage(`"  "`)}
	if id, err := f.svc.ResetPassword(ctx, f.mint(t, identity.PurposePasswordReset, f.userID, noEmail), "another long passphrase here"); id != "" || err != nil {
		t.Error("reset without an address", id, err)
	}
	if r, err := f.svc.VerifyEmail(ctx, f.mint(t, identity.PurposeEmailVerification, f.userID, noEmail), f.userID); r.Status != identity.VerifyEmailInvalid || err != nil {
		t.Error("verification without an address", r, err)
	}
	other := map[string]json.RawMessage{"email": json.RawMessage(`"nobody@example.com"`)}
	if r, err := f.svc.VerifyEmail(ctx, f.mint(t, identity.PurposeEmailVerification, f.userID, other), f.userID); r.Status != identity.VerifyEmailInvalid || err != nil {
		t.Error("verification for an address nobody owns", r, err)
	}
	if r, err := f.svc.ConsumeSignInLink(ctx, f.mint(t, identity.PurposeSignIn, f.userID, noEmail), identity.ConsumeSignInLinkOptions{}); r.UserID != "" || err != nil {
		t.Error("sign-in link without an address", r, err)
	}
}

func TestServiceIdentifierNormalisationAndUncheckedLegacyPasswords(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	zero := time.Duration(0)
	users := newMemUsers()
	legacy := "app$hash"
	users.byID["7"] = &memRecord{user: memUser{ID: "7", Login: "ada"}, legacy: &legacy}
	lockStore, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	var events []identity.IdentityEvent
	svc, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{
		Users: users, Imported: users, Clock: clock, FailedSignInFloor: &zero,
		NormalizeIdentifier: func(s string) string { return strings.TrimPrefix(s, "user:") },
		LegacyVerifiers: []identity.LegacyPasswordVerifier{legacyVerifier{recognize: func(string) bool { return true }, check: func(context.Context, string, string) (bool, error) {
			return false, identity.ErrPasswordNotChecked
		}}},
		Lockout: identity.DefaultAccountLockout{Store: lockStore, Clock: clock, MaxAttempts: 1},
		OnEvent: func(_ context.Context, e identity.IdentityEvent) { events = append(events, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ResetSignInThrottle(t.Context(), "user:ada"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if id, err := svc.SignIn(t.Context(), " user:ada ", "pw"); id != "" || err != nil {
			t.Fatal(id, err)
		}
	}
	last := events[len(events)-1]
	if last.Kind != "sign_in.failed" || last.Reason != identity.PasswordNotChecked || last.UserID != "7" {
		t.Fatal(last)
	}
	if rec, found, _ := lockStore.Get(t.Context(), "7", clock()); found && rec.Failures != 0 {
		t.Fatal("unchecked legacy attempts counted toward lockout", rec)
	}
}
