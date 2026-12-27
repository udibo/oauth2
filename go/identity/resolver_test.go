package identity_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestResolvedAccountUnderLockoutIsRefusedWithOnlyTheLockedEvent(t *testing.T) {
	clock := oauthtest.NewManualClock(at(lockNow))
	store, err := identity.NewMemoryLockoutStore(identity.MemoryLockoutOptions{Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	lockout := &identity.DefaultAccountLockout{Store: store, Clock: clock.Now, MaxAttempts: 1, Duration: time.Minute}
	if res, err := lockout.ReserveAttempt(t.Context(), "1"); err != nil || !res.Locked {
		t.Fatal(res, err)
	}
	clock.Set(at(lockNow + 1))
	users := newMemUsers()
	hasher := identity.PBKDF2PasswordHasher{Iterations: 10}
	var events []identity.IdentityEvent
	s, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{
		Users: users, Clock: clock.Now, Passwords: hasher, Lockout: lockout,
		OnEvent: func(_ context.Context, e identity.IdentityEvent) { events = append(events, e) },
		Wait:    func(context.Context, time.Duration) error { return nil },
		ResolveUnknownIdentifier: func(ctx context.Context, identifier, password string) (memUser, bool, error) {
			credential, err := hasher.Hash(ctx, password)
			if err != nil {
				return memUser{}, false, err
			}
			u, err := users.Create(ctx, memProfile{Login: identifier, Email: identifier}, credential)
			return u, err == nil, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.SignIn(t.Context(), "carol@example.com", "old system secret"); err != nil || id != "" {
		t.Fatal(id, err)
	}
	want := []identity.IdentityEvent{{Kind: "sign_in.locked", Identifier: "carol@example.com", UserID: "1", Enforced: true}}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events %+v, want %+v", events, want)
	}
}
