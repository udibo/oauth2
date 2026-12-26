package identity_test

import (
	"context"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestFailedSignInFloorIsMeasuredInRealTimeNotTheInjectedClock(t *testing.T) {
	floor := 5 * time.Second
	now := at(lockNow)
	jumpy := func() time.Time {
		now = now.Add(10 * time.Second)
		return now
	}
	var waited time.Duration
	s, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{
		Users: newMemUsers(), Clock: jumpy, Passwords: identity.PBKDF2PasswordHasher{Iterations: 10},
		FailedSignInFloor: &floor,
		Wait: func(_ context.Context, d time.Duration) error {
			waited += d
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.SignIn(t.Context(), "nobody@b.co", "wrong"); err != nil || id != "" {
		t.Fatal(id, err)
	}
	if waited < 4*time.Second || waited > floor {
		t.Fatalf("waited %v, want close to %v however far the injected clock moved", waited, floor)
	}
}
