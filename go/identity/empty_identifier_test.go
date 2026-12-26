package identity_test

import (
	"context"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestEmptyIdentifierNamesNoAccountAndNeverReachesTheResolver(t *testing.T) {
	users := newMemUsers()
	hasher := identity.PBKDF2PasswordHasher{Iterations: 10}
	resolved := 0
	s, err := identity.NewService(identity.ServiceOptions[memProfile, memUser]{
		Users: users, Passwords: hasher, Clock: time.Now,
		Wait: func(context.Context, time.Duration) error { return nil },
		ResolveUnknownIdentifier: func(context.Context, string, string) (memUser, bool, error) {
			resolved++
			return memUser{}, false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SignUp(t.Context(), "correct horse battery", memProfile{Email: "e@example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, identifier := range []string{"", " \t\n"} {
		if id, err := s.SignIn(t.Context(), identifier, "correct horse battery"); err != nil || id != "" {
			t.Fatalf("%q signed in as %q (%v)", identifier, id, err)
		}
	}
	if users.calls["FindByIdentifier"] != 0 || resolved != 0 {
		t.Fatalf("looked up %d times, resolved %d times", users.calls["FindByIdentifier"], resolved)
	}
}
