package identityharness

import (
	"context"
	"fmt"
	"testing"

	"github.com/udibo/oauth2/go/contracttest"
)

// The harness's user store is the store every identity scenario runs
// through, so it must meet the shared user-store contract itself.
func TestHarnessUserStoreMeetsTheContract(t *testing.T) {
	contracttest.IdentityUsers(t, true, func(t *testing.T) contracttest.IdentityUserFixture[profile, user] {
		s := newUsers()
		s.hit = func(context.Context, string) (bool, error) { return false, nil }
		record := func(id string) *userRecord {
			t.Helper()
			r, ok := s.byID[id]
			if !ok {
				t.Fatal("no user", id)
			}
			return r
		}
		return contracttest.IdentityUserFixture[profile, user]{
			Store: s, Imported: s, UnknownID: "user-999",
			Profile: func(n int) contracttest.IdentityProfile[profile] {
				p := profile{Login: fmt.Sprintf("user%d", n), Email: fmt.Sprintf("user%d@example.invalid", n)}
				return contracttest.IdentityProfile[profile]{Profile: p, Identifier: p.Login, Email: p.Email}
			},
			RemoveCredential: func(id string) {
				s.mu.Lock()
				defer s.mu.Unlock()
				record(id).credential = nil
			},
			SetImported: func(id, hash string) {
				s.mu.Lock()
				defer s.mu.Unlock()
				record(id).legacy = &hash
			},
			SetEmail: func(id, email string) {
				s.mu.Lock()
				defer s.mu.Unlock()
				r := record(id)
				r.user.Email, r.verified = email, false
			},
			EmailVerified: func(id string) bool {
				_, _, verified := s.peek(id)
				return verified
			},
			StartSession: s.startSession,
			SessionLive:  s.sessionLive,
			FailReset: func(step string) {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.failReset = step
			},
		}
	})
}
