package contracttest

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/udibo/oauth2/go/identity"
)

// MFAEnrollment exercises the transactions identity.MFAService relies on for
// a fresh EnrollmentStore: single activation, a replay guard that never
// regresses, and recovery codes that each work once. The secrets and hashes
// are opaque fixture values.
func MFAEnrollment(t *testing.T, fresh func(*testing.T) identity.EnrollmentStore) {
	ctx := t.Context()
	run := func(name string, f func(*testing.T, identity.EnrollmentStore)) {
		t.Run(name, func(t *testing.T) { f(t, fresh(t)) })
	}
	read := func(t *testing.T, s identity.EnrollmentStore, user string) *identity.TOTPRecord {
		t.Helper()
		r, err := s.GetTOTP(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	start := func(t *testing.T, s identity.EnrollmentStore, user, secret string) {
		t.Helper()
		if err := s.StartMFA(ctx, user, secret); err != nil {
			t.Fatal(err)
		}
	}
	confirm := func(t *testing.T, s identity.EnrollmentStore, hashes ...string) {
		t.Helper()
		start(t, s, "u", "active")
		if ok, err := s.ConfirmMFA(ctx, "u", "active", 11, hashes); err != nil || !ok {
			t.Fatal("confirmation failed", err)
		}
	}
	race := func(t *testing.T, count int, op func(int) (bool, error)) int {
		t.Helper()
		var wins atomic.Int32
		var wg sync.WaitGroup
		gate := make(chan struct{})
		for i := range count {
			wg.Go(func() {
				<-gate
				ok, err := op(i)
				if err != nil {
					t.Error(err)
				}
				if ok {
					wins.Add(1)
				}
			})
		}
		close(gate)
		wg.Wait()
		return int(wins.Load())
	}

	run("reads no record for an unknown user", func(t *testing.T, s identity.EnrollmentStore) {
		if read(t, s, "unknown") != nil {
			t.Fatal("invented record")
		}
	})
	run("starts a pending secret that a newer start replaces", func(t *testing.T, s identity.EnrollmentStore) {
		start(t, s, "u", "old")
		start(t, s, "u", "new")
		start(t, s, "v", "other")
		if r := read(t, s, "u"); r == nil || r.Pending.Expose() != "new" || !r.Secret.IsEmpty() {
			t.Fatal("pending secret not replaced", r)
		}
		if r := read(t, s, "v"); r == nil || r.Pending.Expose() != "other" {
			t.Fatal("users mixed")
		}
	})
	run("refuses to start over an active credential and keeps it", func(t *testing.T, s identity.EnrollmentStore) {
		confirm(t, s, "h1")
		if err := s.StartMFA(ctx, "u", "next"); err == nil {
			t.Fatal("replaced an active credential")
		}
		if r := read(t, s, "u"); r == nil || r.Secret.Expose() != "active" || r.LastStep != 11 {
			t.Fatal("refusal changed the credential", r)
		}
	})
	run("confirms only the pending secret it was given", func(t *testing.T, s identity.EnrollmentStore) {
		start(t, s, "u", "old")
		start(t, s, "u", "new")
		if ok, err := s.ConfirmMFA(ctx, "u", "old", 11, []string{"h1"}); ok || err != nil {
			t.Fatal("confirmed a replaced secret", err)
		}
		if ok, err := s.ConfirmMFA(ctx, "nobody", "new", 11, []string{"h1"}); ok || err != nil {
			t.Fatal("confirmed without a pending secret", err)
		}
		if r := read(t, s, "u"); r == nil || r.Pending.Expose() != "new" || !r.Secret.IsEmpty() {
			t.Fatal("refusal changed the pending secret")
		}
	})
	run("activates exactly one of concurrent confirmations", func(t *testing.T, s identity.EnrollmentStore) {
		start(t, s, "u", "old")
		start(t, s, "u", "new")
		wins := race(t, 8, func(i int) (bool, error) {
			secret := "new"
			if i%2 == 0 {
				secret = "old"
			}
			return s.ConfirmMFA(ctx, "u", secret, int64(i), []string{"h1"})
		})
		if r := read(t, s, "u"); wins != 1 || r == nil || r.Secret.Expose() != "new" || !r.Pending.IsEmpty() {
			t.Fatal("wrong activation won", wins)
		}
	})
	run("advances the replay guard only forward, once per step", func(t *testing.T, s identity.EnrollmentStore) {
		confirm(t, s, "h1")
		for _, tc := range []struct {
			secret string
			step   int64
			want   bool
		}{{"active", 11, false}, {"active", 10, false}, {"other", 12, false}, {"active", 12, true}} {
			if ok, err := s.AdvanceTOTP(ctx, "u", tc.secret, tc.step); err != nil || ok != tc.want {
				t.Fatal("step decision", tc, ok, err)
			}
		}
		if ok, err := s.AdvanceTOTP(ctx, "nobody", "active", 12); ok || err != nil {
			t.Fatal("advanced a missing credential", err)
		}
	})
	run("admits one claim per step and never regresses under races", func(t *testing.T, s identity.EnrollmentStore) {
		confirm(t, s, "h1")
		if wins := race(t, 10, func(int) (bool, error) { return s.AdvanceTOTP(ctx, "u", "active", 12) }); wins != 1 {
			t.Fatal("one step admitted", wins, "times")
		}
		race(t, 10, func(i int) (bool, error) { return s.AdvanceTOTP(ctx, "u", "active", 13+int64(i)) })
		if r := read(t, s, "u"); r == nil || r.LastStep != 22 {
			t.Fatal("the high-water mark regressed", r)
		}
	})
	run("spends each recovery hash once and reports what remains", func(t *testing.T, s identity.EnrollmentStore) {
		confirm(t, s, "h1", "h2")
		if left, ok, err := s.SpendRecoveryHash(ctx, "u", "active", "h1"); !ok || left != 1 || err != nil {
			t.Fatal("first spend", left, ok, err)
		}
		for _, tc := range []struct{ secret, hash string }{{"active", "h1"}, {"active", "never"}, {"other", "h2"}} {
			if _, ok, err := s.SpendRecoveryHash(ctx, "u", tc.secret, tc.hash); ok || err != nil {
				t.Fatal("spent", tc, err)
			}
		}
	})
	run("spends a recovery hash exactly once under races", func(t *testing.T, s identity.EnrollmentStore) {
		confirm(t, s, "h1", "h2")
		wins := race(t, 10, func(int) (bool, error) {
			_, ok, err := s.SpendRecoveryHash(ctx, "u", "active", "h1")
			return ok, err
		})
		if wins != 1 {
			t.Fatal("recovery code spent", wins, "times")
		}
	})
	run("rotates recovery hashes only for the active secret", func(t *testing.T, s identity.EnrollmentStore) {
		confirm(t, s, "h1")
		if ok, err := s.RotateRecoveryHashes(ctx, "u", "other", []string{"x"}); ok || err != nil {
			t.Fatal("rotated for another secret", err)
		}
		if ok, err := s.RotateRecoveryHashes(ctx, "u", "active", []string{"n1", "n2"}); !ok || err != nil {
			t.Fatal("rotation", err)
		}
		if _, ok, _ := s.SpendRecoveryHash(ctx, "u", "active", "h1"); ok {
			t.Fatal("an earlier recovery code survived rotation")
		}
		if left, ok, err := s.SpendRecoveryHash(ctx, "u", "active", "n2"); !ok || left != 1 || err != nil {
			t.Fatal("rotated code", left, ok, err)
		}
	})
	run("disables the credential and its recovery codes together", func(t *testing.T, s identity.EnrollmentStore) {
		confirm(t, s, "h1")
		if err := s.DisableMFA(ctx, "u"); err != nil || read(t, s, "u") != nil {
			t.Fatal("disable kept the credential", err)
		}
		start(t, s, "u", "active")
		if ok, err := s.ConfirmMFA(ctx, "u", "active", 1, []string{"h2"}); !ok || err != nil {
			t.Fatal("re-enrollment", err)
		}
		if _, ok, _ := s.SpendRecoveryHash(ctx, "u", "active", "h1"); ok {
			t.Fatal("a recovery code outlived disable")
		}
		if err := s.DisableMFA(ctx, "nobody"); err != nil {
			t.Fatal("disabling an unknown user failed", err)
		}
	})
}
