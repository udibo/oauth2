package contracttest

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/udibo/oauth2/go/identity"
)

// MFA exercises the shared state and concurrency contracts for a fresh
// MFAStore. The test secrets and recovery hashes are opaque fixture values.
func MFA(t *testing.T, fresh func(*testing.T) identity.MFAStore) {
	run := func(id string, f func(*testing.T, identity.MFAStore)) {
		t.Run("[contract:mfa-store/"+id+"]", func(t *testing.T) { f(t, fresh(t)) })
	}
	pending := func(t *testing.T, s identity.MFAStore, user, secret string) {
		t.Helper()
		if err := s.SetPendingTOTP(t.Context(), user, secret); err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, s identity.MFAStore, user string) *identity.TOTPRecord {
		t.Helper()
		r, err := s.GetTOTP(t.Context(), user)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	activate := func(t *testing.T, s identity.MFAStore) {
		t.Helper()
		pending(t, s, "u", "active")
		ok, err := s.ActivateTOTP(t.Context(), "u", "active", 11)
		if err != nil || !ok {
			t.Fatal("activation failed", err)
		}
	}
	run("gettotp-setpendingtotp/returns-undefined-user-no-record", func(t *testing.T, s identity.MFAStore) {
		if read(t, s, "unknown") != nil {
			t.Fatal("invented record")
		}
	})
	for _, tc := range []struct {
		id                      string
		replace, active, second bool
	}{
		{"stores-pending-secret-without-activating", false, false, false}, {"replaces-previous-pending-secret", true, false, false}, {"keeps-active-credential-new-enrollment", false, true, false}, {"keeps-each-users-record-separate", false, false, true},
	} {
		run("gettotp-setpendingtotp/"+tc.id, func(t *testing.T, s identity.MFAStore) {
			if tc.active {
				activate(t, s)
			}
			if tc.replace {
				pending(t, s, "u", "old")
			}
			pending(t, s, "u", "new")
			if tc.second {
				pending(t, s, "v", "another")
			}
			got := read(t, s, "u")
			if got == nil || got.Pending.Expose() != "new" || (got.Secret.Expose() != "") != tc.active || tc.active && (got.Secret.Expose() != "active" || got.LastStep != 11) {
				t.Fatal("pending write changed unrelated state")
			}
			if tc.second {
				v := read(t, s, "v")
				if v == nil || v.Pending.Expose() != "another" {
					t.Fatal("pending records mixed")
				}
			}
		})
	}
	run("activatetotp/promotes-matching-pending-secret-clears", func(t *testing.T, s identity.MFAStore) {
		activate(t, s)
		r := read(t, s, "u")
		if r == nil || r.Pending.Expose() != "" || r.Secret.Expose() != "active" || r.LastStep != 11 {
			t.Fatal("wrong promoted credential")
		}
	})
	for _, tc := range []struct {
		id       string
		replaced bool
	}{{"refuses-user-has-no-pending", false}, {"refuses-secret-newer-enrollment-replaced", true}} {
		run("activatetotp/"+tc.id, func(t *testing.T, s identity.MFAStore) {
			if tc.replaced {
				pending(t, s, "u", "old")
				pending(t, s, "u", "new")
			}
			ok, err := s.ActivateTOTP(t.Context(), "u", "old", 11)
			if err != nil || ok {
				t.Fatal("activated missing credential", err)
			}
			got := read(t, s, "u")
			if tc.replaced && (got == nil || got.Pending.Expose() != "new" || got.Secret.Expose() != "") || !tc.replaced && got != nil {
				t.Fatal("refusal changed credential")
			}
		})
	}
	concurrent := func(t *testing.T, count int, op func(int) (bool, error)) int {
		t.Helper()
		var wins atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range count {
			wg.Go(func() {
				<-start
				ok, err := op(i)
				if err != nil {
					t.Error(err)
				}
				if ok {
					wins.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()
		return int(wins.Load())
	}
	for _, tc := range []struct {
		id        string
		different bool
	}{{"activates-exactly-n-concurrent-confirmations", false}, {"activates-exactly-two-concurrent-enrollments", true}} {
		run("activatetotp/"+tc.id, func(t *testing.T, s identity.MFAStore) {
			pending(t, s, "u", "old")
			pending(t, s, "u", "new")
			n := concurrent(t, 8, func(i int) (bool, error) {
				secret := "new"
				if tc.different && i%2 == 0 {
					secret = "old"
				}
				return s.ActivateTOTP(t.Context(), "u", secret, int64(i))
			})
			r := read(t, s, "u")
			if n != 1 || r == nil || r.Secret.Expose() != "new" || r.Pending.Expose() != "" {
				t.Fatal("wrong activation won")
			}
		})
	}
	for _, tc := range []struct {
		id       string
		existing bool
	}{{"removes-active-credential-any-pending", true}, {"no-op-user-no-record", false}} {
		run("cleartotp/"+tc.id, func(t *testing.T, s identity.MFAStore) {
			if tc.existing {
				activate(t, s)
				pending(t, s, "u", "next")
			}
			if err := s.ClearTOTP(t.Context(), "u"); err != nil || read(t, s, "u") != nil {
				t.Fatal("clear retained credential", err)
			}
		})
	}
	for _, tc := range []struct {
		id             string
		step           int64
		existing, want bool
	}{
		{"advances-higher-step", 12, true, true}, {"refuses-step-already-spent", 11, true, false}, {"refuses-earlier-step-leaving-guard", 10, true, false}, {"refuses-user-no-record", 12, false, false},
	} {
		run("advancelaststep/"+tc.id, func(t *testing.T, s identity.MFAStore) {
			if tc.existing {
				activate(t, s)
			}
			ok, err := s.AdvanceTOTP(t.Context(), "u", "active", tc.step)
			if err != nil || ok != tc.want {
				t.Fatal("unexpected step decision", err)
			}
			r := read(t, s, "u")
			if tc.existing && (r == nil || r.LastStep != max(11, tc.step)) || !tc.existing && r != nil {
				t.Fatal("changed replay guard incorrectly")
			}
		})
	}
	for _, tc := range []struct {
		id        string
		different bool
	}{{"admits-exactly-n-concurrent-claims", false}, {"never-regresses-under-concurrent-claims", true}} {
		run("advancelaststep/"+tc.id, func(t *testing.T, s identity.MFAStore) {
			activate(t, s)
			n := concurrent(t, 10, func(i int) (bool, error) {
				step := int64(12)
				if tc.different {
					step += int64(i)
				}
				return s.AdvanceTOTP(t.Context(), "u", "active", step)
			})
			r := read(t, s, "u")
			if r == nil || n == 0 || !tc.different && (n != 1 || r.LastStep != 12) || tc.different && r.LastStep != 21 {
				t.Fatal("step race lost the high-water mark")
			}
		})
	}
	hashes := func(t *testing.T, s identity.MFAStore, user string) []string {
		t.Helper()
		hs, err := s.RecoveryHashes(t.Context(), user)
		if err != nil {
			t.Fatal(err)
		}
		return hs
	}
	set := func(t *testing.T, s identity.MFAStore, user string, hs ...string) {
		t.Helper()
		if err := s.SetRecoveryHashes(t.Context(), user, hs); err != nil {
			t.Fatal(err)
		}
	}
	run("recovery-hashes-user/reads-none-redeems-none", func(t *testing.T, s identity.MFAStore) {
		ok, err := s.ConsumeRecoveryHash(t.Context(), "unknown", "hash")
		if ok || err != nil || len(hashes(t, s, "unknown")) != 0 {
			t.Fatal("unknown user had recovery state")
		}
	})
	run("recovery-hashes/returns-empty-list-user-none", func(t *testing.T, s identity.MFAStore) {
		if len(hashes(t, s, "u")) != 0 {
			t.Fatal("invented recovery hashes")
		}
	})
	run("recovery-hashes/replaces-stored-set-exactly", func(t *testing.T, s identity.MFAStore) {
		set(t, s, "u", "old")
		set(t, s, "u", "first", "second")
		got := hashes(t, s, "u")
		if !slices.Equal(got, []string{"first", "second"}) {
			t.Fatal("did not replace set")
		}
	})
	run("recovery-hashes/clears-set-given-empty-list", func(t *testing.T, s identity.MFAStore) {
		set(t, s, "u", "hash")
		set(t, s, "u")
		if len(hashes(t, s, "u")) != 0 {
			t.Fatal("retained cleared hash")
		}
	})
	run("recovery-hashes/keeps-each-users-codes-separate", func(t *testing.T, s identity.MFAStore) {
		set(t, s, "u", "first")
		set(t, s, "v", "second")
		if !slices.Equal(hashes(t, s, "u"), []string{"first"}) || !slices.Equal(hashes(t, s, "v"), []string{"second"}) {
			t.Fatal("mixed recovery sets")
		}
	})
	run("recovery-hashes/burns-consumed-hash-refuses-afterwards", func(t *testing.T, s identity.MFAStore) {
		set(t, s, "u", "first", "second")
		for i := range 2 {
			ok, err := s.ConsumeRecoveryHash(t.Context(), "u", "first")
			if ok != (i == 0) || err != nil {
				t.Fatal("wrong burn result", err)
			}
		}
		if !slices.Equal(hashes(t, s, "u"), []string{"second"}) {
			t.Fatal("wrong surviving hash")
		}
	})
	run("recovery-hashes/refuses-hash-was-never-stored", func(t *testing.T, s identity.MFAStore) {
		set(t, s, "u", "live")
		ok, err := s.ConsumeRecoveryHash(t.Context(), "u", "other")
		if ok || err != nil || !slices.Equal(hashes(t, s, "u"), []string{"live"}) {
			t.Fatal("unknown recovery hash changed state")
		}
	})
	for _, tc := range []struct {
		id        string
		different bool
	}{{"burns-code-exactly-n-concurrent", false}, {"burns-both-codes-two-different", true}} {
		run("recovery-hashes/"+tc.id, func(t *testing.T, s identity.MFAStore) {
			set(t, s, "u", "first", "second")
			n := concurrent(t, 10, func(i int) (bool, error) {
				h := "first"
				if tc.different && i%2 == 0 {
					h = "second"
				}
				return s.ConsumeRecoveryHash(t.Context(), "u", h)
			})
			if tc.different && (n != 2 || len(hashes(t, s, "u")) != 0) || !tc.different && (n != 1 || !slices.Equal(hashes(t, s, "u"), []string{"second"})) {
				t.Fatal("wrong number of recovery codes spent")
			}
		})
	}
}
