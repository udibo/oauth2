package contracttest

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
)

// IdentityProfile pairs an application profile with its expected lookup keys.
type IdentityProfile[P any] struct {
	Profile           P
	Identifier, Email string
}

// IdentityUserFixture supplies a fresh application database for each case.
// Setup hooks must fail their test on error. FailReset injects a failure at
// the named write inside the store's actual reset transaction.
type IdentityUserFixture[P any, U oauth2.User] struct {
	Store            identity.UserStore[P, U]
	UnknownID        string
	Profile          func(int) IdentityProfile[P]
	RemoveCredential func(string)
	SetEmail         func(id, email string)
	EmailVerified    func(string) bool
	StartSession     func(string) string
	SessionLive      func(string) bool
	FailReset        func(step string)
	Imported         identity.ImportedCredentials
	SetImported      func(id, hash string)
}

func checkUserStoreError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// IdentityUsers checks native credentials, transaction rollback and optional
// migration. Set imported=true to require the imported-credential capability.
func IdentityUsers[P any, U oauth2.User](t *testing.T, imported bool, fresh func(*testing.T) IdentityUserFixture[P, U]) {
	type fixture = IdentityUserFixture[P, U]
	type credential = identity.PasswordCredential
	original := func() credential {
		return credential{Hash: strings.Repeat("11", 32), Salt: strings.Repeat("22", 16), Params: &identity.PasswordParams{Algorithm: identity.PBKDF2SHA256, Iterations: 600000}}
	}
	replacement := func() credential {
		return credential{Hash: strings.Repeat("33", 32), Salt: strings.Repeat("44", 16), Params: &identity.PasswordParams{Algorithm: identity.PBKDF2SHA256, Iterations: 700000}}
	}
	run := func(id string, f func(*testing.T, fixture)) {
		t.Run("[contract:identity-user-store/"+id+"]", func(t *testing.T) { f(t, fresh(t)) })
	}
	create := func(t *testing.T, f fixture, n int) string {
		t.Helper()
		u, err := f.Store.Create(t.Context(), f.Profile(n).Profile, original())
		checkUserStoreError(t, err)
		id := u.UserID()
		if id == "" {
			t.Fatal("empty user ID")
		}
		return id
	}
	want := func(t *testing.T, f fixture, id string, expect *credential) {
		t.Helper()
		got, err := f.Store.GetCredential(t.Context(), id)
		checkUserStoreError(t, err)
		if !reflect.DeepEqual(got, expect) {
			t.Fatal("unexpected persisted credential")
		}
	}
	cas := func(t *testing.T, f fixture, id string, expected *credential, next credential, hash *string, winner bool) {
		t.Helper()
		ok, err := f.Store.ReplaceCredential(t.Context(), id, expected, next, hash)
		checkUserStoreError(t, err)
		if ok != winner {
			t.Fatalf("replacement returned %t, want %t", ok, winner)
		}
	}
	legacy := func(t *testing.T, f fixture, id string, want *string) {
		t.Helper()
		v, err := f.Imported.GetLegacyCredential(t.Context(), id)
		checkUserStoreError(t, err)
		if !reflect.DeepEqual(v, want) {
			t.Fatal("unexpected imported credential")
		}
	}
	run("returns-undefined-unknown-lookup-keys", func(t *testing.T, f fixture) {
		for _, lookup := range []func(context.Context, string) (U, bool, error){f.Store.FindByIdentifier, f.Store.FindByEmail} {
			_, found, err := lookup(t.Context(), "missing@example.invalid")
			checkUserStoreError(t, err)
			if found {
				t.Fatal("unknown lookup matched")
			}
		}
		want(t, f, f.UnknownID, nil)
	})
	run("creates-distinct-users-resolves-each", func(t *testing.T, f fixture) {
		a, b := create(t, f, 1), create(t, f, 2)
		if a == b {
			t.Fatal("shared user ID")
		}
		for i, id := range []string{a, b} {
			profile := f.Profile(i + 1)
			u, ok, err := f.Store.FindByIdentifier(t.Context(), profile.Identifier)
			checkUserStoreError(t, err)
			if !ok || u.UserID() != id {
				t.Fatal("identifier lookup")
			}
			u, ok, err = f.Store.FindByEmail(t.Context(), profile.Email)
			checkUserStoreError(t, err)
			if !ok || u.UserID() != id {
				t.Fatal("email lookup")
			}
			want(t, f, id, new(original()))
		}
	})
	run("replaces-every-credential-field-without", func(t *testing.T, f fixture) {
		a, b := create(t, f, 1), create(t, f, 2)
		for _, v := range []credential{replacement(), {Hash: original().Hash, Salt: original().Salt}} {
			checkUserStoreError(t, f.Store.SetCredential(t.Context(), a, v))
			want(t, f, a, &v)
			want(t, f, b, new(original()))
		}
	})
	run("compares-credential-values-including-every", func(t *testing.T, f fixture) {
		id := create(t, f, 1)
		for _, field := range []string{"hash", "salt", "algorithm", "iterations", "params"} {
			v := original()
			switch field {
			case "hash":
				v.Hash = replacement().Hash
			case "salt":
				v.Salt = replacement().Salt
			case "algorithm":
				v.Params.Algorithm = "other"
			case "iterations":
				v.Params.Iterations++
			case "params":
				v.Params = nil
			}
			cas(t, f, id, &v, replacement(), nil, false)
			want(t, f, id, new(original()))
		}
		cas(t, f, id, new(original()), replacement(), nil, true)
		cas(t, f, id, new(original()), original(), nil, false)
		want(t, f, id, new(replacement()))
		v := original()
		v.Params = nil
		checkUserStoreError(t, f.Store.SetCredential(t.Context(), id, v))
		cas(t, f, id, &v, replacement(), nil, true)
	})
	run("upgrades-absent-credential-only-once", func(t *testing.T, f fixture) {
		id := create(t, f, 1)
		f.RemoveCredential(id)
		want(t, f, id, nil)
		cas(t, f, id, nil, replacement(), nil, true)
		cas(t, f, id, nil, original(), nil, false)
		want(t, f, id, new(replacement()))
	})
	run("allows-exactly-concurrent-replacement-same", func(t *testing.T, f fixture) {
		id, other := create(t, f, 1), create(t, f, 2)
		start := make(chan struct{})
		wins := make(chan credential, 16)
		var wg sync.WaitGroup
		for i := range cap(wins) {
			wg.Go(func() {
				v := replacement()
				v.Hash = fmt.Sprintf("%064x", i+1)
				<-start
				ok, err := f.Store.ReplaceCredential(t.Context(), id, new(original()), v, nil)
				if err != nil {
					t.Error(err)
				} else if ok {
					wins <- v
				}
			})
		}
		close(start)
		wg.Wait()
		if len(wins) != 1 {
			t.Fatalf("%d replacements won", len(wins))
		}
		want(t, f, id, new(<-wins))
		want(t, f, other, new(original()))
	})
	reset := func(t *testing.T, f fixture, fail string) {
		id, other := create(t, f, 1), create(t, f, 2)
		if imported {
			f.SetImported(id, "old-hash")
			f.SetImported(other, "other-hash")
		}
		first, second, separate := f.StartSession(id), f.StartSession(id), f.StartSession(other)
		if fail != "" {
			f.FailReset(fail)
		}
		n, err := f.Store.ResetCredential(t.Context(), id, replacement())
		if fail == "" {
			checkUserStoreError(t, err)
			if n != 2 {
				t.Fatalf("revoked %d sessions", n)
			}
			want(t, f, id, new(replacement()))
			if imported {
				legacy(t, f, id, nil)
			}
			n, err = f.Store.ResetCredential(t.Context(), id, replacement())
			checkUserStoreError(t, err)
			if n != 0 {
				t.Fatal("revoked sessions twice")
			}
		} else {
			if err == nil {
				t.Fatal("reset succeeded despite injected failure")
			}
			want(t, f, id, new(original()))
			if imported {
				legacy(t, f, id, new("old-hash"))
			}
		}
		if f.SessionLive(first) != (fail != "") || f.SessionLive(second) != (fail != "") || !f.SessionLive(separate) {
			t.Fatal("unexpected session liveness")
		}
		want(t, f, other, new(original()))
		if imported {
			legacy(t, f, other, new("other-hash"))
		}
	}
	run("resets-credential-revokes-every-session", func(t *testing.T, f fixture) { reset(t, f, "") })
	steps := []string{"credential", "sessions"}
	if imported {
		steps = append(steps, "legacy")
	}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			t.Run("[contract:identity-user-store/changes-nothing-reset-fails-step]", func(t *testing.T) { reset(t, fresh(t), step) })
		})
	}
	run("verifies-only-issued-email-idempotent", func(t *testing.T, f fixture) {
		id, b := create(t, f, 1), create(t, f, 2)
		old, next := f.Profile(1).Email, "changed@example.invalid"
		f.SetEmail(id, next)
		checkUserStoreError(t, f.Store.MarkEmailVerified(t.Context(), id, &old))
		if f.EmailVerified(id) {
			t.Fatal("stale address verified")
		}
		for range 2 {
			checkUserStoreError(t, f.Store.MarkEmailVerified(t.Context(), id, &next))
		}
		if !f.EmailVerified(id) || f.EmailVerified(b) {
			t.Fatal("unexpected verification status")
		}
	})
	if !imported {
		return
	}
	run("upgrades-imported-credential-only-imported", func(t *testing.T, f fixture) {
		id := create(t, f, 1)
		f.RemoveCredential(id)
		f.SetImported(id, "old-hash")
		cas(t, f, id, nil, replacement(), new("other-hash"), false)
		checkUserStoreError(t, f.Imported.ClearLegacyCredential(t.Context(), id))
		cas(t, f, id, nil, replacement(), new("old-hash"), false)
		want(t, f, id, nil)
		f.SetImported(id, "old-hash")
		cas(t, f, id, nil, replacement(), new("old-hash"), true)
		want(t, f, id, new(replacement()))
	})
	run("clears-selected-imported-credential-idempotent", func(t *testing.T, f fixture) {
		id, b := create(t, f, 1), create(t, f, 2)
		legacy(t, f, id, nil)
		f.SetImported(id, "one")
		f.SetImported(b, "two")
		legacy(t, f, id, new("one"))
		for range 2 {
			checkUserStoreError(t, f.Imported.ClearLegacyCredential(t.Context(), id))
		}
		legacy(t, f, id, nil)
		legacy(t, f, b, new("two"))
		want(t, f, id, new(original()))
	})
}
