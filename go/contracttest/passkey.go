package contracttest

import (
	"bytes"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity/passkey"
)

// Passkeys exercises both shared passkey store suites. Each factory call must
// supply an isolated store and a clock held fixed for that test.
func Passkeys(t *testing.T, fresh func(*testing.T) (passkey.Store, passkey.ChallengeStore, func() time.Time)) {
	race := func(t *testing.T, f func(int) (bool, error)) int {
		t.Helper()
		var wg sync.WaitGroup
		var wins atomic.Int32
		start := make(chan struct{})
		for i := range 8 {
			wg.Go(func() {
				<-start
				win, err := f(i)
				if err != nil {
					t.Error(err)
				}
				if win {
					wins.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()
		return int(wins.Load())
	}
	for _, id := range []string{"returns-stored-challenge-once", "returns-undefined-unknown-ceremony", "hands-challenge-exactly-several-concurrent"} {
		t.Run("[contract:passkey-challenge-store/"+id+"]", func(t *testing.T) {
			_, s, clock := fresh(t)
			ctx := t.Context()
			c := passkey.Challenge{Value: "challenge", UserID: "user", RPID: "example.test", Kind: "registration", Session: "browser", ExpiresAt: clock().Add(time.Minute)}
			if id != "returns-undefined-unknown-ceremony" {
				if err := s.Put(ctx, "ceremony", c); err != nil {
					t.Fatal(err)
				}
			}
			if id == "hands-challenge-exactly-several-concurrent" {
				wins := race(t, func(int) (bool, error) {
					v, err := s.Take(ctx, "ceremony")
					if v != nil && *v != c {
						t.Error("corrupt challenge")
					}
					return v != nil, err
				})
				if wins != 1 {
					t.Fatal("concurrent takes", wins)
				}
			} else if id == "returns-stored-challenge-once" {
				v, err := s.Take(ctx, "ceremony")
				if err != nil || v == nil || *v != c {
					t.Fatal("challenge did not round-trip", err)
				}
			}
			if v, err := s.Take(ctx, "ceremony"); err != nil || v != nil {
				t.Fatal("returned missing or spent challenge", err)
			}
		})
	}
	type fixture struct {
		s   passkey.Store
		c   passkey.Credential
		use passkey.Use
	}
	run := func(id string, fn func(*testing.T, fixture)) {
		t.Run("[contract:passkey-store/"+id+"]", func(t *testing.T) {
			s, _, clock := fresh(t)
			c := passkey.Credential{ID: "key", UserID: "alice", RPID: "example.test", PublicKey: []byte{1, 2, 3}, Counter: 1, Transports: []string{"usb"}, AAGUID: "model", Name: "name", MultiDevice: true, CreatedAt: clock()}
			fn(t, fixture{s, c, passkey.Use{UserID: c.UserID, RPID: c.RPID, PublicKey: c.PublicKey, Previous: 1, Counter: 2, BackedUp: true, At: clock().Add(time.Minute)}})
		})
	}
	add := func(t *testing.T, s passkey.Store, c passkey.Credential, max int) {
		t.Helper()
		r, err := s.Add(t.Context(), c, max)
		if err != nil || r != passkey.Added {
			t.Fatal("insertion", r, err)
		}
	}
	find := func(t *testing.T, s passkey.Store, id string) *passkey.Credential {
		t.Helper()
		v, err := s.Find(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, id := range []string{"stores-returns-passkey-fields-intact", "stores-post-quantum-sized-public"} {
		run(id, func(t *testing.T, f fixture) {
			if id == "stores-post-quantum-sized-public" {
				f.c.PublicKey = bytes.Repeat([]byte{0x42}, 3000)
			}
			add(t, f.s, f.c, 25)
			if !reflect.DeepEqual(find(t, f.s, f.c.ID), &f.c) {
				t.Fatal("credential did not round-trip")
			}
		})
	}
	run("lists-users-passkeys-oldest-first", func(t *testing.T, f fixture) {
		for i := range 4 {
			c := f.c
			c.ID = fmt.Sprint(i)
			c.CreatedAt = c.CreatedAt.Add(time.Duration(3-i) * time.Minute)
			if i == 1 {
				c.UserID = "bob"
			}
			if i == 3 {
				c.RPID = "other.test"
			}
			add(t, f.s, c, 25)
		}
		for rp, want := range map[string][]string{"": {"3", "2", "0"}, "example.test": {"2", "0"}} {
			rows, err := f.s.List(t.Context(), "alice", rp)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, r := range rows {
				ids = append(ids, r.ID)
			}
			if !reflect.DeepEqual(ids, want) {
				t.Fatal("wrong passkey order or filter", ids)
			}
		}
	})
	for _, id := range []string{"refuses-credential-id-already-registered", "treats-credential-id-unique-across", "refuses-passkey-over-per-user"} {
		run(id, func(t *testing.T, f fixture) {
			add(t, f.s, f.c, 1)
			other := f.c
			want := passkey.Duplicate
			switch id {
			case "treats-credential-id-unique-across":
				other.UserID = "bob"
				other.RPID = "other.test"
			case "refuses-passkey-over-per-user":
				other.ID = "other"
				want = passkey.LimitReached
			}
			result, err := f.s.Add(t.Context(), other, 1)
			if err != nil || result != want || !reflect.DeepEqual(find(t, f.s, "key"), &f.c) {
				t.Fatal("wrong refusal or overwritten record", result, err)
			}
		})
	}
	for _, id := range []string{"holds-per-user-limit-under", "adds-passkey-same-credential-races"} {
		run(id, func(t *testing.T, f fixture) {
			limit := 25
			if id == "holds-per-user-limit-under" {
				limit = 1
			}
			wins := race(t, func(i int) (bool, error) {
				c := f.c
				if limit == 1 {
					c.ID = fmt.Sprint(i)
				}
				r, err := f.s.Add(t.Context(), c, limit)
				return r == passkey.Added, err
			})
			list, err := f.s.List(t.Context(), f.c.UserID, "")
			if err != nil || wins != 1 || len(list) != 1 {
				t.Fatal("non-atomic insertion", err)
			}
		})
	}
	run("refuses-record-use-removed-passkey", func(t *testing.T, f fixture) {
		add(t, f.s, f.c, 25)
		if ok, err := f.s.Remove(t.Context(), "alice", "key"); !ok || err != nil {
			t.Fatal(err)
		}
		if ok, err := f.s.RecordUse(t.Context(), "key", f.use); ok || err != nil || find(t, f.s, "key") != nil {
			t.Fatal("restored removed key", err)
		}
	})
	run("records-use-only-sign-count", func(t *testing.T, f fixture) {
		add(t, f.s, f.c, 25)
		for i := range 2 {
			ok, err := f.s.RecordUse(t.Context(), "key", f.use)
			if err != nil || ok != (i == 0) {
				t.Fatal("lost counter guard", err)
			}
		}
		got := find(t, f.s, "key")
		if got == nil || got.Counter != 2 || !got.BackedUp || got.LastUsedAt == nil || !got.LastUsedAt.Equal(f.use.At) {
			t.Fatal("verified use fields lost")
		}
	})
	run("lets-several-concurrent-uses-same", func(t *testing.T, f fixture) {
		add(t, f.s, f.c, 25)
		wins := race(t, func(int) (bool, error) { return f.s.RecordUse(t.Context(), "key", f.use) })
		if wins != 1 {
			t.Fatal("concurrent uses", wins)
		}
	})
	run("renames-removes-only-owners-passkey", func(t *testing.T, f fixture) {
		add(t, f.s, f.c, 25)
		ctx := t.Context()
		if ok, err := f.s.Rename(ctx, "bob", "key", "other"); err != nil || ok {
			t.Fatal("foreign rename", err)
		}
		if ok, err := f.s.Remove(ctx, "bob", "key"); err != nil || ok {
			t.Fatal("foreign removal", err)
		}
		if ok, err := f.s.Rename(ctx, "alice", "key", "new"); err != nil || !ok {
			t.Fatal(err)
		}
		got := find(t, f.s, "key")
		if got == nil || got.Name != "new" {
			t.Fatal("rename lost")
		}
		if ok, err := f.s.Remove(ctx, "alice", "key"); err != nil || !ok || find(t, f.s, "key") != nil {
			t.Fatal("removal lost", err)
		}
	})
}
