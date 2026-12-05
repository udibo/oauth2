package contracttest

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type flowCase struct {
	t     *testing.T
	ctx   context.Context
	store identity.TokenFlowStore
	now   time.Time
}

func (f flowCase) row(key string) identity.TokenFlowRecord {
	return identity.TokenFlowRecord{TokenHash: key, Purpose: "signin", Subject: "user", CreatedAt: f.now, ExpiresAt: f.now.Add(time.Minute),
		Data: map[string]json.RawMessage{"email": json.RawMessage(`"user@example.org"`), "binding": json.RawMessage(`"browser"`), "nested": json.RawMessage(`{"items":[1,null]}`)}}
}
func (f flowCase) save(r identity.TokenFlowRecord) {
	f.t.Helper()
	if err := f.store.Save(f.ctx, r); err != nil {
		f.t.Fatal(err)
	}
}
func (f flowCase) replace(r identity.TokenFlowRecord) {
	f.t.Helper()
	if err := f.store.ReplacePending(f.ctx, r); err != nil {
		f.t.Fatal(err)
	}
}
func (f flowCase) get(key string) *identity.TokenFlowRecord {
	f.t.Helper()
	r, err := f.store.Get(f.ctx, key)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}
func (f flowCase) equal(r identity.TokenFlowRecord) {
	f.t.Helper()
	if got := f.get(r.TokenHash); !reflect.DeepEqual(got, &r) {
		f.t.Fatalf("record changed: %+v; want %+v", got, r)
	}
}
func (f flowCase) claim(key string, at time.Time, want bool) {
	f.t.Helper()
	ok, err := f.store.MarkConsumed(f.ctx, key, at)
	if err != nil || ok != want {
		f.t.Fatalf("claim %s: %v, %v", key, ok, err)
	}
}
func (f flowCase) drop(purpose, subject string) {
	f.t.Helper()
	if err := f.store.DeleteBySubject(f.ctx, purpose, subject); err != nil {
		f.t.Fatal(err)
	}
}

// TokenFlows exercises readback of the entire binding, atomic redemption, and
// replacement and deletion scoped to a purpose and subject.
func TokenFlows(t *testing.T, fresh func(*testing.T) identity.TokenFlowStore) {
	run := func(id string, test func(flowCase)) {
		t.Run("[contract:token-flow-store/"+id+"]", func(t *testing.T) { test(flowCase{t, t.Context(), fresh(t), time.Unix(1700000000, 0)}) })
	}
	run("save-get/returns-null-unknown-token-hash", func(f flowCase) {
		if f.get("missing") != nil {
			f.t.Fatal("unknown hash resolved")
		}
	})
	run("save-get/round-trips-every-field-saved", func(f flowCase) { r := f.row("one"); f.save(r); f.equal(r) })
	run("save-get/returns-expired-record-rather-than", func(f flowCase) { r := f.row("old"); r.ExpiresAt = f.now.Add(-time.Hour); f.save(r); f.equal(r) })
	run("save-get/keeps-records-different-hashes-independent", func(f flowCase) {
		a, b := f.row("one"), f.row("two")
		b.Subject = "other"
		f.save(a)
		f.save(b)
		f.equal(a)
		f.equal(b)
	})
	run("markconsumed/claims-live-record-stamps", func(f flowCase) {
		r := f.row("one")
		f.save(r)
		f.claim("one", f.now, true)
		r.ConsumedAt = new(f.now)
		f.equal(r)
	})
	run("markconsumed/refuses-record-already-consumed-keeping", func(f flowCase) {
		r := f.row("one")
		f.save(r)
		f.claim("one", f.now, true)
		f.claim("one", f.now.Add(time.Second), false)
		r.ConsumedAt = new(f.now)
		f.equal(r)
	})
	run("markconsumed/refuses-unknown-token-hash", func(f flowCase) { f.claim("missing", f.now, false) })
	run("markconsumed/claims-token-exactly-n-concurrent", func(f flowCase) {
		f.save(f.row("one"))
		wins := concurrent(f.t, 12, func(i int) (bool, error) {
			return f.store.MarkConsumed(f.ctx, "one", f.now.Add(time.Duration(i)*time.Second))
		})
		n := 0
		for i, won := range wins {
			if won {
				n++
				r := f.row("one")
				r.ConsumedAt = new(f.now.Add(time.Duration(i) * time.Second))
				f.equal(r)
			}
		}
		if n != 1 {
			f.t.Fatalf("%d claims won", n)
		}
	})
	run("markconsumed/claims-both-tokens-two-different", func(f flowCase) {
		keys := []string{"one", "two"}
		for _, k := range keys {
			f.save(f.row(k))
		}
		wins := concurrent(f.t, len(keys), func(i int) (bool, error) { return f.store.MarkConsumed(f.ctx, keys[i], f.now) })
		for i, won := range wins {
			if !won {
				f.t.Fatal("independent claim failed")
			}
			r := f.row(keys[i])
			r.ConsumedAt = new(f.now)
			f.equal(r)
		}
	})
	run("replacepending/round-trips-every-field-new", func(f flowCase) {
		f.save(f.row("old"))
		r := f.row("new")
		r.ExpiresAt = f.now.Add(2 * time.Hour)
		f.replace(r)
		f.equal(r)
		if f.get("old") != nil {
			f.t.Fatal("old record survived")
		}
	})
	run("replacepending/replaces-pairs-pending-records-new", func(f flowCase) {
		f.save(f.row("one"))
		f.save(f.row("two"))
		r := f.row("three")
		f.replace(r)
		f.equal(r)
		if f.get("one") != nil || f.get("two") != nil {
			f.t.Fatal("old pending record survived replacement")
		}
	})
	run("replacepending/leaves-exactly-n-concurrent-replacements", func(f flowCase) {
		f.save(f.row("initial"))
		keys := concurrent(f.t, 16, func(i int) (string, error) {
			r := f.row(fmt.Sprintf("key-%d", i))
			return r.TokenHash, f.store.ReplacePending(f.ctx, r)
		})
		n := 0
		for _, k := range keys {
			if r := f.get(k); r != nil {
				f.equal(f.row(k))
				n++
			}
		}
		if n != 1 || f.get("initial") != nil {
			f.t.Fatalf("%d pending replacements", n)
		}
	})
	for _, tc := range []struct {
		id      string
		replace bool
	}{{"replacepending/keeps-consumed-records-other-subjects", true}, {"deletebysubject/leaves-other-subjects-other-purposes", false}, {"deletebysubject/keeps-already-consumed-record-so", false}} {
		run(tc.id, func(f flowCase) {
			spent, other, reset := f.row("spent"), f.row("other"), f.row("reset")
			other.Subject = "other"
			reset.Purpose = "password-reset"
			for _, r := range []identity.TokenFlowRecord{spent, other, reset, f.row("pending")} {
				f.save(r)
			}
			f.claim("spent", f.now, true)
			spent.ConsumedAt = new(f.now)
			if tc.replace {
				r := f.row("replacement")
				f.replace(r)
				f.equal(r)
			} else {
				f.drop("signin", "user")
			}
			f.equal(spent)
			f.equal(other)
			f.equal(reset)
			if f.get("pending") != nil {
				f.t.Fatal("pending record survived")
			}
		})
	}
	run("deletebysubject/drops-pending-tokens", func(f flowCase) {
		f.save(f.row("one"))
		f.save(f.row("two"))
		f.drop("signin", "user")
		if f.get("one") != nil || f.get("two") != nil {
			f.t.Fatal("pending records survived deletion")
		}
	})
	run("deletebysubject/no-op-pair-has-no", func(f flowCase) { r := f.row("one"); f.save(r); f.drop("signin", "absent"); f.equal(r) })
}
