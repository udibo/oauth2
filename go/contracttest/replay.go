// Package contracttest checks OAuth store implementations against shared contract IDs.
package contracttest

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// DPoPReplayStore runs the shared replay contract against fresh store instances.
func DPoPReplayStore(t *testing.T, fresh func(*testing.T, oauth2.Clock) oauth2.DPoPReplayStore) {
	t.Helper()
	now := time.Unix(1500, 0)
	later := now.Add(time.Minute)
	store := func(t *testing.T) oauth2.DPoPReplayStore { return fresh(t, func() time.Time { return now }) }
	spend := func(t *testing.T, s oauth2.DPoPReplayStore, key string, until time.Time, want bool) {
		t.Helper()
		got, err := s.Spend(t.Context(), key, until)
		if err != nil || got != want {
			t.Fatalf("Spend(%q) = %v, %v; want %v", key, got, err, want)
		}
	}
	t.Run("[contract:dpop-replay-store/spends-key-once]", func(t *testing.T) {
		s := store(t)
		spend(t, s, "key", later, true)
		spend(t, s, "key", later, false)
	})
	t.Run("[contract:dpop-replay-store/spends-distinct-keys-independently]", func(t *testing.T) {
		s := store(t)
		for _, key := range []string{"jkt:1", "jkt:2", "other:1"} {
			spend(t, s, key, later, true)
		}
	})
	t.Run("[contract:dpop-replay-store/spends-key-again-once-record]", func(t *testing.T) {
		s := store(t)
		spend(t, s, "key", now, true)
		spend(t, s, "key", later, true)
	})
	t.Run("[contract:dpop-replay-store/lets-exactly-concurrent-spends-key]", func(t *testing.T) {
		s := store(t)
		type outcome struct {
			ok  bool
			err error
		}
		gate := make(chan struct{})
		out := make(chan outcome, 16)
		for range cap(out) {
			go func() { <-gate; got, err := s.Spend(t.Context(), "key", later); out <- outcome{got, err} }()
		}
		close(gate)
		winners := 0
		for range cap(out) {
			r := <-out
			if r.err != nil {
				t.Error(r.err)
			}
			if r.ok {
				winners++
			}
		}
		if winners != 1 {
			t.Fatalf("got %d concurrent winners, want one", winners)
		}
	})
}
