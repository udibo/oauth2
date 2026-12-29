package contracttest

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

// concurrent starts all calls at the same gate. Each caller owns a separate
// result slot, so the test does not serialize the adapter under test.
func concurrent[T any](t *testing.T, n int, call func(int) (T, error)) []T {
	t.Helper()
	results := make([]T, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			v, err := call(i)
			if err != nil {
				t.Error(err)
			}
			results[i] = v
		})
	}
	close(start)
	wg.Wait()
	return results
}

// countWins runs all calls with concurrent and returns how many answered true.
func countWins(t *testing.T, n int, call func(int) (bool, error)) int {
	t.Helper()
	wins := 0
	for _, won := range concurrent(t, n, call) {
		if won {
			wins++
		}
	}
	return wins
}

// RateLimits exercises the fixed-window store with independent keys and
// deliberately simultaneous increments.
func RateLimits(t *testing.T, fresh func(*testing.T) identity.RateLimitStore) {
	t.Helper()
	for _, id := range []string{"increment/opens-window-count-1-ends", "increment/counts-up-within-window-without", "increment/opens-fresh-window-once-previous", "increment/counts-each-key-own", "increment/gives-every-concurrent-hit-own", "reset/sends-key-back-fresh-window", "reset/clears-only-key-given", "reset/no-op-key-no-counter"} {
		t.Run("[contract:rate-limit-store/"+id+"]", func(t *testing.T) {
			ctx := t.Context()
			s := fresh(t)
			now := time.Unix(1700000000, 0)
			window := time.Minute
			hit := func(key string, at time.Time, want int, end time.Time) {
				t.Helper()
				v, err := s.Increment(ctx, key, window, at)
				if err != nil || v.Count != want || !v.ResetAt.Equal(end) {
					t.Fatalf("hit %s: %+v, %v; want %d until %v", key, v, err, want, end)
				}
			}
			reset := func(key string) {
				t.Helper()
				if err := s.Reset(ctx, key); err != nil {
					t.Fatal(err)
				}
			}
			end := now.Add(window)
			switch id {
			case "increment/opens-window-count-1-ends":
				hit("a", now, 1, end)
			case "increment/counts-up-within-window-without":
				hit("a", now, 1, end)
				hit("a", now.Add(time.Second), 2, end)
				hit("a", now.Add(2*time.Second), 3, end)
			case "increment/opens-fresh-window-once-previous":
				hit("a", now, 1, end)
				hit("a", end, 1, end.Add(window))
			case "increment/counts-each-key-own":
				hit("a", now, 1, end)
				hit("a", now, 2, end)
				hit("b", now, 1, end)
			case "increment/gives-every-concurrent-hit-own":
				rows := concurrent(t, 12, func(int) (identity.RateBucket, error) { return s.Increment(ctx, "a", window, now) })
				counts := make([]int, len(rows))
				for i, row := range rows {
					if !row.ResetAt.Equal(end) {
						t.Fatal("window moved")
					}
					counts[i] = row.Count
				}
				slices.Sort(counts)
				for i, c := range counts {
					if c != i+1 {
						t.Fatal("lost concurrent hit", counts)
					}
				}
			case "reset/sends-key-back-fresh-window":
				hit("a", now, 1, end)
				reset("a")
				later := now.Add(time.Second)
				hit("a", later, 1, later.Add(window))
			case "reset/clears-only-key-given":
				hit("a", now, 1, end)
				hit("b", now, 1, end)
				reset("a")
				hit("b", now, 2, end)
				hit("a", now, 1, end)
			case "reset/no-op-key-no-counter":
				hit("b", now, 1, end)
				reset("missing")
				hit("b", now, 2, end)
				hit("missing", now, 1, end)
			}
		})
	}
}

type lockCase struct {
	t        *testing.T
	s        identity.LockoutStore
	ctx      context.Context
	now, end time.Time
}

func (f lockCase) set(user string, n int, end time.Time) {
	f.t.Helper()
	if err := f.s.Set(f.ctx, user, identity.LockoutRecord{Failures: n, LockedUntil: end}); err != nil {
		f.t.Fatal(err)
	}
}
func (f lockCase) want(user string, n int, end time.Time) {
	f.t.Helper()
	r, ok, err := f.s.Get(f.ctx, user, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	if n < 0 {
		if ok {
			f.t.Fatal("unexpected lockout record", r)
		}
		return
	}
	if !ok || r.Failures != n || !r.LockedUntil.Equal(end) {
		f.t.Fatalf("stored %s: %+v; want count %d until %v", user, r, n, end)
	}
}
func (f lockCase) inc(user string, n int, end time.Time) {
	f.t.Helper()
	r, err := f.s.Increment(f.ctx, user, f.now)
	if err != nil || r.Failures != n || !r.LockedUntil.Equal(end) {
		f.t.Fatalf("increment %s: %+v %v; want %d until %v", user, r, err, n, end)
	}
}
func (f lockCase) lock(count int, end, want time.Time) {
	f.t.Helper()
	got, err := f.s.Lock(f.ctx, "a", count, end, f.now)
	if err != nil || !got.Equal(want) {
		f.t.Fatalf("lock returned %v, %v; want %v", got, err, want)
	}
}
func (f lockCase) release() {
	f.t.Helper()
	if err := f.s.Release(f.ctx, "a", 3, f.now); err != nil {
		f.t.Fatal(err)
	}
}
func (f lockCase) clear() {
	f.t.Helper()
	if err := f.s.Clear(f.ctx, "a"); err != nil {
		f.t.Fatal(err)
	}
}

// Lockouts runs all shared lockout-store IDs. Make a fresh adapter with the
// supplied fixed clock so administrative writes use the fixture's timeline.
func Lockouts(t *testing.T, fresh func(*testing.T, func() time.Time) identity.LockoutStore) {
	t.Helper()
	run := func(id string, test func(lockCase)) {
		t.Run("[contract:lockout-store/"+id+"]", func(t *testing.T) {
			now := time.Unix(1700000000, 0)
			test(lockCase{t, fresh(t, func() time.Time { return now }), t.Context(), now, now.Add(time.Minute)})
		})
	}
	var unlocked time.Time
	run("get/returns-undefined-account-no-record", func(f lockCase) { f.want("a", -1, unlocked) })
	run("increment/records-first-failure", func(f lockCase) { f.inc("a", 1, unlocked); f.want("a", 1, unlocked) })
	run("increment/adds-failure-per-call", func(f lockCase) {
		for i := 1; i <= 3; i++ {
			f.inc("a", i, unlocked)
		}
	})
	run("increment/counts-each-account-own", func(f lockCase) { f.inc("a", 1, unlocked); f.inc("a", 2, unlocked); f.inc("b", 1, unlocked) })
	run("increment/keeps-active-lock-counting-failure", func(f lockCase) { f.set("a", 10, f.end); f.inc("a", 11, f.end) })
	run("increment/starts-fresh-count-once-lock", func(f lockCase) { f.set("a", 10, f.now); f.inc("a", 1, unlocked) })
	for _, tc := range []struct {
		id    string
		start int
	}{{"increment/gives-every-concurrent-failure-own", 0}, {"increment/gives-every-concurrent-attempt-against", 10}} {
		run(tc.id, func(f lockCase) {
			end := unlocked
			if tc.start > 0 {
				end = f.end
				f.set("a", tc.start, end)
			}
			rows := concurrent(f.t, 8, func(int) (identity.LockoutRecord, error) { return f.s.Increment(f.ctx, "a", f.now) })
			counts := make([]int, len(rows))
			for i, r := range rows {
				if !r.LockedUntil.Equal(end) {
					f.t.Fatal("changed lock on increment")
				}
				counts[i] = r.Failures
			}
			slices.Sort(counts)
			for i, n := range counts {
				if n != i+tc.start+1 {
					f.t.Fatal("lost concurrent attempt", counts)
				}
			}
			f.want("a", tc.start+8, end)
		})
	}
	run("set/persists-record-given", func(f lockCase) { f.set("a", 5, f.end); f.want("a", 5, f.end) })
	run("set/replaces-record-was-already-there", func(f lockCase) { f.set("a", 5, f.end); f.set("a", 2, unlocked); f.want("a", 2, unlocked) })
	for _, tc := range []struct {
		id    string
		count int
	}{{"lock/locks-account-count-stands-keeping", 3}, {"lock/locks-later-attempts-counted-past", 5}} {
		run(tc.id, func(f lockCase) {
			f.set("a", tc.count, unlocked)
			f.lock(3, f.end, f.end)
			f.want("a", tc.count, f.end)
		})
	}
	run("lock/leaves-active-locks-end-alone", func(f lockCase) { f.set("a", 4, f.end); f.lock(3, f.end.Add(time.Hour), f.end); f.want("a", 4, f.end) })
	run("lock/gives-concurrent-locks-end", func(f lockCase) {
		f.set("a", 6, unlocked)
		ends := concurrent(f.t, 6, func(i int) (time.Time, error) {
			return f.s.Lock(f.ctx, "a", 3, f.end.Add(time.Duration(i)*time.Second), f.now)
		})
		if ends[0].Before(f.end) || ends[0].After(f.end.Add(5*time.Second)) {
			f.t.Fatal("unexpected lock end")
		}
		for _, end := range ends {
			if !end.Equal(ends[0]) {
				f.t.Fatal("concurrent locks disagreed")
			}
		}
		f.want("a", 6, ends[0])
	})
	run("lock/replaces-lock-has-expired", func(f lockCase) { f.set("a", 4, f.now); f.lock(3, f.end, f.end); f.want("a", 4, f.end) })
	run("lock/refuses-once-account-was-cleared", func(f lockCase) {
		f.set("a", 3, unlocked)
		f.clear()
		f.lock(3, f.end, unlocked)
		f.want("a", -1, unlocked)
	})
	run("lock/refuses-once-fresh-count-started", func(f lockCase) {
		f.set("a", 3, unlocked)
		f.clear()
		f.inc("a", 1, unlocked)
		f.lock(3, f.end, unlocked)
		f.want("a", 1, unlocked)
	})
	run("lock/locks-only-account-given", func(f lockCase) {
		f.set("a", 3, unlocked)
		f.set("b", 1, unlocked)
		f.lock(3, f.end, f.end)
		f.want("b", 1, unlocked)
	})
	run("release/takes-back-counted-attempt", func(f lockCase) { f.set("a", 2, unlocked); f.release(); f.inc("a", 2, unlocked) })
	run("release/leaves-no-count-behind-last", func(f lockCase) { f.inc("a", 1, unlocked); f.release(); f.inc("a", 1, unlocked) })
	run("release/never-takes-count-below-zero", func(f lockCase) { f.release(); f.release(); f.inc("a", 1, unlocked) })
	run("release/drops-lock-once-count-falls", func(f lockCase) { f.set("a", 3, f.end); f.release(); f.want("a", 2, unlocked) })
	run("release/keeps-lock-count-still-reaches", func(f lockCase) { f.set("a", 4, f.end); f.release(); f.want("a", 3, f.end) })
	for _, tc := range []struct {
		id  string
		add int
	}{{"release/takes-back-exactly-attempt-per", 3}, {"release/takes-back-attempt-per-concurrent", 0}} {
		run(tc.id, func(f lockCase) {
			f.set("a", 5, unlocked)
			concurrent(f.t, 3+tc.add, func(i int) (identity.LockoutRecord, error) {
				if i >= 3 {
					return f.s.Increment(f.ctx, "a", f.now)
				}
				return identity.LockoutRecord{}, f.s.Release(f.ctx, "a", 100, f.now)
			})
			f.want("a", 2+tc.add, unlocked)
		})
	}
	run("release/leaves-record-whose-lock-has", func(f lockCase) { f.set("a", 3, f.now); f.release(); f.inc("a", 1, unlocked) })
	run("release/releases-only-account-given", func(f lockCase) {
		f.inc("a", 1, unlocked)
		f.inc("b", 1, unlocked)
		f.release()
		f.want("b", 1, unlocked)
	})
	run("clear/drops-accounts-failures-lock", func(f lockCase) { f.set("a", 3, f.end); f.clear(); f.want("a", -1, unlocked); f.inc("a", 1, unlocked) })
	run("clear/clears-only-account-given", func(f lockCase) {
		f.inc("a", 1, unlocked)
		f.inc("b", 1, unlocked)
		f.clear()
		f.want("a", -1, unlocked)
		f.want("b", 1, unlocked)
	})
	run("clear/no-op-account-no-record", func(f lockCase) { f.clear(); f.want("a", -1, unlocked) })
}
