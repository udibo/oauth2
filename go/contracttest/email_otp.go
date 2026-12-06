package contracttest

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type otpCase struct {
	t     *testing.T
	ctx   context.Context
	store identity.OTPStore
	now   time.Time
}

func (f otpCase) row(id string, offset time.Duration) identity.OTPRecord {
	return identity.OTPRecord{ID: id, Email: "mail@example.org", Purpose: "signin", CodeHash: "hash-" + id, CreatedAt: f.now.Add(offset), ExpiresAt: f.now.Add(time.Minute), MaxAttempts: 5}
}
func (f otpCase) save(v identity.OTPRecord) {
	f.t.Helper()
	if err := f.store.Create(f.ctx, v); err != nil {
		f.t.Fatal(err)
	}
}
func (f otpCase) want(key identity.OTPRecord, expected *identity.OTPRecord) {
	f.t.Helper()
	got, err := f.store.FindActive(f.ctx, key.Email, key.Purpose)
	if err != nil || (got == nil) != (expected == nil) || got != nil && *got != *expected {
		f.t.Fatalf("active record %+v, %v; want %+v", got, err, expected)
	}
}
func (f otpCase) claim(key string, want bool) {
	f.t.Helper()
	ok, err := f.store.Consume(f.ctx, key)
	if ok != want || err != nil {
		f.t.Fatal("OTP claim", key, ok, err)
	}
}
func (f otpCase) attempt(key string, want int) {
	f.t.Helper()
	n, err := f.store.RecordAttempt(f.ctx, key)
	if n != want || err != nil {
		f.t.Fatalf("attempt on %s: %d %v, want %d", key, n, err, want)
	}
}
func (f otpCase) invalidate(r identity.OTPRecord) {
	f.t.Helper()
	if err := f.store.Invalidate(f.ctx, r.Email, r.Purpose); err != nil {
		f.t.Fatal(err)
	}
}
func (f otpCase) discard(id string) {
	f.t.Helper()
	if err := f.store.InvalidateByID(f.ctx, id); err != nil {
		f.t.Fatal(err)
	}
}

// EmailCodes runs the multiple-active-record profile, including verification
// over an adapter where two overlapping sends both reach Create.
func EmailCodes(t *testing.T, fresh func(*testing.T) identity.OTPStore) {
	run := func(id string, test func(otpCase)) {
		t.Run("[contract:otp-store/"+id+"]", func(t *testing.T) { test(otpCase{t, t.Context(), fresh(t), time.Unix(1700000000, 0)}) })
	}
	run("create-findactive/returns-null-pair-has-no", func(f otpCase) { f.want(f.row("a", 0), nil) })
	run("create-findactive/round-trips-every-field-created", func(f otpCase) { r := f.row("a", 0); r.Attempts = 2; f.save(r); f.want(r, &r) })
	run("create-findactive/returns-most-recently-created-active", func(f otpCase) { a, b := f.row("a", 0), f.row("b", time.Second); f.save(a); f.save(b); f.want(a, &b) })
	run("create-findactive/returns-greatest-createdat-not-last", func(f otpCase) { a, b := f.row("a", 0), f.row("b", time.Second); f.save(b); f.save(a); f.want(a, &b) })
	run("create-findactive/returns-expired-record-rather-than", func(f otpCase) { r := f.row("a", 0); r.ExpiresAt = f.now.Add(-time.Minute); f.save(r); f.want(r, &r) })
	for _, mode := range []string{"create-findactive/scopes-lookups-email-purpose", "consume/leaves-other-emails-other-purposes", "invalidate/leaves-other-emails-other-purposes"} {
		run(mode, func(f otpCase) {
			a, b, c := f.row("a", 0), f.row("b", 0), f.row("c", 0)
			b.Email = "other@example.org"
			c.Purpose = "reset"
			f.save(a)
			f.save(b)
			f.save(c)
			f.want(a, &a)
			switch mode {
			case "consume/leaves-other-emails-other-purposes":
				f.claim(a.ID, true)
			case "invalidate/leaves-other-emails-other-purposes":
				f.invalidate(a)
			}
			f.want(b, &b)
			f.want(c, &c)
		})
	}
	run("consume/claims-active-code-exactly-n", func(f otpCase) {
		r := f.row("a", 0)
		f.save(r)
		wins := concurrent(f.t, 12, func(int) (bool, error) { return f.store.Consume(f.ctx, "a") })
		n := 0
		for _, won := range wins {
			if won {
				n++
			}
		}
		if n != 1 {
			f.t.Fatal("concurrent claims won", n)
		}
		f.want(r, nil)
	})
	run("consume/takes-record-out-active-set", func(f otpCase) {
		r := f.row("a", 0)
		f.save(r)
		f.claim("a", true)
		f.want(r, nil)
		f.claim("a", false)
	})
	run("consume/retires-every-older-active-code", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.claim("b", true)
		f.claim("a", false)
		f.want(a, nil)
	})
	run("consume/leaves-code-newer-than-claimed", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.claim("a", true)
		f.want(a, &b)
		f.claim("b", true)
	})
	run("consume/retires-nothing-claim-fails", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.discard("b")
		f.claim("b", false)
		f.want(a, &a)
	})
	run("consume/no-op-unknown-id", func(f otpCase) { r := f.row("a", 0); f.save(r); f.claim("missing", false); f.want(r, &r) })
	run("invalidatebyid/deactivates-only-named-record", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.discard("b")
		f.want(a, &a)
		f.claim("b", false)
	})
	run("invalidatebyid/leaves-newer-code-active", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.discard("a")
		f.want(b, &b)
	})
	run("invalidatebyid/no-op-unknown-id", func(f otpCase) { r := f.row("a", 0); f.save(r); f.discard("missing"); f.want(r, &r) })
	run("invalidate/deactivates-every-active-code-pair", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.invalidate(a)
		f.want(a, nil)
		f.claim("b", false)
		f.claim("a", false)
	})
	run("invalidate/no-op-pair-has-no", func(f otpCase) { a := f.row("a", 0); f.invalidate(a); f.want(a, nil) })
	run("recordattempt/returns-count-after-increment", func(f otpCase) {
		r := f.row("a", 0)
		f.save(r)
		for n := 1; n <= 3; n++ {
			f.attempt("a", n)
		}
	})
	run("recordattempt/returns-0-unknown-id", func(f otpCase) { f.attempt("unknown", 0) })
	run("recordattempt/counts-each-record-separately", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", 0)
		b.Email = "b@example.org"
		f.save(a)
		f.save(b)
		f.attempt("a", 1)
		f.attempt("a", 2)
		f.attempt("b", 1)
	})
	run("recordattempt/gives-every-concurrent-guess-own", func(f otpCase) {
		f.save(f.row("a", 0))
		counts := concurrent(f.t, 12, func(int) (int, error) { return f.store.RecordAttempt(f.ctx, "a") })
		slices.Sort(counts)
		for i, n := range counts {
			if i+1 != n {
				f.t.Fatal("duplicate or missed guess count", counts)
			}
		}
	})
	run("emailotpservice-over-store/leaves-no-older-code-redeemable", func(f otpCase) {
		// Hold the first insert after its invalidation. The second send then
		// completes before the first record is inserted.
		w := &overlapOTP{OTPStore: f.store, reached: make(chan struct{}), release: make(chan struct{})}
		s, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: w, Clock: func() time.Time { return f.now }})
		if err != nil {
			f.t.Fatal(err)
		}
		request := func() (string, error) {
			var code string
			_, err := s.Request(f.ctx, "mail@example.org", "signin", func(_ context.Context, c string, _ identity.IssuedOTP) error { code = c; return nil })
			return code, err
		}
		done := make(chan struct{})
		var older string
		var firstErr error
		go func() { defer close(done); older, firstErr = request() }()
		select {
		case <-w.reached:
		case <-done:
			f.t.Fatal("first send did not reach create", firstErr)
		}
		f.now = f.now.Add(time.Second)
		newer, err := request()
		close(w.release)
		<-done
		if err != nil || firstErr != nil {
			f.t.Fatal("send failed", err, firstErr)
		}
		for _, check := range []struct {
			code string
			want identity.OTPStatus
		}{{newer, identity.OTPSuccess}, {older, identity.OTPInvalid}} {
			got, err := s.Verify(f.ctx, "mail@example.org", "signin", check.code)
			if err != nil || got != check.want {
				f.t.Fatalf("verify: %v, %v; want %v", got, err, check.want)
			}
		}
	})
}

type overlapOTP struct {
	identity.OTPStore
	first            atomic.Bool
	reached, release chan struct{}
}

func (s *overlapOTP) Create(ctx context.Context, r identity.OTPRecord) error {
	if !s.first.Swap(true) {
		close(s.reached)
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.OTPStore.Create(ctx, r)
}

// SingleActiveEmailCodes exercises the replacement semantics of stores with
// one active code per (email, purpose), including overlapping sends.
func SingleActiveEmailCodes(t *testing.T, fresh func(*testing.T) identity.OTPStore) {
	run := func(id string, check func(otpCase)) {
		t.Run("[contract:otp-store/"+id+"]", func(t *testing.T) {
			check(otpCase{t, t.Context(), fresh(t), time.Unix(1700000000, 0)})
		})
	}
	run("create-findactive/replaces-pairs-active-code", func(f otpCase) {
		a, b, other := f.row("a", 0), f.row("b", time.Second), f.row("other", 0)
		other.Purpose = "reset"
		f.save(a)
		f.save(other)
		f.save(b)
		f.claim(a.ID, false)
		f.want(a, &b)
		f.want(other, &other)
	})
	run("create-findactive/store-keeping-code-per-pair", func(f otpCase) {
		a, b := f.row("a", time.Second), f.row("b", 0)
		f.save(a)
		f.save(b)
		f.want(a, &b)
		f.claim(a.ID, false)
	})
	run("consume/store-keeping-code-per-pair", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.claim(a.ID, false)
		f.claim(b.ID, true)
		f.want(a, nil)
	})
	run("invalidatebyid/store-keeping-code-per-pair", func(f otpCase) {
		a, b := f.row("a", 0), f.row("b", time.Second)
		f.save(a)
		f.save(b)
		f.discard(b.ID)
		f.want(a, nil)
		f.claim(a.ID, false)
		f.claim(b.ID, false)
	})
}
