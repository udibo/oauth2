package contracttest

import (
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// AuthRequests verifies atomic take and scoped clear on a multi-user store.
// A factory returns a clean store using the supplied clock.
func AuthRequests(t *testing.T, fresh func(*testing.T, oauth2.Clock) oauth2.AuthRequestStorage) {
	t.Run("[contract:auth-request-storage/take-not-implemented-two-callbacks]", func(t *testing.T) { t.Skip("this fixture requires atomic take") })
	at := time.UnixMilli(1800000000000)
	row := oauth2.AuthRequestRecord{CodeVerifier: oauth2.MustSecret("verifier"), ReturnTo: "/me", Scope: "openid profile", MaxAge: oauth2.MaxAgeSeconds(300), ScopeForwarded: true, ScopeForwardedSet: true, ReplacesSession: oauth2.MustSecret("previous"), CreatedAt: at, Binding: "pinned", Issuer: "https://issuer.test", RequireIssuer: new(true)}
	run := func(id string, test func(*testing.T, oauth2.AuthRequestStorage)) {
		t.Run("[contract:auth-request-storage/"+id+"]", func(t *testing.T) { test(t, fresh(t, func() time.Time { return at })) })
	}
	set := func(t *testing.T, s oauth2.AuthRequestStorage, key string, r oauth2.AuthRequestRecord) {
		t.Helper()
		if err := s.Set(t.Context(), key, r); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(t *testing.T, v, want *oauth2.AuthRequestRecord, err error) {
		t.Helper()
		if err != nil || !samePendingRecord(v, want) {
			t.Fatal("authorization record differs", err)
		}
	}
	get := func(t *testing.T, s oauth2.AuthRequestStorage, key string, want *oauth2.AuthRequestRecord) {
		t.Helper()
		v, err := s.Get(t.Context(), key)
		expect(t, v, want, err)
	}
	take := func(t *testing.T, s oauth2.AuthRequestStorage, key string, want *oauth2.AuthRequestRecord) {
		t.Helper()
		v, err := s.Take(t.Context(), key)
		expect(t, v, want, err)
	}
	second := row
	second.CodeVerifier = oauth2.MustSecret("second-verifier")
	run("set-get-delete/returns-null-unknown-state", func(t *testing.T, s oauth2.AuthRequestStorage) { get(t, s, "absent", nil) })
	run("set-get-delete/round-trips-every-field-stored", func(t *testing.T, s oauth2.AuthRequestStorage) { set(t, s, "a", row); get(t, s, "a", &row) })
	run("set-get-delete/returns-recorded-maxage-null-null", func(t *testing.T, s oauth2.AuthRequestStorage) {
		r := row
		r.MaxAge = oauth2.NoMaxAgeRequested()
		r.ScopeForwarded = false
		set(t, s, "a", r)
		get(t, s, "a", &r)
	})
	run("set-get-delete/keeps-records-under-different-states", func(t *testing.T, s oauth2.AuthRequestStorage) {
		set(t, s, "a", row)
		set(t, s, "b", second)
		get(t, s, "a", &row)
		get(t, s, "b", &second)
	})
	run("set-get-delete/deletes-record-leaves-others", func(t *testing.T, s oauth2.AuthRequestStorage) {
		set(t, s, "a", row)
		set(t, s, "b", second)
		if err := s.Delete(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		get(t, s, "a", nil)
		get(t, s, "b", &second)
	})
	run("set-get-delete/leaves-every-progress-record-place", func(t *testing.T, s oauth2.AuthRequestStorage) {
		set(t, s, "a", row)
		set(t, s, "b", second)
		if err := s.Clear(t.Context()); err != nil {
			t.Fatal(err)
		}
		get(t, s, "b", &second)
		take(t, s, "a", &row)
	})
	run("set-get-delete/removes-record-past-any-lifetime", func(t *testing.T, s oauth2.AuthRequestStorage) {
		old := row
		old.CreatedAt = time.UnixMilli(0)
		set(t, s, "a", old)
		if err := s.Clear(t.Context()); err != nil {
			t.Fatal(err)
		}
		get(t, s, "a", nil)
	})
	run("take/implemented", func(t *testing.T, s oauth2.AuthRequestStorage) { take(t, s, "absent", nil) })
	run("take/returns-record-removes", func(t *testing.T, s oauth2.AuthRequestStorage) {
		set(t, s, "a", row)
		take(t, s, "a", &row)
		get(t, s, "a", nil)
		take(t, s, "a", nil)
	})
	run("take/returns-null-unknown-state", func(t *testing.T, s oauth2.AuthRequestStorage) { take(t, s, "absent", nil) })
	run("take/hands-record-exactly-n-concurrent", func(t *testing.T, s oauth2.AuthRequestStorage) {
		set(t, s, "a", row)
		var wg sync.WaitGroup
		start := make(chan struct{})
		results := make(chan *oauth2.AuthRequestRecord, 16)
		for range cap(results) {
			wg.Go(func() {
				<-start
				v, err := s.Take(t.Context(), "a")
				if err != nil {
					t.Error(err)
				}
				results <- v
			})
		}
		close(start)
		wg.Wait()
		close(results)
		wins := 0
		for v := range results {
			if v != nil {
				expect(t, v, &row, nil)
				wins++
			}
		}
		if wins != 1 {
			t.Fatalf("expected one claim, got %d", wins)
		}
		get(t, s, "a", nil)
	})
	run("take/hands-each-record-own-taker", func(t *testing.T, s oauth2.AuthRequestStorage) {
		set(t, s, "a", row)
		set(t, s, "b", second)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for key, want := range map[string]*oauth2.AuthRequestRecord{"a": &row, "b": &second} {
			wg.Go(func() {
				<-start
				v, err := s.Take(t.Context(), key)
				if err != nil || !samePendingRecord(v, want) {
					t.Error("incorrect claim", err)
				}
			})
		}
		close(start)
		wg.Wait()
	})
}

// IndependentAuthRequests verifies storage on separate connections to the
// same backing store. Each call to open must return a new handle and its
// close function. Use an isolated database per test run.
func IndependentAuthRequests(t *testing.T, open func(*testing.T, oauth2.Clock) (oauth2.AuthRequestStorage, func())) {
	t.Run("[contract:auth-request-storage/independent-handles-not-covered]", func(t *testing.T) { t.Skip("this fixture tests independent handles") })
	now := func() time.Time { return time.UnixMilli(1800000000000) }
	row := oauth2.AuthRequestRecord{CodeVerifier: oauth2.MustSecret("shared verifier"), CreatedAt: now(), MaxAge: oauth2.NoMaxAgeRequested(), RequireIssuer: new(true)}
	const prefix = "[contract:auth-request-storage/independent-handles/"
	write := func(t *testing.T, key string) {
		t.Helper()
		s, closeHandle := open(t, now)
		defer closeHandle()
		if err := s.Set(t.Context(), key, row); err != nil {
			t.Fatal(err)
		}
	}
	t.Run(prefix+"keeps-record-after-writer-closes]", func(t *testing.T) {
		write(t, "restart")
		s, closeHandle := open(t, now)
		defer closeHandle()
		got, err := s.Get(t.Context(), "restart")
		if err != nil || !samePendingRecord(got, &row) {
			t.Fatal("record did not survive close", err)
		}
		got, err = s.Take(t.Context(), "restart")
		if err != nil || !samePendingRecord(got, &row) {
			t.Fatal("persisted record not claimable", err)
		}
	})
	t.Run(prefix+"hands-record-exactly-n-handles]", func(t *testing.T) {
		write(t, "parallel")
		var stores []oauth2.AuthRequestStorage
		for range 16 {
			s, closeHandle := open(t, now)
			t.Cleanup(closeHandle)
			stores = append(stores, s)
		}
		start := make(chan struct{})
		results := make(chan *oauth2.AuthRequestRecord, len(stores))
		var wg sync.WaitGroup
		for _, s := range stores {
			wg.Go(func() {
				<-start
				got, err := s.Take(t.Context(), "parallel")
				if err != nil {
					t.Error(err)
				}
				results <- got
			})
		}
		close(start)
		wg.Wait()
		close(results)
		count := 0
		for got := range results {
			if got != nil {
				count++
				if !samePendingRecord(got, &row) {
					t.Fatal("claimed wrong record")
				}
			}
		}
		if count != 1 {
			t.Fatalf("%d independent callers claimed the request", count)
		}
		for _, s := range stores {
			v, err := s.Get(t.Context(), "parallel")
			if err != nil || v != nil {
				t.Fatal("claimed request still visible", err)
			}
		}
	})
}

// PrivateAuthRequests checks the whole-store clear contract for a single user.
func PrivateAuthRequests(t *testing.T, fresh func(*testing.T, oauth2.Clock) oauth2.AuthRequestStorage) {
	t.Run("[contract:auth-request-storage/set-get-delete/clears-every-record]", func(t *testing.T) {
		now := func() time.Time { return time.UnixMilli(1800000000000) }
		s := fresh(t, now)
		for _, key := range []string{"a", "b"} {
			if err := s.Set(t.Context(), key, oauth2.AuthRequestRecord{CodeVerifier: oauth2.MustSecret(key), CreatedAt: now()}); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Clear(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"a", "b"} {
			v, err := s.Get(t.Context(), key)
			if err != nil || v != nil {
				t.Fatal("clear left a live record", err)
			}
		}
	})
}

func samePendingRecord(a, b *oauth2.AuthRequestRecord) bool {
	if a == nil || b == nil {
		return a == b
	}
	return reflect.DeepEqual(a.Stored(), b.Stored())
}
