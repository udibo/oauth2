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
	at := time.UnixMilli(1800000000000)
	row := oauth2.AuthRequestRecord{CodeVerifier: "verifier", ReturnTo: "/me", Scope: "openid profile", MaxAge: oauth2.MaxAgeSeconds(300), ScopeForwarded: true, ScopeForwardedSet: true, ReplacesSession: "previous", CreatedAt: at.UnixMilli(), Binding: "pinned", Issuer: "https://issuer.test", RequireIssuer: new(true)}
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
		if err != nil || !reflect.DeepEqual(v, want) {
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
	second.CodeVerifier = "second-verifier"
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
		old.CreatedAt = 0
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
				if err != nil || !reflect.DeepEqual(v, want) {
					t.Error("incorrect claim", err)
				}
			})
		}
		close(start)
		wg.Wait()
	})
}
