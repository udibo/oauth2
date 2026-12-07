//go:build cgo

package oauth2_test

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
)

func openRequestDB(t *testing.T, path string, clock oauth2.Clock) (*oauth2.SQLiteAuthRequestStorage, func()) {
	t.Helper()
	db, err := sql.Open("sqlite3", path+"?_busy_timeout=10000")
	if err != nil {
		t.Fatal(err)
	}
	closeDB := func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}
	s, err := oauth2.NewSQLiteAuthRequestStorage(t.Context(), db, clock, "test")
	if err != nil {
		closeDB()
		t.Fatal(err)
	}
	return s, closeDB
}
func TestSQLiteAuthRequestContracts(t *testing.T) {
	fresh := func(t *testing.T, clock oauth2.Clock) *oauth2.SQLiteAuthRequestStorage {
		s, closeDB := openRequestDB(t, filepath.Join(t.TempDir(), "auth.db"), clock)
		t.Cleanup(closeDB)
		return s
	}
	contracttest.AuthRequests(t, func(t *testing.T, clock oauth2.Clock) oauth2.AuthRequestStorage { return fresh(t, clock) })
	path := filepath.Join(t.TempDir(), "shared.db")
	contracttest.IndependentAuthRequests(t, func(t *testing.T, clock oauth2.Clock) (oauth2.AuthRequestStorage, func()) {
		return openRequestDB(t, path, clock)
	})
	contracttest.PrivateAuthRequests(t, func(t *testing.T, clock oauth2.Clock) oauth2.AuthRequestStorage {
		s, err := fresh(t, clock).ForUser("user")
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}
func TestSQLiteClearIsolatesOwners(t *testing.T) {
	now := time.Unix(1500, 0)
	shared, closeDB := openRequestDB(t, filepath.Join(t.TempDir(), "auth.db"), func() time.Time { return now })
	defer closeDB()
	a, err := shared.ForUser("a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := shared.ForUser("b")
	if err != nil {
		t.Fatal(err)
	}
	stores := []oauth2.AuthRequestStorage{a, b, shared}
	for _, s := range stores {
		if err := s.Set(t.Context(), "same", oauth2.AuthRequestRecord{CreatedAt: now.UnixMilli(), CodeVerifier: oauth2.MustSecret("pkce")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i, s := range stores {
		r, err := s.Get(t.Context(), "same")
		if err != nil || (r == nil) != (i == 0) {
			t.Fatal("clear crossed owner boundary", i, err)
		}
	}
	now = now.Add(10 * time.Minute)
	for _, s := range stores {
		r, err := s.Take(t.Context(), "same")
		if err != nil || r != nil {
			t.Fatal("accepted at expiry", err)
		}
	}
}

func TestSQLitePendingLifetimeAcrossReopen(t *testing.T) {
	now := time.Unix(1500, 0)
	clock := func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "pending.db")
	s, closeDB := openRequestDB(t, path, clock)
	expiry := now.Add(20 * time.Minute).UnixMilli()
	record := oauth2.AuthRequestRecord{CreatedAt: now.UnixMilli(), ExpiresAt: &expiry, CodeVerifier: oauth2.MustSecret("pkce")}
	if err := s.Set(t.Context(), "pending", record); err != nil {
		t.Fatal(err)
	}
	closeDB()
	s, closeDB = openRequestDB(t, path, clock)
	defer closeDB()
	now = now.Add(15 * time.Minute)
	if err := s.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Get(t.Context(), "pending"); err != nil || r == nil {
		t.Fatal("cleared live pending request", err)
	}
	now = time.UnixMilli(expiry)
	if r, err := s.Take(t.Context(), "pending"); err != nil || r != nil {
		t.Fatal("accepted expired request", err)
	}
}
