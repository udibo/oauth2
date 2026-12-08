//go:build cgo

package oauth2_test

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/oauthcrypto"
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

func TestSQLiteSealedAuthRequests(t *testing.T) {
	key, err := oauthcrypto.DeriveSealKey([]byte("0123456789abcdef0123456789abcdef"), "auth requests")
	if err != nil {
		t.Fatal(err)
	}
	other, err := oauthcrypto.DeriveSealKey([]byte("0123456789abcdef0123456789abcdef"), "other")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sealed.db")
	sealed := func(t *testing.T, clock oauth2.Clock, k *oauthcrypto.SealKey) *oauth2.SQLiteAuthRequestStorage {
		s, closeDB := openRequestDB(t, path, clock)
		t.Cleanup(closeDB)
		v, err := s.Sealed(k)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	contracttest.AuthRequests(t, func(t *testing.T, clock oauth2.Clock) oauth2.AuthRequestStorage {
		s, closeDB := openRequestDB(t, filepath.Join(t.TempDir(), "auth.db"), clock)
		t.Cleanup(closeDB)
		v, err := s.Sealed(key)
		if err != nil {
			t.Fatal(err)
		}
		return v
	})
	now := time.Unix(1500, 0)
	clock := func() time.Time { return now }
	s := sealed(t, clock, key)
	verifier, replaces := oauth2.MustSecret("verifier-value-that-stays-private"), oauth2.MustSecret("session-id-that-stays-private")
	if err := s.Set(t.Context(), "state", oauth2.AuthRequestRecord{CodeVerifier: verifier, ReplacesSession: replaces, ReturnTo: "/dashboard", CreatedAt: now.UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var raw string
	if err := db.QueryRow(`SELECT CAST(record AS TEXT) FROM udibo_oauth2_auth_requests WHERE state='state'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "verifier-value") || strings.Contains(raw, "session-id") {
		t.Fatal("secrets stored in the clear", raw)
	}
	if strings.Contains(raw, "dashboard") {
		t.Fatal("the return path is stored in the clear", raw)
	}
	// Editing the readable expiry cannot extend the sealed record.
	if _, err := db.Exec(`UPDATE udibo_oauth2_auth_requests SET record=json_set(CAST(record AS TEXT),'$.expiresAt',9999999999999,'$.returnTo','/evil') WHERE state='state'`); err != nil {
		t.Fatal(err)
	}
	later := sealed(t, func() time.Time { return now.Add(11 * time.Minute) }, key)
	if r, err := later.Get(t.Context(), "state"); r != nil || err != nil {
		t.Fatal("an edited expiry kept the record alive", r, err)
	}
	if r, err := s.Get(t.Context(), "state"); err != nil || r == nil || r.ReturnTo != "/dashboard" {
		t.Fatal("an edited readable field reached the record", r, err)
	}
	if _, err := db.Exec(`INSERT INTO udibo_oauth2_auth_requests(namespace,owner,state,created,record) SELECT namespace,owner,'moved',created,record FROM udibo_oauth2_auth_requests WHERE state='state'`); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Get(t.Context(), "moved"); r != nil || err == nil {
		t.Fatal("a row moved to another state opened", r, err)
	}
	if r, err := sealed(t, clock, other).Get(t.Context(), "state"); r != nil || err == nil {
		t.Fatal("opened with another key", r, err)
	}
	r, err := s.Take(t.Context(), "state")
	if err != nil || r == nil || !r.CodeVerifier.Equal(verifier) || !r.ReplacesSession.Equal(replaces) {
		t.Fatal(r, err)
	}
	if _, err := s.Sealed(nil); err == nil {
		t.Fatal("accepted a nil key")
	}
}
