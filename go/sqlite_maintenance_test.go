//go:build cgo

package oauth2_test

import (
	"bytes"
	"database/sql"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go"
)

func TestSQLiteRequestMaintenance(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(100, 0)
	store, closeDB := openRequestDB(t, t.TempDir()+"/requests", func() time.Time { return now })
	defer closeDB()
	alice, err := store.ForUser("alice")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := store.ForUser("bob")
	if err != nil {
		t.Fatal(err)
	}
	expiry := now.Add(time.Minute).UnixMilli()
	r := oauth2.AuthRequestRecord{CreatedAt: now.UnixMilli(), ExpiresAt: &expiry, CodeVerifier: oauth2.MustSecret("proof")}
	if err := alice.Set(ctx, "old", r); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateExpiry(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := alice.Get(ctx, "old"); err != nil || got == nil {
		t.Fatal(got, err)
	}
	if n, err := store.BackfillExpiry(ctx, 1); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := store.BackfillExpiry(ctx, 1); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if err := bob.Set(ctx, "new", r); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if n, err := alice.PruneExpired(ctx, 4); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := store.PruneExpired(ctx, 4); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestSQLiteCredentialMaintenance(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	now := time.Unix(100, 0)
	s, err := oauth2.NewSQLiteClientCredentialStore(ctx, db, oauth2.SQLiteCredentialOptions{Namespace: "app", Secret: bytes.Repeat([]byte{42}, 32), Clock: func() time.Time { return now }, LeaseLifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	acquire := func(k string) oauth2.ClientCredentialLease {
		l, err := s.Acquire(ctx, oauth2.ClientCredentialKey{SessionID: k})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	expiry := now.Add(time.Minute)
	token := oauth2.ClientToken{AccessToken: oauth2.MustSecret("access"), ExpiresAt: &expiry}
	old := acquire("old")
	if err := old.Replace(ctx, &token); err != nil {
		t.Fatal(err)
	}
	old.Release()
	if err := s.MigrateExpiry(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateExpiry(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := s.BackfillExpiry(ctx, 1); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	held := acquire("held")
	if err := held.Replace(ctx, &token); err != nil {
		t.Fatal(err)
	}
	refresh := acquire("refresh")
	token.RefreshToken = oauth2.MustSecret("refresh")
	if err := refresh.Replace(ctx, &token); err != nil {
		t.Fatal(err)
	}
	refresh.Release()
	now = now.Add(2 * time.Minute)
	if n, err := s.PruneExpired(ctx, 4); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	held.Release()
	if n, err := s.PruneExpired(ctx, 4); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := s.PruneExpired(ctx, 4); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestSQLiteMaintenanceOldWriters(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	requests, err := oauth2.NewSQLiteAuthRequestStorage(ctx, db, clock, "app")
	if err != nil {
		t.Fatal(err)
	}
	if err = requests.MigrateExpiry(ctx); err != nil {
		t.Fatal(err)
	}
	expires := now.Add(time.Minute).UnixMilli()
	r := oauth2.AuthRequestRecord{CreatedAt: now.UnixMilli(), ExpiresAt: &expires, CodeVerifier: oauth2.MustSecret("proof")}
	if err = requests.Set(ctx, "state", r); err != nil {
		t.Fatal(err)
	}
	expires = now.Add(time.Hour).UnixMilli()
	if err = requests.Set(ctx, "state", r); err != nil {
		t.Fatal(err)
	}
	store, err := oauth2.NewSQLiteClientCredentialStore(ctx, db, oauth2.SQLiteCredentialOptions{Namespace: "app", Secret: bytes.Repeat([]byte{42}, 32), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.MigrateExpiry(ctx); err != nil {
		t.Fatal(err)
	}
	key := oauth2.ClientCredentialKey{SessionID: "user"}
	lease, err := store.Acquire(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	until := now.Add(time.Minute)
	token := oauth2.ClientToken{AccessToken: oauth2.MustSecret("access"), ExpiresAt: &until, RefreshToken: oauth2.MustSecret("refresh")}
	if err = lease.Replace(ctx, &token); err != nil {
		t.Fatal(err)
	}
	var sealed string
	if err = db.QueryRow("SELECT credential FROM udibo_oauth2_client_credentials").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	token.RefreshToken = oauth2.Secret{}
	if err = lease.Replace(ctx, &token); err != nil {
		t.Fatal(err)
	}
	lease.Release()
	if _, err = db.Exec("UPDATE udibo_oauth2_client_credentials SET credential=?", sealed); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if n, err := requests.PruneExpired(ctx, 1); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if n, err := store.PruneExpired(ctx, 1); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if n, err := store.BackfillExpiry(ctx, 1); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := store.PruneExpired(ctx, 1); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
