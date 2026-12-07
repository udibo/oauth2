//go:build cgo

package oauth2_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go"
)

func TestSQLiteStoredSessionRotation(t *testing.T) {
	ctx := t.Context()
	var hits atomic.Int32
	c, mux := sessionClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n > 1 && r.FormValue("refresh_token") != fmt.Sprintf("refresh-secret-%d", n-1) {
			t.Error("replayed parent")
			w.WriteHeader(400)
			return
		}
		if n == 4 {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("access-secret-%d", n), "refresh_token": fmt.Sprintf("refresh-secret-%d", n), "token_type": "Bearer", "scope": "read", "expires_in": 60})
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	path := filepath.Join(t.TempDir(), "sessions.db")
	var db *sql.DB
	open := func() *oauth2.SQLiteClientCredentialStore {
		t.Helper()
		conn, err := sql.Open("sqlite3", path+"?_busy_timeout=3000")
		if err != nil {
			t.Fatal(err)
		}
		db = conn
		t.Cleanup(func() { conn.Close() })
		store, err := oauth2.NewSQLiteClientCredentialStore(ctx, conn, oauth2.SQLiteCredentialOptions{Namespace: "test", Secret: bytes.Repeat([]byte{42}, 32), Clock: func() time.Time { return time.Unix(1000, 0) }})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	a, err := c.OpenSession(ctx, open(), "browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Callback(ctx, sessionCallback(t, a)); err != nil {
		t.Fatal(err)
	}
	b, err := c.OpenSession(ctx, open(), "browser")
	if err != nil || b.Token().RefreshToken.Expose() != "refresh-secret-1" {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, s := range []*oauth2.ClientSession{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Refresh(ctx, oauth2.Scope{}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	v, err := b.ReadToken(ctx)
	if err != nil || v.RefreshToken.Expose() != "refresh-secret-3" || !v.Scope.Has("read") {
		t.Fatal(v, err)
	}
	var wire string
	if err := db.QueryRow("SELECT credential FROM udibo_oauth2_client_credentials").Scan(&wire); err != nil || strings.Contains(wire, "secret") {
		t.Fatal("unencrypted or missing row", err)
	}
	if _, err := a.Refresh(ctx, oauth2.Scope{}); err == nil {
		t.Fatal("missing ambiguous failure")
	}
	v, err = b.ReadToken(ctx)
	if err != nil || v.RefreshToken.Expose() != "" || v.AccessToken.Expose() != "access-secret-3" {
		t.Fatal(v, err)
	}
	if _, err = b.Refresh(ctx, oauth2.Scope{}); err == nil || hits.Load() != 4 {
		t.Fatal("retried uncertain parent")
	}
	if err := a.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err = b.ReadToken(ctx); err != nil || v != nil {
		t.Fatal(v, err)
	}
}
func TestCredentialLeaseFencing(t *testing.T) {
	now := time.Unix(100, 0)
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "lease.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := oauth2.NewSQLiteClientCredentialStore(t.Context(), db, oauth2.SQLiteCredentialOptions{Namespace: "test", Secret: bytes.Repeat([]byte{1}, 32), Clock: func() time.Time { return now }, LeaseLifetime: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []oauth2.ClientCredentialStore{store, new(oauth2.MemoryClientCredentialStore)} {
		k := oauth2.ClientCredentialKey{SessionID: "one"}
		owner, err := s.Acquire(t.Context(), k)
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.Replace(t.Context(), &oauth2.ClientToken{AccessToken: oauth2.MustSecret("one")}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err = s.Acquire(ctx, k); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if s == store {
			now = now.Add(time.Second)
		} else {
			owner.Release()
		}
		next, err := s.Acquire(t.Context(), k)
		if err != nil {
			t.Fatal(err)
		}
		if err = owner.Replace(t.Context(), nil); err == nil {
			t.Fatal("stale owner changed credential")
		}
		owner.Release()
		v, err := next.Load(t.Context())
		if err != nil || v == nil || v.AccessToken.Expose() != "one" {
			t.Fatal(v, err)
		}
		next.Release()
	}
}
