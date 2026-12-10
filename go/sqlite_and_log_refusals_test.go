package oauth2_test

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func openSQLite(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSQLiteStoresRefuseBadConfigurationAndClosedDatabases(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	secret := bytes.Repeat([]byte{7}, 32)
	db := openSQLite(t)
	ctx := t.Context()
	for name, err := range map[string]error{
		"requests without db":        second(oauth2.NewSQLiteAuthRequestStorage(ctx, nil, clock, "n")),
		"requests without namespace": second(oauth2.NewSQLiteAuthRequestStorage(ctx, db, clock, "")),
		"credentials without secret": second(oauth2.NewSQLiteClientCredentialStore(ctx, db, oauth2.SQLiteCredentialOptions{Namespace: "n", Clock: clock})),
		"negative lease":             second(oauth2.NewSQLiteClientCredentialStore(ctx, db, oauth2.SQLiteCredentialOptions{Namespace: "n", Secret: secret, Clock: clock, LeaseLifetime: -1})),
		"sub-millisecond lease":      second(oauth2.NewSQLiteClientCredentialStore(ctx, db, oauth2.SQLiteCredentialOptions{Namespace: "n", Secret: secret, Clock: clock, LeaseLifetime: time.Microsecond})),
	} {
		if err == nil {
			t.Error(name, "accepted")
		}
	}
	requests, err := oauth2.NewSQLiteAuthRequestStorage(ctx, db, clock, "n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := requests.ForUser(""); err == nil {
		t.Error("empty owner accepted")
	}
	record := oauth2.AuthRequestRecord{CodeVerifier: oauth2.MustSecret(oauth2.NewVerifier()), Binding: "b", CreatedAt: clock().UnixMilli()}
	if err := requests.Set(ctx, "", record); err == nil {
		t.Error("empty key accepted")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO udibo_oauth2_auth_requests(namespace,owner,state,created,record) VALUES('n','','broken',?,?)`, clock().UnixMilli(), []byte("{")); err != nil {
		t.Fatal(err)
	}
	if _, err := requests.Take(ctx, "broken"); err == nil {
		t.Error("corrupt record returned")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO udibo_oauth2_auth_requests(namespace,owner,state,created,record) VALUES('n','','placeholder',?,?)`, clock().UnixMilli(), []byte(`{"codeVerifier":"`+oauth2.SecretPlaceholder+`","createdAt":1000000}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := requests.Take(ctx, "placeholder"); err == nil {
		t.Error("placeholder verifier restored")
	}
	credentials, err := oauth2.NewSQLiteClientCredentialStore(ctx, db, oauth2.SQLiteCredentialOptions{Namespace: "n", Secret: secret, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := requests.Set(ctx, "k", record); err == nil {
		t.Error("set on a closed database")
	}
	if _, err := requests.Take(ctx, "k"); err == nil {
		t.Error("take on a closed database")
	}
	if _, err := credentials.Acquire(ctx, oauth2.ClientCredentialKey{SessionID: "s"}); err == nil {
		t.Error("lease on a closed database")
	}
	if _, err := oauth2.NewSQLiteAuthRequestStorage(ctx, db, clock, "n"); err == nil {
		t.Error("schema on a closed database")
	}
}

func second[T any](_ T, err error) error { return err }

func TestRedactedRequestTargetKeepsOnlyParameterNames(t *testing.T) {
	for raw, want := range map[string]string{
		"":                                "/",
		"mailto:a@example.com":            "/",
		"https://h.example?code=1&&x=%zz": "/?code=[redacted]&x=[redacted]",
		"https://h.example/p?%zz=1":       "/p?%5Binvalid%5D=[redacted]",
	} {
		u, _ := url.Parse(raw)
		if got := oauth2.RedactedRequestTarget(u); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
	}
	if got := oauth2.RedactedRequestTarget(nil); got != "/" {
		t.Error("nil URL", got)
	}
}

func TestRequestLoggerRecordsTheFinalStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"implicit 200":  {func(http.ResponseWriter, *http.Request) {}, "status=200"},
		"write":         {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }, "status=200"},
		"read from":     {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.Copy(w, strings.NewReader("x")) }, "status=200"},
		"flush":         {func(w http.ResponseWriter, _ *http.Request) { w.(http.Flusher).Flush() }, "status=200"},
		"flush error":   {func(w http.ResponseWriter, _ *http.Request) { _ = http.NewResponseController(w).Flush() }, "status=200"},
		"informational": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(103); w.WriteHeader(204) }, "status=204"},
		"panicking":     {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "status=500"},
	} {
		var out bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&out, nil))
		h := oauth2.RequestLogger(logger, time.Now, tc.h)
		func() {
			defer func() { _ = recover() }()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x?secret=1", nil))
		}()
		if !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "secret=1") {
			t.Error(name, out.String())
		}
	}
	var out bytes.Buffer
	quiet := slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelWarn}))
	oauth2.RequestLogger(quiet, time.Now, http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if out.Len() != 0 {
		t.Error("logged below the handler level", out.String())
	}
	defer func() {
		if recover() == nil {
			t.Fatal("nil handler accepted")
		}
	}()
	oauth2.RequestLogger(quiet, time.Now, nil)
	_ = context.Background
}
