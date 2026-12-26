//go:build cgo

package oauth2_test

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

// Reopen the released schema and rows before the current constructors run.
// Recreating the rows with today's encoders would hide wire format changes.
func TestSQLiteUpgradeFromV0221(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "upgrade.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fixture, err := os.ReadFile("testdata/sqlite-v0.22.1.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, string(fixture)); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.UnixMilli(1800000000000) }
	secret := []byte("upgrade-fake-test-only-secret-string-00000")
	pending, err := oauth2.NewSQLiteAuthRequestStorage(ctx, db, now, "test")
	if err != nil {
		t.Fatal(err)
	}
	key, err := oauthcrypto.DeriveSealKey(secret, "auth requests")
	if err != nil {
		t.Fatal(err)
	}
	pending, err = pending.Sealed(key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := pending.Take(ctx, "s")
	if err != nil || request == nil || !request.CodeVerifier.EqualString("verifier") || request.ReturnTo != "/home" {
		t.Fatalf("could not resume the saved sign-in: %v", err)
	}
	credentials, err := oauth2.NewSQLiteClientCredentialStore(ctx, db, oauth2.SQLiteCredentialOptions{Namespace: "test", Secret: secret, Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := credentials.Acquire(ctx, oauth2.ClientCredentialKey{SessionID: "one"})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	token, err := lease.Load(ctx)
	if err != nil || token == nil || !token.RefreshToken.EqualString("refresh") || !token.AccessToken.EqualString("access") {
		t.Fatalf("could not restore the saved client credentials: %v", err)
	}
}
