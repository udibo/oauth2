//go:build cgo

package contracttest_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/identity"
)

type profile struct{ login, email string }
type account struct{ id, email string }

func (a account) UserID() string { return a.id }

type accounts struct{ db *sql.DB }

func (s accounts) Create(ctx context.Context, p profile, v identity.PasswordCredential) (account, error) {
	c, err := json.Marshal(v)
	if err != nil {
		return account{}, err
	}
	var a account
	err = s.db.QueryRowContext(ctx, "INSERT INTO users(login,email,credential) VALUES(?,?,?) RETURNING id,email", p.login, p.email, string(c)).Scan(&a.id, &a.email)
	return a, err
}
func (s accounts) find(ctx context.Context, query, key string) (account, bool, error) {
	var a account
	err := s.db.QueryRowContext(ctx, query, key).Scan(&a.id, &a.email)
	if errors.Is(err, sql.ErrNoRows) {
		return account{}, false, nil
	}
	return a, err == nil, err
}
func (s accounts) FindByIdentifier(ctx context.Context, k string) (account, bool, error) {
	return s.find(ctx, "SELECT id,email FROM users WHERE login=?", k)
}
func (s accounts) FindByEmail(ctx context.Context, k string) (account, bool, error) {
	return s.find(ctx, "SELECT id,email FROM users WHERE email=?", k)
}
func (s accounts) EmailOf(ctx context.Context, a account) (string, error) {
	var email string
	err := s.db.QueryRowContext(ctx, "SELECT email FROM users WHERE id=?", a.id).Scan(&email)
	return email, err
}
func (s accounts) GetCredential(ctx context.Context, id string) (*identity.PasswordCredential, error) {
	var encoded *string
	err := s.db.QueryRowContext(ctx, "SELECT credential FROM users WHERE id=?", id).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil || encoded == nil {
		return nil, err
	}
	var v identity.PasswordCredential
	err = json.Unmarshal([]byte(*encoded), &v)
	return &v, err
}
func (s accounts) SetCredential(ctx context.Context, id string, v identity.PasswordCredential) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE users SET credential=? WHERE id=?", string(b), id)
	return err
}
func (s accounts) ReplaceCredential(ctx context.Context, id string, expected *identity.PasswordCredential, next identity.PasswordCredential, legacy *string) (bool, error) {
	var previous *string
	if expected != nil {
		b, err := json.Marshal(expected)
		if err != nil {
			return false, err
		}
		previous = new(string(b))
	}
	b, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, "UPDATE users SET credential=? WHERE id=? AND credential IS ? AND (? IS NULL OR legacy=?)", string(b), id, previous, legacy, legacy)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
func (s accounts) ResetCredential(ctx context.Context, id string, next identity.PasswordCredential) (int, error) {
	b, err := json.Marshal(next)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "UPDATE users SET credential=? WHERE id=?", string(b), id); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE users SET legacy=NULL WHERE id=?", id); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE owner=?", id)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}
func (s accounts) MarkEmailVerified(ctx context.Context, id string, email *string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE users SET verified=1 WHERE id=? AND (? IS NULL OR email=?)", id, email, email)
	return err
}
func (s accounts) GetLegacyCredential(ctx context.Context, id string) (*string, error) {
	var v *string
	err := s.db.QueryRowContext(ctx, "SELECT legacy FROM users WHERE id=?", id).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return v, err
}
func (s accounts) ClearLegacyCredential(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE users SET legacy=NULL WHERE id=?", id)
	return err
}
func TestIdentityUserContracts(t *testing.T) {
	contracttest.IdentityUsers(t, true, identityUserFixture)
}

func identityUserFixture(t *testing.T) contracttest.IdentityUserFixture[profile, account] {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "identity.db")+"?_busy_timeout=10000")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE users(id INTEGER PRIMARY KEY, login TEXT UNIQUE, email TEXT UNIQUE,
			credential TEXT, legacy TEXT, verified INTEGER NOT NULL DEFAULT 0);
			CREATE TABLE sessions(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL);`)
	flag := func(query string, id string) bool {
		t.Helper()
		var b bool
		if err := db.QueryRowContext(t.Context(), query, id).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	return contracttest.IdentityUserFixture[profile, account]{
		Store: accounts{db}, Imported: accounts{db}, UnknownID: "999",
		Profile: func(n int) contracttest.IdentityProfile[profile] {
			p := profile{fmt.Sprintf("user%d", n), fmt.Sprintf("user%d@example.invalid", n)}
			return contracttest.IdentityProfile[profile]{Profile: p, Identifier: p.login, Email: p.email}
		},
		RemoveCredential: func(id string) { exec("UPDATE users SET credential=NULL WHERE id=?", id) },
		SetImported:      func(id, hash string) { exec("UPDATE users SET legacy=? WHERE id=?", hash, id) },
		SetEmail:         func(id, email string) { exec("UPDATE users SET email=?,verified=0 WHERE id=?", email, id) },
		EmailVerified:    func(id string) bool { return flag("SELECT verified FROM users WHERE id=?", id) },
		StartSession: func(id string) string {
			var key string
			if err := db.QueryRowContext(t.Context(), "INSERT INTO sessions(owner) VALUES(?) RETURNING id", id).Scan(&key); err != nil {
				t.Fatal(err)
			}
			return key
		},
		SessionLive: func(id string) bool { return flag("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?)", id) },
		FailReset: func(step string) {
			event := map[string]string{"credential": "UPDATE OF credential ON users", "legacy": "UPDATE OF legacy ON users", "sessions": "DELETE ON sessions"}[step]
			if event == "" {
				t.Fatal("unknown reset step", step)
			}
			exec("CREATE TRIGGER fail_reset AFTER " + event + " BEGIN SELECT RAISE(ABORT,'injected reset failure'); END")
		},
	}
}
