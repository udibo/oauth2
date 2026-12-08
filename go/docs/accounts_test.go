//go:build cgo

package docs_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/identity"
)

const accountsSchema = `
CREATE TABLE users(
	id INTEGER PRIMARY KEY,
	email TEXT NOT NULL UNIQUE,
	credential TEXT,
	legacy TEXT,
	email_verified INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE sessions(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL);`

// signUpForm is the profile the sign-up form submits. Validate its fields in
// your handler before calling the service.
type signUpForm struct{ Email string }

type account struct{ id, email string }

func (a account) UserID() string { return a.id }

// accounts keeps users in SQL. It implements identity.UserStore for the
// password flows and identity.ImportedCredentials for migrated hashes.
type accounts struct{ db *sql.DB }

func normalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

func (s accounts) Create(ctx context.Context, form signUpForm, c identity.PasswordCredential) (account, error) {
	encoded, err := json.Marshal(c)
	if err != nil {
		return account{}, err
	}
	var a account
	err = s.db.QueryRowContext(ctx, "INSERT INTO users(email, credential) VALUES(?, ?) RETURNING id, email",
		normalizeEmail(form.Email), string(encoded)).Scan(&a.id, &a.email)
	return a, err
}

func (s accounts) FindByIdentifier(ctx context.Context, identifier string) (account, bool, error) {
	return s.FindByEmail(ctx, identifier)
}

func (s accounts) FindByEmail(ctx context.Context, email string) (account, bool, error) {
	var a account
	err := s.db.QueryRowContext(ctx, "SELECT id, email FROM users WHERE email = ?", normalizeEmail(email)).Scan(&a.id, &a.email)
	if errors.Is(err, sql.ErrNoRows) {
		return account{}, false, nil
	}
	return a, err == nil, err
}

func (s accounts) EmailOf(ctx context.Context, a account) (string, error) {
	var email string
	err := s.db.QueryRowContext(ctx, "SELECT email FROM users WHERE id = ?", a.id).Scan(&email)
	return email, err
}

func (s accounts) GetCredential(ctx context.Context, id string) (*identity.PasswordCredential, error) {
	var encoded *string
	err := s.db.QueryRowContext(ctx, "SELECT credential FROM users WHERE id = ?", id).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) || encoded == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c identity.PasswordCredential
	return &c, json.Unmarshal([]byte(*encoded), &c)
}

func (s accounts) SetCredential(ctx context.Context, id string, c identity.PasswordCredential) error {
	encoded, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE users SET credential = ? WHERE id = ?", string(encoded), id)
	return err
}

// ReplaceCredential is a compare-and-set in one statement, so a rehash at
// sign-in never overwrites a password reset that happened at the same moment.
func (s accounts) ReplaceCredential(ctx context.Context, id string, expected *identity.PasswordCredential, next identity.PasswordCredential, imported *string) (bool, error) {
	var previous *string
	if expected != nil {
		encoded, err := json.Marshal(expected)
		if err != nil {
			return false, err
		}
		previous = new(string(encoded))
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	result, err := s.db.ExecContext(ctx,
		"UPDATE users SET credential = ? WHERE id = ? AND credential IS ? AND (? IS NULL OR legacy = ?)",
		string(encoded), id, previous, imported, imported)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// ResetCredential sets the new password, drops any imported hash and signs
// the user out everywhere, in one transaction.
func (s accounts) ResetCredential(ctx context.Context, id string, c identity.PasswordCredential) (int, error) {
	encoded, err := json.Marshal(c)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE users SET credential = ?, legacy = NULL WHERE id = ?", string(encoded), id); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", id)
	if err != nil {
		return 0, err
	}
	revoked, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(revoked), tx.Commit()
}

// MarkEmailVerified updates only while the address still matches, so a link
// mailed to an old address cannot verify a new one.
func (s accounts) MarkEmailVerified(ctx context.Context, id string, issuedFor *string) error {
	var email *string
	if issuedFor != nil {
		email = new(normalizeEmail(*issuedFor))
	}
	_, err := s.db.ExecContext(ctx, "UPDATE users SET email_verified = 1 WHERE id = ? AND (? IS NULL OR email = ?)", id, email, email)
	return err
}

func (s accounts) GetLegacyCredential(ctx context.Context, id string) (*string, error) {
	var legacy *string
	err := s.db.QueryRowContext(ctx, "SELECT legacy FROM users WHERE id = ?", id).Scan(&legacy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return legacy, err
}

func (s accounts) ClearLegacyCredential(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE users SET legacy = NULL WHERE id = ?", id)
	return err
}

func openAccounts(path string) (accounts, error) {
	db, err := sql.Open("sqlite3", path+"?_busy_timeout=10000")
	if err != nil {
		return accounts{}, err
	}
	if _, err := db.Exec(accountsSchema); err != nil {
		return accounts{}, err
	}
	return accounts{db}, nil
}

func TestAccountsPassTheUserStoreContract(t *testing.T) {
	contracttest.IdentityUsers(t, true, func(t *testing.T) contracttest.IdentityUserFixture[signUpForm, account] {
		store, err := openAccounts(filepath.Join(t.TempDir(), "users.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.db.Close() })
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := store.db.ExecContext(t.Context(), query, args...); err != nil {
				t.Fatal(err)
			}
		}
		flag := func(query, id string) bool {
			t.Helper()
			var b bool
			if err := store.db.QueryRowContext(t.Context(), query, id).Scan(&b); err != nil {
				t.Fatal(err)
			}
			return b
		}
		return contracttest.IdentityUserFixture[signUpForm, account]{
			Store: store, Imported: store, UnknownID: "999",
			Profile: func(n int) contracttest.IdentityProfile[signUpForm] {
				email := fmt.Sprintf("user%d@example.invalid", n)
				return contracttest.IdentityProfile[signUpForm]{Profile: signUpForm{email}, Identifier: email, Email: email}
			},
			RemoveCredential: func(id string) { exec("UPDATE users SET credential = NULL WHERE id = ?", id) },
			SetImported:      func(id, hash string) { exec("UPDATE users SET legacy = ? WHERE id = ?", hash, id) },
			SetEmail:         func(id, email string) { exec("UPDATE users SET email = ?, email_verified = 0 WHERE id = ?", email, id) },
			EmailVerified:    func(id string) bool { return flag("SELECT email_verified FROM users WHERE id = ?", id) },
			StartSession: func(id string) string {
				var key string
				if err := store.db.QueryRowContext(t.Context(), "INSERT INTO sessions(user_id) VALUES(?) RETURNING id", id).Scan(&key); err != nil {
					t.Fatal(err)
				}
				return key
			},
			SessionLive: func(id string) bool { return flag("SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?)", id) },
			FailReset: func(step string) {
				event := map[string]string{"credential": "UPDATE OF credential ON users", "legacy": "UPDATE OF legacy ON users", "sessions": "DELETE ON sessions"}[step]
				exec("CREATE TRIGGER fail_reset AFTER " + event + " BEGIN SELECT RAISE(ABORT, 'injected'); END")
			},
		}
	})
}
