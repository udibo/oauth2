package contracttest_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
)

// This contract fixture stores synthetic credentials in SQLite. Every worker
// gets a separate connection, and the writer closes before those connections open.
type grantDB struct{ *sql.DB }
type grantClient string

func (c grantClient) ClientID() string { return string(c) }

type grantUser string

func (u grantUser) UserID() string { return string(u) }

func TestIndependentGrantHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contracts.sqlite") + "?_busy_timeout=10000&_txlock=immediate"
	open := func(t *testing.T) (grantDB, func()) {
		t.Helper()
		db, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		if err := db.PingContext(t.Context()); err != nil {
			db.Close()
			t.Fatal(err)
		}
		return grantDB{db}, func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	db, closeDB := open(t)
	_, err := db.ExecContext(t.Context(), `CREATE TABLE codes(code TEXT PRIMARY KEY,user_code TEXT UNIQUE);
CREATE TABLE tokens(access TEXT PRIMARY KEY, refresh TEXT UNIQUE, family TEXT)`)
	closeDB()
	if err != nil {
		t.Fatal(err)
	}
	sub := oauth2.GrantSubject{Client: grantClient("client"), User: grantUser("user")}
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	contracttest.IndependentCodeExchange(t, func(t *testing.T) (contracttest.IndependentCodeStore, func()) { return open(t) }, sub, clock)
	contracttest.IndependentDeviceCodeExchange(t, func(t *testing.T) (contracttest.IndependentDeviceStore, func()) { return open(t) }, sub, clock)
	contracttest.IndependentRefreshRotation(t, func(t *testing.T) (contracttest.IndependentRotationStore, func()) { return open(t) }, sub)
}

func (s grantDB) SaveAuthorizationCode(ctx context.Context, c oauth2.AuthorizationCode) error {
	_, err := s.ExecContext(ctx, "INSERT INTO codes(code) VALUES(?)", c.Code.Expose())
	return err
}
func (s grantDB) GetAuthorizationCode(ctx context.Context, id string) (*oauth2.AuthorizationCode, error) {
	var c oauth2.AuthorizationCode
	err := s.QueryRowContext(ctx, "SELECT code FROM codes WHERE code=? AND user_code IS NULL", id).Scan(&c.Code)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}
func (s grantDB) SaveDeviceAuthorization(ctx context.Context, c oauth2.DeviceAuthorization) error {
	_, err := s.ExecContext(ctx, "INSERT INTO codes VALUES(?,?)", c.DeviceCode.Expose(), c.UserCode.Expose())
	return err
}
func (s grantDB) GetDeviceAuthorization(ctx context.Context, key oauth2.DeviceKey) (*oauth2.DeviceAuthorization, error) {
	query := "SELECT code,user_code FROM codes WHERE code=? AND user_code IS NOT NULL"
	id, ok := key.DeviceCode()
	if !ok {
		id, _ = key.UserCode()
		query = "SELECT code,user_code FROM codes WHERE user_code=?"
	}
	var d oauth2.DeviceAuthorization
	err := s.QueryRowContext(ctx, query, id).Scan(&d.DeviceCode, &d.UserCode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &d, err
}

type grantExec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertToken(ctx context.Context, db grantExec, tok oauth2.Token) error {
	var refresh, family any
	if tok.Refresh != nil {
		refresh = tok.Refresh.Value.Expose()
		family = tok.Refresh.FamilyID
	}
	_, err := db.ExecContext(ctx, "INSERT INTO tokens VALUES(?,?,?)", tok.AccessToken.Expose(), refresh, family)
	return err
}
func (s grantDB) Save(ctx context.Context, tok oauth2.Token) error {
	return insertToken(ctx, s.DB, tok)
}
func (s grantDB) read(ctx context.Context, query, id string) (*oauth2.Token, error) {
	var t oauth2.Token
	var refresh, family sql.NullString
	err := s.QueryRowContext(ctx, query, id).Scan(&t.AccessToken, &refresh, &family)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if refresh.Valid {
		t.Refresh = &oauth2.RefreshCredential{Value: oauth2.MustSecret(refresh.String), FamilyID: family.String}
	}
	return &t, nil
}
func (s grantDB) GetToken(ctx context.Context, id string) (*oauth2.Token, error) {
	return s.read(ctx, "SELECT access,refresh,family FROM tokens WHERE access=?", id)
}
func (s grantDB) GetRefreshToken(ctx context.Context, id string) (*oauth2.Token, error) {
	return s.read(ctx, "SELECT access,refresh,family FROM tokens WHERE refresh=?", id)
}

func (s grantDB) claim(ctx context.Context, query, id string, tok oauth2.Token) (bool, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, query, id)
	if err != nil {
		return false, err
	}
	changed, err := res.RowsAffected()
	if err != nil || changed != 1 {
		return false, err
	}
	if err = insertToken(ctx, tx, tok); err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
func (s grantDB) exchange(ctx context.Context, query, id string, tok oauth2.Token) (oauth2.CodeExchange, error) {
	ok, err := s.claim(ctx, query, id, tok)
	if err != nil {
		return oauth2.CodeExchange{}, err
	}
	if !ok {
		return oauth2.CodeExchange{Kind: oauth2.Claimed}, nil
	}
	return oauth2.CodeExchange{Kind: oauth2.Exchanged, Token: &tok}, nil
}
func (s grantDB) ExchangeCode(ctx context.Context, id string, _ oauth2.AuthorizationCode, tok oauth2.Token) (oauth2.CodeExchange, error) {
	return s.exchange(ctx, "DELETE FROM codes WHERE code=? AND user_code IS NULL", id, tok)
}
func (s grantDB) ExchangeDeviceCode(ctx context.Context, id string, _ oauth2.DeviceAuthorization, tok oauth2.Token) (oauth2.CodeExchange, error) {
	return s.exchange(ctx, "DELETE FROM codes WHERE code=? AND user_code IS NOT NULL", id, tok)
}
func (s grantDB) Rotate(ctx context.Context, id string, tok oauth2.Token) (bool, error) {
	return s.claim(ctx, "DELETE FROM tokens WHERE refresh=?", id, tok)
}
