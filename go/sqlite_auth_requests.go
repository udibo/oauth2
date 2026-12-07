package oauth2

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// SQLiteAuthRequestStorage stores PKCE records in a caller-owned SQLite
// database. Protect the file as a credential store. Use the same namespace
// and clock policy on each replica, and configure a busy timeout per connection.
type SQLiteAuthRequestStorage struct {
	db               *sql.DB
	clock            Clock
	namespace, owner string
}

func NewSQLiteAuthRequestStorage(ctx context.Context, db *sql.DB, now Clock, namespace string) (*SQLiteAuthRequestStorage, error) {
	if db == nil || now == nil || namespace == "" {
		return nil, errors.New("database, clock and authorization request namespace required")
	}
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS udibo_oauth2_auth_requests (
		namespace TEXT NOT NULL, owner TEXT NOT NULL, state TEXT NOT NULL,
		created INTEGER NOT NULL, record BLOB NOT NULL, PRIMARY KEY(namespace,owner,state)
	) WITHOUT ROWID`)
	if err != nil {
		return nil, err
	}
	return &SQLiteAuthRequestStorage{db: db, clock: now, namespace: namespace}, nil
}

// ForUser creates an isolated view of a single user's pending requests.
// Its Clear deletes every request in that view. The shared view always
// prunes expired requests and preserves live requests.
func (s *SQLiteAuthRequestStorage) ForUser(owner string) (*SQLiteAuthRequestStorage, error) {
	if owner == "" {
		return nil, errors.New("empty authorization request owner")
	}
	v := *s
	v.owner = owner
	return &v, nil
}

func (s *SQLiteAuthRequestStorage) Set(ctx context.Context, key string, r AuthRequestRecord) error {
	if key == "" {
		return errors.New("empty authorization request key")
	}
	b, err := json.Marshal(r.Stored())
	if err != nil {
		return err
	}
	now := s.clock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND COALESCE(json_extract(CAST(record AS TEXT),'$.expiresAt'),created+?)<=?`, s.namespace, s.owner, authRequestLifetime.Milliseconds(), now.UnixMilli())
	if err != nil {
		return err
	}
	if r.live(now) {
		_, err = tx.ExecContext(ctx, `INSERT INTO udibo_oauth2_auth_requests(namespace,owner,state,created,record)
			VALUES(?,?,?,?,?) ON CONFLICT(namespace,owner,state) DO UPDATE SET created=excluded.created,record=excluded.record`, s.namespace, s.owner, key, r.CreatedAt, b)
	} else {
		_, err = tx.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=?`, s.namespace, s.owner, key)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteAuthRequestStorage) decode(row *sql.Row) (*AuthRequestRecord, error) {
	var b []byte
	if err := row.Scan(&b); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var stored StoredAuthRequestRecord
	if err := json.Unmarshal(b, &stored); err != nil {
		return nil, err
	}
	r, err := stored.Restore()
	if err != nil {
		return nil, err
	}
	if !r.live(s.clock()) {
		return nil, nil
	}
	return &r, nil
}

func (s *SQLiteAuthRequestStorage) Get(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.decode(s.db.QueryRowContext(ctx, `SELECT record FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=?`, s.namespace, s.owner, key))
}
func (s *SQLiteAuthRequestStorage) Take(ctx context.Context, key string) (*AuthRequestRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	r, err := s.decode(tx.QueryRowContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=? RETURNING record`, s.namespace, s.owner, key))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r, nil
}
func (s *SQLiteAuthRequestStorage) Delete(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=?`, s.namespace, s.owner, key)
	return err
}
func (s *SQLiteAuthRequestStorage) Clear(ctx context.Context) error {
	if s.owner != "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=?`, s.namespace, s.owner)
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner='' AND COALESCE(json_extract(CAST(record AS TEXT),'$.expiresAt'),created+?)<=?`, s.namespace, authRequestLifetime.Milliseconds(), s.clock().UnixMilli())
	return err
}
