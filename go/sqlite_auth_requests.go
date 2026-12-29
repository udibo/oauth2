package oauth2

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

// SQLiteAuthRequestStorage stores PKCE records in a caller-owned SQLite
// database. Each record holds a PKCE verifier and, for a BFF with Strict
// session cookies, the session it replaces, so call Sealed to encrypt both at
// rest, or protect the file as a credential store. Use the same namespace and
// clock policy on each replica, and configure a busy timeout per connection.
type SQLiteAuthRequestStorage struct {
	db               *sql.DB
	clock            Clock
	namespace, owner string
	seal             *oauthcrypto.SealKey
}

// Sealed returns a view that encrypts each record's PKCE verifier and replaced
// session with key, bound to the record's namespace, owner and state, so a
// copied database file reveals neither and a row cannot be moved to another
// state. A sealed view refuses records written without the key.
func (s *SQLiteAuthRequestStorage) Sealed(key *oauthcrypto.SealKey) (*SQLiteAuthRequestStorage, error) {
	if key == nil {
		return nil, errors.New("nil authorization request seal key")
	}
	v := *s
	v.seal = key
	return &v, nil
}

// sealedAuthRequestSecrets holds the whole stored record, so a row's issuer,
// return path, browser binding and expiry cannot be changed without the key.
// Records sealed before Record existed carry only the two secrets.
type sealedAuthRequestSecrets struct {
	Binding         string          `json:"k"`
	Record          json.RawMessage `json:"r,omitempty"`
	CodeVerifier    string          `json:"v,omitempty"`
	ReplacesSession string          `json:"s,omitempty"`
}

func (s *SQLiteAuthRequestStorage) binding(state string) string {
	return s.namespace + "\x00" + s.owner + "\x00" + state
}

// NewSQLiteAuthRequestStorage creates the table when needed and returns a store
// for namespace in the caller's database.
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

// Set seals and stores r under key.
func (s *SQLiteAuthRequestStorage) Set(ctx context.Context, key string, r AuthRequestRecord) error {
	if key == "" {
		return errors.New("empty authorization request key")
	}
	stored := r.Stored()
	var b []byte
	var err error
	if s.seal != nil {
		record, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		secrets, err := json.Marshal(sealedAuthRequestSecrets{Binding: s.binding(key), Record: record})
		if err != nil {
			return err
		}
		// Only what the prune query reads stays readable, and decode
		// ignores it.
		if b, err = json.Marshal(struct {
			CreatedAt int64  `json:"createdAt"`
			ExpiresAt *int64 `json:"expiresAt,omitempty"`
			Sealed    string `json:"sealed"`
		}{stored.CreatedAt, stored.ExpiresAt, s.seal.Seal(secrets)}); err != nil {
			return err
		}
	} else if b, err = json.Marshal(stored); err != nil {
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
			VALUES(?,?,?,?,?) ON CONFLICT(namespace,owner,state) DO UPDATE SET created=excluded.created,record=excluded.record`, s.namespace, s.owner, key, r.CreatedAt.UnixMilli(), b)
	} else {
		_, err = tx.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=?`, s.namespace, s.owner, key)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteAuthRequestStorage) decode(row *sql.Row, state string) (*AuthRequestRecord, error) {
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
	if s.seal != nil {
		var envelope struct {
			Sealed string `json:"sealed"`
		}
		if err := json.Unmarshal(b, &envelope); err != nil {
			return nil, err
		}
		plain, err := s.seal.Open(envelope.Sealed)
		if err != nil {
			return nil, errors.New("authorization request record is not sealed with this key")
		}
		var secrets sealedAuthRequestSecrets
		if err := json.Unmarshal(plain, &secrets); err != nil || secrets.Binding != s.binding(state) {
			return nil, errors.New("authorization request record is not sealed with this key")
		}
		if len(secrets.Record) > 0 {
			stored = StoredAuthRequestRecord{}
			if err := json.Unmarshal(secrets.Record, &stored); err != nil {
				return nil, err
			}
		} else {
			stored.CodeVerifier, stored.ReplacesSession = secrets.CodeVerifier, secrets.ReplacesSession
		}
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

// Get returns the unexpired record for key, or nil.
func (s *SQLiteAuthRequestStorage) Get(ctx context.Context, key string) (*AuthRequestRecord, error) {
	return s.decode(s.db.QueryRowContext(ctx, `SELECT record FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=?`, s.namespace, s.owner, key), key)
}

// Take removes and returns the unexpired record for key in one transaction.
func (s *SQLiteAuthRequestStorage) Take(ctx context.Context, key string) (*AuthRequestRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	r, err := s.decode(tx.QueryRowContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=? RETURNING record`, s.namespace, s.owner, key), key)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return r, nil
}

// Delete removes the record for key.
func (s *SQLiteAuthRequestStorage) Delete(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=? AND state=?`, s.namespace, s.owner, key)
	return err
}

// Clear removes every record in a ForUser view, and only the expired ones in
// the shared view.
func (s *SQLiteAuthRequestStorage) Clear(ctx context.Context) error {
	if s.owner != "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner=?`, s.namespace, s.owner)
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests WHERE namespace=? AND owner='' AND COALESCE(json_extract(CAST(record AS TEXT),'$.expiresAt'),created+?)<=?`, s.namespace, authRequestLifetime.Milliseconds(), s.clock().UnixMilli())
	return err
}
