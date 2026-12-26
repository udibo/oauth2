package oauth2

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/udibo/oauth2/go/oauthcrypto"
)

// SQLiteClientCredentialStore stores encrypted bundles and fenced leases in a
// caller-owned database. Configure a busy timeout on every SQLite connection.
// All instances sharing a namespace must use the same secret and clock policy.
type SQLiteClientCredentialStore struct {
	db        *sql.DB
	namespace string
	key       *oauthcrypto.SealKey
	clock     Clock
	lifetime  time.Duration
}

// SQLiteCredentialOptions configures a SQLiteClientCredentialStore. Secret must
// be at least 32 bytes.
type SQLiteCredentialOptions struct {
	Namespace     string
	Secret        []byte
	Clock         Clock
	LeaseLifetime time.Duration
}

// NewSQLiteClientCredentialStore creates the table when needed and returns the
// store.
func NewSQLiteClientCredentialStore(ctx context.Context, db *sql.DB, o SQLiteCredentialOptions) (*SQLiteClientCredentialStore, error) {
	if db == nil || o.Namespace == "" || len(o.Secret) < 32 || o.Clock == nil || o.LeaseLifetime < 0 {
		return nil, errors.New("SQLite credentials require a database, namespace, 32-byte secret, clock and nonnegative lease lifetime")
	}
	if o.LeaseLifetime == 0 {
		o.LeaseLifetime = time.Minute
	}
	if o.LeaseLifetime < time.Millisecond {
		return nil, errors.New("credential lease must last at least a millisecond")
	}
	key, err := oauthcrypto.DeriveSealKey(o.Secret, "udibo/oauth2/client-credentials/v1/"+o.Namespace)
	if err != nil {
		return nil, err
	}
	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS udibo_oauth2_client_credentials (
 namespace TEXT NOT NULL, session BLOB NOT NULL, owner TEXT NOT NULL, deadline INTEGER NOT NULL,
 credential TEXT, PRIMARY KEY(namespace,session)
 ) WITHOUT ROWID`)
	if err != nil {
		return nil, err
	}
	return &SQLiteClientCredentialStore{db: db, namespace: o.Namespace, key: key, clock: o.Clock, lifetime: o.LeaseLifetime}, nil
}

type sqliteCredentialLease struct {
	s      *SQLiteClientCredentialStore
	k      ClientCredentialKey
	digest [32]byte
	owner  string
}

// Acquire returns a lease on the cached token for k, coordinating callers
// across connections.
func (s *SQLiteClientCredentialStore) Acquire(ctx context.Context, k ClientCredentialKey) (ClientCredentialLease, error) {
	encoded, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	l := &sqliteCredentialLease{s: s, k: k, digest: sha256.Sum256(encoded), owner: NewVerifier()}
	for {
		now := s.clock()
		res, err := s.db.ExecContext(ctx, `INSERT INTO udibo_oauth2_client_credentials(namespace,session,owner,deadline)
 VALUES(?,?,?,?) ON CONFLICT(namespace,session) DO UPDATE SET owner=excluded.owner, deadline=excluded.deadline
 WHERE owner='' OR deadline<=?`, s.namespace, l.digest[:], l.owner, now.Add(s.lifetime).UnixMilli(), now.UnixMilli())
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if n == 1 {
			return l, nil
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

type credentialEnvelope struct {
	Key   ClientCredentialKey
	Token *StoredClientToken
}

func (l *sqliteCredentialLease) Load(ctx context.Context) (*ClientToken, error) {
	var record sql.NullString
	err := l.s.db.QueryRowContext(ctx, `SELECT credential FROM udibo_oauth2_client_credentials WHERE namespace=? AND session=? AND owner=? AND deadline>?`, l.s.namespace, l.digest[:], l.owner, l.s.clock().UnixMilli()).Scan(&record)
	if err != nil {
		return nil, err
	}
	if !record.Valid {
		return nil, nil
	}
	b, err := l.s.key.Open(record.String)
	if err != nil {
		return nil, err
	}
	var e credentialEnvelope
	if json.Unmarshal(b, &e) != nil || e.Key != l.k || e.Token == nil {
		return nil, errors.New("invalid stored credential")
	}
	t, err := e.Token.Restore()
	if err != nil || t.AccessToken.IsEmpty() {
		return nil, errors.New("invalid stored credential")
	}
	return &t, nil
}
func (l *sqliteCredentialLease) Replace(ctx context.Context, t *ClientToken) error {
	var sealed any
	if t != nil {
		if t.AccessToken.IsEmpty() {
			return errors.New("missing stored access token")
		}
		b, err := json.Marshal(credentialEnvelope{l.k, new(t.Stored())})
		if err != nil {
			return err
		}
		sealed = l.s.key.Seal(b)
	}
	now := l.s.clock()
	migrated, err := hasExpiry(ctx, l.s.db, "udibo_oauth2_client_credentials")
	if err != nil {
		return err
	}
	var res sql.Result
	if migrated {
		res, err = l.s.db.ExecContext(ctx, `UPDATE udibo_oauth2_client_credentials SET credential=?,deadline=?,expires_ms=?,expiry_checked=COALESCE(expiry_checked,0)+1
 WHERE namespace=? AND session=? AND owner=? AND deadline>?`, sealed, now.Add(l.s.lifetime).UnixMilli(), credentialExpiry(t), l.s.namespace, l.digest[:], l.owner, now.UnixMilli())
	} else {
		res, err = l.s.db.ExecContext(ctx, `UPDATE udibo_oauth2_client_credentials SET credential=?,deadline=?
 WHERE namespace=? AND session=? AND owner=? AND deadline>?`, sealed, now.Add(l.s.lifetime).UnixMilli(), l.s.namespace, l.digest[:], l.owner, now.UnixMilli())
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("credential lease expired")
	}
	return nil
}
func (l *sqliteCredentialLease) Release() {
	// A crashed owner or an unavailable database cannot strand the session:
	// expiry allows reclamation and an old owner can no longer modify it.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = l.s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_client_credentials WHERE namespace=? AND session=? AND owner=? AND credential IS NULL`, l.s.namespace, l.digest[:], l.owner)
	_, _ = l.s.db.ExecContext(ctx, `UPDATE udibo_oauth2_client_credentials SET owner='',deadline=0 WHERE namespace=? AND session=? AND owner=?`, l.s.namespace, l.digest[:], l.owner)
}
