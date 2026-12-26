package oauth2

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
)

type sqliteQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func hasExpiry(ctx context.Context, db sqliteQuery, table string) (bool, error) {
	var found bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name='expires_ms')", table).Scan(&found)
	return found, err
}

func migrateExpiry(ctx context.Context, db *sql.DB, table string, credentials bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	found, err := hasExpiry(ctx, tx, table)
	if err != nil {
		return err
	}
	if !found {
		if _, err = tx.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN expires_ms INTEGER"); err != nil {
			return err
		}
		if credentials {
			// Distinguish an inspected, unbounded bundle from a legacy row.
			if _, err = tx.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN expiry_checked INTEGER"); err != nil {
				return err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS "+table+"_expiry ON "+table+"(namespace,expires_ms)"); err != nil {
		return err
	}
	// An older writer cannot update the credential deadline. Clear it when
	// the ciphertext changes without a new expiry revision. A later backfill
	// inspects that bundle with the application's key.
	if credentials {
		_, err = tx.ExecContext(ctx, `CREATE TRIGGER IF NOT EXISTS udibo_credentials_legacy_update
 AFTER UPDATE OF credential ON udibo_oauth2_client_credentials
 WHEN NEW.expiry_checked IS OLD.expiry_checked AND NEW.credential IS NOT OLD.credential
 BEGIN
 UPDATE udibo_oauth2_client_credentials SET expires_ms=NULL,expiry_checked=NULL
 WHERE namespace=NEW.namespace AND session=NEW.session;
 END`)
		if err != nil {
			return err
		}
	} else {
		// Even a sealed request exposes its expiry for pruning. Index writes
		// by old and new clients alike without changing the stored format.
		for name, op := range map[string]string{"insert": "INSERT", "update": "UPDATE OF record,created"} {
			_, err = tx.ExecContext(ctx, `CREATE TRIGGER IF NOT EXISTS udibo_requests_expiry_`+name+`
 AFTER `+op+` ON udibo_oauth2_auth_requests
 BEGIN
 UPDATE udibo_oauth2_auth_requests SET expires_ms=COALESCE(json_extract(CAST(NEW.record AS TEXT),'$.expiresAt'),NEW.created+`+strconv.FormatInt(authRequestLifetime.Milliseconds(), 10)+`)
 WHERE namespace=NEW.namespace AND owner=NEW.owner AND state=NEW.state;
 END`)
			if err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// MigrateExpiry adds the nullable deadline and index. Run once before backfilling.
func (s *SQLiteAuthRequestStorage) MigrateExpiry(ctx context.Context) error {
	return migrateExpiry(ctx, s.db, "udibo_oauth2_auth_requests", false)
}

// MigrateExpiry adds the nullable deadline and index. Run once before backfilling.
func (s *SQLiteClientCredentialStore) MigrateExpiry(ctx context.Context) error {
	return migrateExpiry(ctx, s.db, "udibo_oauth2_client_credentials", true)
}

func maintenanceCount(result sql.Result, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	n, err := result.RowsAffected()
	return int(n), err
}

var errMaintenanceLimit = errors.New("maintenance limit must be positive")

// BackfillExpiry updates at most limit legacy requests. The base store covers
// the namespace. A ForUser view only updates that owner's requests.
func (s *SQLiteAuthRequestStorage) BackfillExpiry(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, errMaintenanceLimit
	}
	return maintenanceCount(s.db.ExecContext(ctx, `UPDATE udibo_oauth2_auth_requests
 SET expires_ms=COALESCE(json_extract(CAST(record AS TEXT),'$.expiresAt'),created+?)
 WHERE namespace=? AND expires_ms IS NULL AND (owner,state) IN (
 SELECT owner,state FROM udibo_oauth2_auth_requests WHERE namespace=? AND (?='' OR owner=?) AND expires_ms IS NULL LIMIT ?)`,
		authRequestLifetime.Milliseconds(), s.namespace, s.namespace, s.owner, s.owner, limit))
}

// PruneExpired removes up to limit expired requests across the namespace,
// or only the current owner on a ForUser view. It returns the number deleted.
func (s *SQLiteAuthRequestStorage) PruneExpired(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, errMaintenanceLimit
	}
	return maintenanceCount(s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_auth_requests
 WHERE namespace=? AND (owner,state) IN (SELECT owner,state FROM udibo_oauth2_auth_requests
 WHERE namespace=? AND (?='' OR owner=?) AND expires_ms<=? ORDER BY expires_ms LIMIT ?)`,
		s.namespace, s.namespace, s.owner, s.owner, s.clock().UnixMilli(), limit))
}

func credentialExpiry(t *ClientToken) any {
	if t == nil || !t.RefreshToken.IsEmpty() || t.ExpiresAt == nil {
		return nil
	}
	return t.ExpiresAt.UnixMilli()
}

// BackfillExpiry inspects at most limit legacy bundles. A concurrent replacement
// wins over the deadline computed from the old ciphertext.
func (s *SQLiteClientCredentialStore) BackfillExpiry(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, errMaintenanceLimit
	}
	rows, err := s.db.QueryContext(ctx, `SELECT session,credential FROM udibo_oauth2_client_credentials
 WHERE namespace=? AND expiry_checked IS NULL AND credential IS NOT NULL LIMIT ?`, s.namespace, limit)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type entry struct {
		key    []byte
		sealed string
		expiry any
	}
	var batch []entry
	for rows.Next() {
		var item entry
		if err = rows.Scan(&item.key, &item.sealed); err != nil {
			return 0, err
		}
		b, err := s.key.Open(item.sealed)
		if err != nil {
			return 0, err
		}
		var e credentialEnvelope
		if json.Unmarshal(b, &e) != nil || e.Token == nil {
			return 0, errors.New("invalid stored credential")
		}
		encoded, err := json.Marshal(e.Key)
		if err != nil || len(item.key) != sha256.Size || sha256.Sum256(encoded) != [sha256.Size]byte(item.key) {
			return 0, errors.New("credential binding mismatch")
		}
		t, err := e.Token.Restore()
		if err != nil {
			return 0, err
		}
		item.expiry = credentialExpiry(&t)
		batch = append(batch, item)
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for i, item := range batch {
		if _, err = s.db.ExecContext(ctx, `UPDATE udibo_oauth2_client_credentials SET expires_ms=?,expiry_checked=1
 WHERE namespace=? AND session=? AND credential=? AND expiry_checked IS NULL`, item.expiry, s.namespace, item.key, item.sealed); err != nil {
			return i, err
		}
	}
	return len(batch), nil
}

// PruneExpired removes at most limit expired access-only bundles and abandoned
// empty leases. It never deletes an active lease or a bundle with a refresh token.
func (s *SQLiteClientCredentialStore) PruneExpired(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, errMaintenanceLimit
	}
	now := s.clock().UnixMilli()
	return maintenanceCount(s.db.ExecContext(ctx, `DELETE FROM udibo_oauth2_client_credentials
 WHERE namespace=? AND session IN (SELECT session FROM udibo_oauth2_client_credentials
 WHERE namespace=? AND (owner='' OR deadline<=?) AND (credential IS NULL OR expires_ms<?)
 ORDER BY expires_ms LIMIT ?)`, s.namespace, s.namespace, now, now, limit))
}
