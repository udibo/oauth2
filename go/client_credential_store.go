package oauth2

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ClientCredentialKey identifies one login in one application's credential
// store. The issuer, token endpoint and DPoP key are pinned by the client.
type ClientCredentialKey struct{ SessionID, Issuer, ClientID, TokenEndpoint, KeyThumbprint string }

// ClientCredentialStore serializes all operations for the same key, including
// operations from other instances, until the acquired lease is released.
type ClientCredentialStore interface {
	Acquire(context.Context, ClientCredentialKey) (ClientCredentialLease, error)
}

// ClientCredentialLease reads and atomically replaces the complete bundle.
// Each successful Replace must commit before returning, independently of a
// subsequent Release. A failed Replace must not commit. Implementations must
// fence stale leases. A nil bundle deletes the credential.
type ClientCredentialLease interface {
	Load(context.Context) (*ClientToken, error)
	Replace(context.Context, *ClientToken) error
	Release()
}

// MemoryClientCredentialStore serializes sessions within one process. Its zero
// value is usable. Hosts can implement the same lease with shared storage.
type MemoryClientCredentialStore struct {
	mu   sync.Mutex
	rows map[ClientCredentialKey]*credentialRow
}
type credentialRow struct {
	gate  chan struct{}
	refs  int
	token *ClientToken
}
type memoryCredentialLease struct {
	s      *MemoryClientCredentialStore
	key    ClientCredentialKey
	row    *credentialRow
	active bool
}

// Acquire returns a lease on the cached client-credentials token for key,
// waiting while another caller holds it.
func (s *MemoryClientCredentialStore) Acquire(ctx context.Context, key ClientCredentialKey) (ClientCredentialLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.rows == nil {
		s.rows = make(map[ClientCredentialKey]*credentialRow)
	}
	row := s.rows[key]
	if row == nil {
		row = &credentialRow{gate: make(chan struct{}, 1)}
		s.rows[key] = row
	}
	row.refs++
	s.mu.Unlock()
	select {
	case row.gate <- struct{}{}:
		l := &memoryCredentialLease{s: s, key: key, row: row, active: true}
		if err := ctx.Err(); err != nil {
			l.Release()
			return nil, err
		}
		return l, nil
	case <-ctx.Done():
		s.mu.Lock()
		s.drop(key, row)
		s.mu.Unlock()
		return nil, ctx.Err()
	}
}
func (s *MemoryClientCredentialStore) drop(key ClientCredentialKey, r *credentialRow) {
	r.refs--
	if r.refs == 0 && r.token == nil {
		delete(s.rows, key)
	}
}
func (l *memoryCredentialLease) Load(ctx context.Context) (*ClientToken, error) {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if !l.active {
		return nil, errors.New("credential lease expired")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return copyClientToken(l.row.token), nil
}
func (l *memoryCredentialLease) Replace(ctx context.Context, t *ClientToken) error {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if !l.active {
		return errors.New("credential lease expired")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.row.token = copyClientToken(t)
	return nil
}
func (l *memoryCredentialLease) Release() {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if !l.active {
		return
	}
	l.active = false
	<-l.row.gate
	l.s.drop(l.key, l.row)
}

// OpenSession opens or restores the named session, reloading committed
// credentials on each operation. The store must protect its secrets at rest.
func (c *DirectClient) OpenSession(ctx context.Context, store ClientCredentialStore, sessionID string) (*ClientSession, error) {
	if store == nil || sessionID == "" {
		return nil, errors.New("a credential store and session ID are required")
	}
	s := c.NewSession()
	s.store = store
	s.key = ClientCredentialKey{SessionID: sessionID, Issuer: c.options.Issuer, ClientID: c.ClientID(), TokenEndpoint: c.options.TokenEndpoint}
	if c.options.DPoPKey != nil {
		s.key.KeyThumbprint = c.options.DPoPKey.Thumbprint()
	}
	if _, err := s.ReadToken(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// ReadToken reloads the authoritative bundle, including another instance's changes.
func (s *ClientSession) ReadToken(ctx context.Context) (*ClientToken, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	t := s.Token()
	s.finish()
	return t, nil
}
func (s *ClientSession) replace(ctx context.Context, t *ClientToken) error {
	if s.lease != nil {
		if err := s.lease.Replace(ctx, copyClientToken(t)); err != nil {
			return err
		}
	}
	s.current.Store(copyClientToken(t))
	return nil
}
func (s *ClientSession) commitIssued(ctx context.Context, t *ClientToken) error {
	// The issuer has already rotated. Finish the local write after cancellation.
	commit, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return s.replace(commit, t)
}
func (s *ClientSession) refreshToken(ctx context.Context, old *ClientToken, scope Scope) (*ClientToken, error) {
	if s.lease != nil {
		// Spending the parent in durable storage before presenting it ensures a
		// lost response or crash cannot replay a rotated parent and revoke its family.
		access := copyClientToken(old)
		access.RefreshToken = Secret{}
		if err := s.replace(ctx, access); err != nil {
			return nil, err
		}
	}
	return tokenOnly(s.client.RefreshWithOptions(ctx, old.RefreshToken.Expose(), RefreshExchangeOptions{Scope: scope, IDToken: old.IDToken}))
}

// CallbackStoredResult completes a browser-bound request from shared PKCE
// storage and commits its validated credentials to this session.
func (s *ClientSession) CallbackStoredResult(ctx context.Context, store AuthRequestStorage, binding, redirect, raw string) (*ClientExchange, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	result, err := s.client.CallbackStoredResult(ctx, store, binding, redirect, raw)
	if err == nil {
		err = s.commitIssued(ctx, result.Token)
	}
	if err != nil {
		return nil, s.finishFailure(ctx, err, false)
	}
	s.pending = nil
	s.finish(ClientEvent{Kind: ClientAuthenticated, token: result.Token})
	return result, nil
}
