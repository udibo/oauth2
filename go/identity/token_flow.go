package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go"
	"sync"
	"time"
)

const (
	// PurposeEmailVerification is the purpose of email verification tokens.
	PurposeEmailVerification = "email-verification"
	// PurposePasswordReset is the purpose of password reset tokens.
	PurposePasswordReset = "password-reset"
	// PurposeAccountUnlock is the purpose of account unlock tokens.
	PurposeAccountUnlock = "account-unlock"
	// PurposeSignIn is the purpose of sign-in link tokens.
	PurposeSignIn = "signin"
)

// TokenFlowRecord is a stored one-time token. Only the token's hash is kept.
type TokenFlowRecord struct {
	TokenHash, Purpose, Subject string
	Data                        map[string]json.RawMessage
	CreatedAt, ExpiresAt        time.Time
	ConsumedAt                  *time.Time
}

// TokenFlowStore retains expired and consumed records for inspection. Save
// inserts a new immutable binding. Claim must spend a hash at most once.
type TokenFlowStore interface {
	Save(context.Context, TokenFlowRecord) error
	Get(ctx context.Context, hash string) (*TokenFlowRecord, error)
	MarkConsumed(ctx context.Context, hash string, at time.Time) (bool, error)
	DeleteBySubject(ctx context.Context, purpose, subject string) error
	ReplacePending(context.Context, TokenFlowRecord) error
}

// TokenFlow issues and checks one-time tokens for emailed links.
type TokenFlow struct {
	Store TokenFlowStore
	Clock func() time.Time
}

// TokenOptions describes a token to create. Purpose, Subject and a positive
// Lifetime are required.
type TokenOptions struct {
	Purpose, Subject string
	Data             map[string]json.RawMessage
	Lifetime         time.Duration
	ReplacePending   bool
}

// CreatedToken is a new token, to put in a link, and its expiry.
type CreatedToken struct {
	Token     oauth2.Secret
	ExpiresAt time.Time
}

// TokenStatus is the result of checking a one-time token.
type TokenStatus string

const (
	// TokenValid reports a usable token.
	TokenValid TokenStatus = "valid"
	// TokenInvalid reports an unknown token or one for another purpose.
	TokenInvalid TokenStatus = "invalid"
	// TokenExpired reports a token past its lifetime.
	TokenExpired TokenStatus = "expired"
	// TokenConsumed reports a token already spent.
	TokenConsumed TokenStatus = "consumed"
)

func randomFlowToken() string {
	var buf [32]byte
	rand.Read(buf[:])
	return base64.RawURLEncoding.EncodeToString(buf[:])
}
func flowDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// Create issues a random token and stores its hash.
func (f TokenFlow) Create(ctx context.Context, o TokenOptions) (CreatedToken, error) {
	if f.Store == nil || f.Clock == nil || o.Purpose == "" || o.Subject == "" || o.Lifetime <= 0 {
		return CreatedToken{}, errors.New("invalid token flow options")
	}
	raw := randomFlowToken()
	now := f.Clock()
	r := TokenFlowRecord{TokenHash: flowDigest(raw), Purpose: o.Purpose, Subject: o.Subject, Data: o.Data, CreatedAt: now, ExpiresAt: now.Add(o.Lifetime)}
	write := f.Store.Save
	if o.ReplacePending {
		write = f.Store.ReplacePending
	}
	if err := write(ctx, r); err != nil {
		return CreatedToken{}, err
	}
	return CreatedToken{oauth2.MustSecret(raw), r.ExpiresAt}, nil
}

// Inspect returns subject and data only for a live record with the requested purpose.
func (f TokenFlow) Inspect(ctx context.Context, purpose, raw string) (TokenStatus, *TokenFlowRecord, error) {
	if f.Store == nil || f.Clock == nil {
		return TokenInvalid, nil, errors.New("invalid token flow configuration")
	}
	if raw == "" || oauth2.IsSecretPlaceholder(raw) {
		return TokenInvalid, nil, nil
	}
	hash := flowDigest(raw)
	r, err := f.Store.Get(ctx, hash)
	if err != nil {
		return TokenInvalid, nil, err
	}
	if r == nil || r.TokenHash != hash || r.Purpose != purpose || r.Subject == "" {
		return TokenInvalid, nil, nil
	}
	if r.ConsumedAt != nil {
		return TokenConsumed, nil, nil
	}
	if !f.Clock().Before(r.ExpiresAt) {
		return TokenExpired, nil, nil
	}
	return TokenValid, r, nil
}

// Consume returns the live record only to the caller that wins its atomic claim.
func (f TokenFlow) Consume(ctx context.Context, purpose, raw string) (*TokenFlowRecord, error) {
	status, r, err := f.Inspect(ctx, purpose, raw)
	if err != nil || status != TokenValid {
		return nil, err
	}
	now := f.Clock()
	if !now.Before(r.ExpiresAt) {
		return nil, nil
	}
	ok, err := f.Store.MarkConsumed(ctx, r.TokenHash, now)
	if err != nil || !ok {
		return nil, err
	}
	return r, nil
}

// MemoryTokenFlowStore is a process-local TokenFlowStore for development and
// tests. Consumed records are kept so Inspect can still answer consumed, and
// nothing is reclaimed. A database-backed store should purge records that are
// both consumed and past their expiry.
type MemoryTokenFlowStore struct {
	mu      sync.Mutex
	records map[string]TokenFlowRecord
}

// NewMemoryTokenFlowStore returns a process-local TokenFlowStore for
// development and tests.
func NewMemoryTokenFlowStore() *MemoryTokenFlowStore {
	return &MemoryTokenFlowStore{records: make(map[string]TokenFlowRecord)}
}

func cloneFlow(r TokenFlowRecord) TokenFlowRecord {
	if r.Data != nil {
		data := make(map[string]json.RawMessage, len(r.Data))
		for k, v := range r.Data {
			data[k] = bytes.Clone(v)
		}
		r.Data = data
	}
	if r.ConsumedAt != nil {
		r.ConsumedAt = new(*r.ConsumedAt)
	}
	return r
}
func (s *MemoryTokenFlowStore) put(ctx context.Context, r TokenFlowRecord, replace bool) error {
	if r.TokenHash == "" || r.Purpose == "" || r.Subject == "" {
		return errors.New("missing token hash, purpose or subject")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, exists := s.records[r.TokenHash]; exists {
		return errors.New("token hash already issued")
	}
	if replace {
		s.deletePending(r.Purpose, r.Subject)
	}
	s.records[r.TokenHash] = cloneFlow(r)
	return nil
}

// Save stores r, refusing a hash that already exists.
func (s *MemoryTokenFlowStore) Save(ctx context.Context, r TokenFlowRecord) error {
	return s.put(ctx, r, false)
}

// ReplacePending stores r and removes the subject's other unspent tokens for
// the same purpose.
func (s *MemoryTokenFlowStore) ReplacePending(ctx context.Context, r TokenFlowRecord) error {
	return s.put(ctx, r, true)
}

// Get returns the record for hash, or nil.
func (s *MemoryTokenFlowStore) Get(ctx context.Context, hash string) (*TokenFlowRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, ok := s.records[hash]
	if !ok {
		return nil, nil
	}
	r = cloneFlow(r)
	return &r, nil
}

// MarkConsumed spends hash once. It reports false when it was already spent or
// unknown.
func (s *MemoryTokenFlowStore) MarkConsumed(ctx context.Context, hash string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r, ok := s.records[hash]
	if !ok || r.ConsumedAt != nil {
		return false, nil
	}
	r.ConsumedAt = new(at)
	s.records[hash] = r
	return true, nil
}
func (s *MemoryTokenFlowStore) deletePending(purpose, subject string) {
	for k, r := range s.records {
		if r.Purpose == purpose && r.Subject == subject && r.ConsumedAt == nil {
			delete(s.records, k)
		}
	}
}

// DeleteBySubject removes every token of purpose for subject.
func (s *MemoryTokenFlowStore) DeleteBySubject(ctx context.Context, purpose, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.deletePending(purpose, subject)
	return nil
}
