package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"github.com/udibo/oauth2/go"
	"slices"
	"sync"
)

// MemoryMFAStore is a process-local adapter for development and tests.
type MemoryMFAStore struct {
	mu       sync.Mutex
	records  map[string]TOTPRecord
	recovery map[string][]string
}

// NewMemoryMFAStore returns an empty store.
func NewMemoryMFAStore() *MemoryMFAStore {
	return &MemoryMFAStore{records: map[string]TOTPRecord{}, recovery: map[string][]string{}}
}

// GetTOTP implements MFAStore and EnrollmentStore.
func (s *MemoryMFAStore) GetTOTP(ctx context.Context, user string) (*TOTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, ok := s.records[user]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

// SetPendingTOTP implements MFAStore.
func (s *MemoryMFAStore) SetPendingTOTP(ctx context.Context, user, secret string) error {
	if user == "" || secret == "" {
		return errors.New("missing user or pending secret")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	r, ok := s.records[user]
	if !ok {
		r.LastStep = -1
	}
	r.Pending = oauth2.MustSecret(secret)
	s.records[user] = r
	return nil
}

// ActivateTOTP implements MFAStore.
func (s *MemoryMFAStore) ActivateTOTP(ctx context.Context, user, secret string, step int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r, ok := s.records[user]
	if !ok || step < 0 || secret == "" || subtle.ConstantTimeCompare([]byte(r.Pending.Expose()), []byte(secret)) != 1 {
		return false, nil
	}
	s.records[user] = TOTPRecord{Secret: oauth2.MustSecret(secret), LastStep: step}
	return true, nil
}

// AdvanceTOTP implements MFAStore and EnrollmentStore.
func (s *MemoryMFAStore) AdvanceTOTP(ctx context.Context, user, secret string, step int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r, ok := s.records[user]
	if !ok || secret == "" || subtle.ConstantTimeCompare([]byte(r.Secret.Expose()), []byte(secret)) != 1 || step <= r.LastStep {
		return false, nil
	}
	r.LastStep = step
	s.records[user] = r
	return true, nil
}

// ClearTOTP implements MFAStore.
func (s *MemoryMFAStore) ClearTOTP(ctx context.Context, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.records, user)
	return nil
}

// RecoveryHashes implements MFAStore.
func (s *MemoryMFAStore) RecoveryHashes(ctx context.Context, user string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return slices.Clone(s.recovery[user]), nil
}

// SetRecoveryHashes implements MFAStore.
func (s *MemoryMFAStore) SetRecoveryHashes(ctx context.Context, user string, hashes []string) error {
	if user == "" {
		return errors.New("missing recovery user")
	}
	if err := validateHashes(hashes); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(hashes) == 0 {
		delete(s.recovery, user)
	} else {
		s.recovery[user] = slices.Clone(hashes)
	}
	return nil
}

// ConsumeRecoveryHash implements MFAStore.
func (s *MemoryMFAStore) ConsumeRecoveryHash(ctx context.Context, user, hash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	list := s.recovery[user]
	found, ok := matchRecoveryHash(hash, list)
	if !ok {
		return false, nil
	}
	s.recovery[user] = slices.Delete(list, found, found+1)
	return true, nil
}

func validateHashes(hashes []string) error {
	// Reject duplicates, which would allow reusing a supposedly single-use code.
	seen := map[string]bool{}
	for _, h := range hashes {
		if h == "" || seen[h] {
			return errors.New("missing or repeated recovery hash")
		}
		seen[h] = true
	}
	return nil
}

// StartMFA implements EnrollmentStore.
func (s *MemoryMFAStore) StartMFA(ctx context.Context, user, secret string) error {
	if secret == "" || user == "" {
		return errors.New("missing user or pending secret")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.records[user].Secret.Expose() != "" {
		return &AccountError{Code: "mfa_already_enrolled"}
	}
	s.records[user] = TOTPRecord{Pending: oauth2.MustSecret(secret), LastStep: -1}
	return nil
}

// ConfirmMFA implements EnrollmentStore.
func (s *MemoryMFAStore) ConfirmMFA(ctx context.Context, user, secret string, step int64, hashes []string) (bool, error) {
	if err := validateHashes(hashes); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r := s.records[user]
	if user == "" || secret == "" || step < 0 || len(hashes) == 0 || r.Secret.Expose() != "" || subtle.ConstantTimeCompare([]byte(r.Pending.Expose()), []byte(secret)) != 1 {
		return false, nil
	}
	s.records[user] = TOTPRecord{Secret: oauth2.MustSecret(secret), LastStep: step}
	s.recovery[user] = slices.Clone(hashes)
	return true, nil
}

// RotateRecoveryHashes implements EnrollmentStore.
func (s *MemoryMFAStore) RotateRecoveryHashes(ctx context.Context, user, secret string, hashes []string) (bool, error) {
	if err := validateHashes(hashes); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if user == "" || secret == "" || len(hashes) == 0 || subtle.ConstantTimeCompare([]byte(s.records[user].Secret.Expose()), []byte(secret)) != 1 {
		return false, nil
	}
	s.recovery[user] = slices.Clone(hashes)
	return true, nil
}

// SpendRecoveryHash implements EnrollmentStore.
func (s *MemoryMFAStore) SpendRecoveryHash(ctx context.Context, user, secret, hash string) (int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	if user == "" || secret == "" || subtle.ConstantTimeCompare([]byte(s.records[user].Secret.Expose()), []byte(secret)) != 1 {
		return 0, false, nil
	}
	list := s.recovery[user]
	i, ok := matchRecoveryHash(hash, list)
	if !ok {
		return 0, false, nil
	}
	s.recovery[user] = slices.Delete(list, i, i+1)
	return len(s.recovery[user]), true, nil
}

// DisableMFA implements EnrollmentStore.
func (s *MemoryMFAStore) DisableMFA(ctx context.Context, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.records, user)
	delete(s.recovery, user)
	return nil
}
