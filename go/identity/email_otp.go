package identity

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/udibo/oauth2/go"
)

// OTPRecord is a stored one-time code. Only the code's hash is kept.
type OTPRecord struct {
	ID, Email, Purpose, CodeHash string
	// Subject binds a sign-in code to the local account it was issued to.
	Subject               string
	CreatedAt, ExpiresAt  time.Time
	Attempts, MaxAttempts int
}

// OTPStore keeps one-time codes. Consume and RecordAttempt must be atomic.
type OTPStore interface {
	Create(context.Context, OTPRecord) error
	FindActive(ctx context.Context, email, purpose string) (*OTPRecord, error)
	// RecordAttempt returns zero for an unknown ID, which must take the same
	// atomic persistence path as an existing ID rather than an in-process pre-check.
	RecordAttempt(ctx context.Context, id string) (int, error)
	// Consume atomically claims id and retires active records for the same
	// email and purpose created at or before its timestamp.
	Consume(ctx context.Context, id string) (bool, error)
	InvalidateByID(ctx context.Context, id string) error
	Invalidate(ctx context.Context, email, purpose string) error
}

// EmailOTPOptions configures NewEmailOTP. Zero values select 6 digits, 5
// attempts and a 10 minute lifetime.
type EmailOTPOptions struct {
	Store               OTPStore
	Clock               func() time.Time
	Digits, MaxAttempts int
	Lifetime            time.Duration
	// RateLimit admits a send for the supplied reference-format OTP rate key.
	RateLimit func(context.Context, string) error
}

// EmailOTP issues and verifies numeric one-time codes sent by email. Create one
// with NewEmailOTP.
type EmailOTP struct{ o EmailOTPOptions }

// IssuedOTP identifies an issued code without revealing it.
type IssuedOTP struct {
	ID        string
	ExpiresAt time.Time
}

// OTPStatus is the result of verifying a one-time code.
type OTPStatus string

const (
	// OTPSuccess reports a correct code, now spent.
	OTPSuccess OTPStatus = "success"
	// OTPInvalid reports a wrong or unknown code.
	OTPInvalid OTPStatus = "invalid"
	// OTPExpired reports a code past its lifetime.
	OTPExpired OTPStatus = "expired"
	// OTPLocked reports a code retired after too many wrong attempts.
	OTPLocked OTPStatus = "locked"
	// oauth2.NewVerifier uses a different opaque encoding, so this valid UUID
	// cannot identify a service-issued code.
	dummyOTPAttemptID = "00000000-0000-0000-0000-000000000000"
)

// NewEmailOTP checks o and applies its defaults.
func NewEmailOTP(o EmailOTPOptions) (*EmailOTP, error) {
	if o.Store == nil || o.Clock == nil || o.Digits < 0 || o.Digits > 128 || o.MaxAttempts < 0 || o.Lifetime < 0 {
		return nil, errors.New("invalid email OTP configuration")
	}
	if o.Digits == 0 {
		o.Digits = 6
	}
	if o.MaxAttempts == 0 {
		o.MaxAttempts = 5
	}
	if o.Lifetime == 0 {
		o.Lifetime = 10 * time.Minute
	}
	return &EmailOTP{o}, nil
}

// OTPRateKey returns the rate-limit key for sending a code to email for
// purpose, with the address case-folded.
func OTPRateKey(purpose, email string) string { return "otp:" + purpose + ":" + foldEmail(email) }
func otpHash(email, purpose, code string) string {
	return flowDigest(purpose + "\n" + email + "\n" + code)
}
func numericCode(digits int) string {
	result := make([]byte, 0, digits)
	var buf [32]byte
	for len(result) < digits {
		rand.Read(buf[:])
		for _, b := range buf {
			if b < 250 {
				result = append(result, '0'+b%10)
				if len(result) == digits {
					break
				}
			}
		}
	}
	return string(result)
}

// Request supplies the raw code only to deliver. A failed delivery invalidates
// just that issuance, preserving codes delivered by concurrent requests.
func (s *EmailOTP) Request(ctx context.Context, email, purpose string, deliver func(context.Context, string, IssuedOTP) error) (IssuedOTP, error) {
	return s.RequestForSubject(ctx, email, purpose, "", deliver)
}

// RequestForSubject issues a code bound to subject, the local account it is
// meant for: VerifyForSubject accepts it only with the same subject, and Verify
// only when subject is empty. Stores must persist OTPRecord.Subject.
func (s *EmailOTP) RequestForSubject(ctx context.Context, email, purpose, subject string, deliver func(context.Context, string, IssuedOTP) error) (IssuedOTP, error) {
	email = foldEmail(email)
	if email == "" || purpose == "" || strings.ContainsAny(email+purpose, "\r\n") || deliver == nil {
		return IssuedOTP{}, errors.New("invalid code request")
	}
	if limit := s.o.RateLimit; limit != nil {
		if err := limit(ctx, OTPRateKey(purpose, email)); err != nil {
			return IssuedOTP{}, err
		}
	}
	if err := s.o.Store.Invalidate(ctx, email, purpose); err != nil {
		return IssuedOTP{}, err
	}
	code := numericCode(s.o.Digits)
	now := s.o.Clock()
	issued := IssuedOTP{ID: oauth2.NewVerifier(), ExpiresAt: now.Add(s.o.Lifetime)}
	r := OTPRecord{ID: issued.ID, Subject: subject, Email: email, Purpose: purpose, CodeHash: otpHash(email, purpose, code), CreatedAt: now, ExpiresAt: issued.ExpiresAt, MaxAttempts: s.o.MaxAttempts}
	if err := s.o.Store.Create(ctx, r); err != nil {
		return IssuedOTP{}, err
	}
	if err := deliver(ctx, code, issued); err != nil {
		cleanup := s.o.Store.InvalidateByID(context.WithoutCancel(ctx), issued.ID)
		return IssuedOTP{}, &codeDeliveryError{error: errors.Join(err, cleanup), invalidated: cleanup == nil}
	}
	return issued, nil
}

// Verify checks code for email and purpose, spending it on success and counting
// a failed attempt otherwise.
func (s *EmailOTP) Verify(ctx context.Context, email, purpose, code string) (OTPStatus, error) {
	return s.VerifyForSubject(ctx, email, purpose, "", code)
}

// VerifyForSubject is Verify for a code issued by RequestForSubject. A code
// issued for another subject is refused as OTPInvalid, recording the same
// attempt as a missing code.
func (s *EmailOTP) VerifyForSubject(ctx context.Context, email, purpose, subject, code string) (OTPStatus, error) {
	email = foldEmail(email)
	code = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, code)
	hash := otpHash(email, purpose, code)
	r, err := s.o.Store.FindActive(ctx, email, purpose)
	if err != nil {
		return OTPInvalid, err
	}
	if r == nil || r.Subject != subject {
		if _, err := s.o.Store.RecordAttempt(ctx, dummyOTPAttemptID); err != nil {
			return OTPInvalid, err
		}
		_ = subtle.ConstantTimeCompare([]byte(hash), []byte(hash))
		return OTPInvalid, nil
	}
	if r.Email != email || r.Purpose != purpose || r.ID == "" || r.MaxAttempts < 1 {
		return OTPInvalid, errors.New("OTP store returned invalid record")
	}
	if !s.o.Clock().Before(r.ExpiresAt) {
		return OTPExpired, nil
	}
	n, err := s.o.Store.RecordAttempt(ctx, r.ID)
	if err != nil || n <= 0 {
		return OTPInvalid, err
	}
	if n <= r.MaxAttempts && subtle.ConstantTimeCompare([]byte(hash), []byte(r.CodeHash)) == 1 {
		if !s.o.Clock().Before(r.ExpiresAt) {
			return OTPExpired, nil
		}
		ok, err := s.o.Store.Consume(ctx, r.ID)
		if err != nil || !ok {
			return OTPInvalid, err
		}
		return OTPSuccess, nil
	}
	if n >= r.MaxAttempts {
		if err := s.o.Store.Invalidate(ctx, email, purpose); err != nil {
			return OTPInvalid, err
		}
		return OTPLocked, nil
	}
	return OTPInvalid, nil
}

type otpPair struct{ email, purpose string }

// MemoryOTPStore is a process-local OTPStore for development and tests.
// Records are lost on restart and spent or expired ones are never reclaimed;
// back the contract with a database in production.
type MemoryOTPStore struct {
	oneActive bool
	mu        sync.Mutex
	records   map[string]OTPRecord
	// Insertion order breaks equal-timestamp ties in favor of the newest send.
	active map[otpPair][]string
}

// NewMemoryOTPStore returns a process-local OTPStore for development and tests.
func NewMemoryOTPStore() *MemoryOTPStore {
	return &MemoryOTPStore{records: make(map[string]OTPRecord), active: make(map[otpPair][]string)}
}

// NewSingleCodeOTPStore makes each send replace the active code for that
// email and purpose. A failed later delivery cannot reactivate an older code.
func NewSingleCodeOTPStore() *MemoryOTPStore {
	s := NewMemoryOTPStore()
	s.oneActive = true
	return s
}

// Create stores r.
func (s *MemoryOTPStore) Create(ctx context.Context, r OTPRecord) error {
	if r.ID == "" || r.Email == "" || r.Purpose == "" || r.CodeHash == "" || r.Attempts < 0 || r.MaxAttempts < 1 {
		return errors.New("invalid OTP record")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := s.records[r.ID]; ok {
		return errors.New("duplicate OTP ID")
	}
	s.records[r.ID] = r
	k := otpPair{r.Email, r.Purpose}
	ids := s.active[k]
	if s.oneActive {
		ids = ids[:0]
	}
	s.active[k] = append(ids, r.ID)
	return nil
}

// FindActive returns the newest unexpired, unspent code for email and purpose,
// or nil.
func (s *MemoryOTPStore) FindActive(ctx context.Context, email, purpose string) (*OTPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var latest OTPRecord
	for _, id := range s.active[otpPair{email, purpose}] {
		r := s.records[id]
		if latest.ID == "" || !r.CreatedAt.Before(latest.CreatedAt) {
			latest = r
		}
	}
	if latest.ID == "" {
		return nil, nil
	}
	return &latest, nil
}

// RecordAttempt counts a failed attempt on id and returns the new count.
func (s *MemoryOTPStore) RecordAttempt(ctx context.Context, id string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	r, ok := s.records[id]
	if !ok {
		return 0, nil
	}
	if r.Attempts == math.MaxInt {
		return 0, errors.New("OTP count exhausted")
	}
	r.Attempts++
	s.records[id] = r
	return r.Attempts, nil
}
func (s *MemoryOTPStore) deactivate(ctx context.Context, id string, older bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r, ok := s.records[id]
	if !ok {
		return false, nil
	}
	key := otpPair{r.Email, r.Purpose}
	ids := s.active[key]
	if !slices.Contains(ids, id) {
		return false, nil
	}
	ids = slices.DeleteFunc(ids, func(other string) bool { return other == id || older && !s.records[other].CreatedAt.After(r.CreatedAt) })
	if len(ids) == 0 {
		delete(s.active, key)
	} else {
		s.active[key] = ids
	}
	return true, nil
}

// Consume implements OTPStore.
func (s *MemoryOTPStore) Consume(ctx context.Context, id string) (bool, error) {
	return s.deactivate(ctx, id, true)
}

// InvalidateByID retires the code id.
func (s *MemoryOTPStore) InvalidateByID(ctx context.Context, id string) error {
	_, err := s.deactivate(ctx, id, false)
	return err
}

// Invalidate retires every active code for email and purpose.
func (s *MemoryOTPStore) Invalidate(ctx context.Context, email, purpose string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.active, otpPair{email, purpose})
	return nil
}

// Keep the delivery and cleanup outcome distinct from store mint failures.
type codeDeliveryError struct {
	error
	invalidated bool
}

func (e *codeDeliveryError) Unwrap() error { return e.error }
