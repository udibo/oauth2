package identity

import (
	"context"
	"errors"
	"github.com/udibo/oauth2/go"
	"time"
)

// EnrollmentStore keeps each credential transition and its recovery codes in
// one transaction. StartMFA refuses an active enrollment. ConfirmMFA requires
// the same pending secret and an inactive credential. RotateRecoveryHashes
// and SpendRecoveryHash require the same active secret. DisableMFA removes
// pending, active and recovery credentials together.
type EnrollmentStore interface {
	GetTOTP(context.Context, string) (*TOTPRecord, error)
	AdvanceTOTP(ctx context.Context, user, secret string, step int64) (bool, error)
	StartMFA(ctx context.Context, user, secret string) error
	ConfirmMFA(ctx context.Context, user, secret string, step int64, hashes []string) (bool, error)
	RotateRecoveryHashes(ctx context.Context, user, secret string, hashes []string) (bool, error)
	SpendRecoveryHash(ctx context.Context, user, secret, hash string) (remaining int, spent bool, err error)
	DisableMFA(context.Context, string) error
}

// RateLimiter counts attempts per key. DefaultRateLimiter satisfies it.
type RateLimiter interface {
	Check(context.Context, string) (RateLimitResult, error)
	Reset(context.Context, string) error
}

// MFAEvent reports an MFA change or verification for audit logs. It never
// carries a code or secret.
type MFAEvent struct {
	Type, UserID, Method, Reason string
	RemainingRecoveryCodes       int
	// RetryAfter and Enforced describe an mfa.verify.rate_limited event:
	// the time left in the window and whether the attempt was refused.
	RetryAfter time.Duration
	Enforced   bool
}

// MFAOptions configures NewMFAService. Store and Clock are required.
type MFAOptions struct {
	Store EnrollmentStore
	Clock func() time.Time
	TOTP  TOTP
	// A nil window accepts one adjacent time step on either side.
	Window            *int
	RecoveryCodeCount int
	// Limiter counts verify attempts per user. When nil, a process-local
	// limiter allows ten per fifteen minutes; pass one over a shared store
	// behind a load balancer.
	Limiter RateLimiter
	// LogOnly emits rate-limit events and admits the attempt, also when the
	// limiter's store fails.
	LogOnly bool
	OnEvent func(context.Context, MFAEvent)
}

// MFAService enrolls, verifies and removes TOTP and recovery codes. Create one
// with NewMFAService.
type MFAService struct {
	o      MFAOptions
	window int
}

// NewMFAService checks o. It defaults to 10 recovery codes, a one-step window
// and a process-local limiter of ten attempts per fifteen minutes.
func NewMFAService(o MFAOptions) (*MFAService, error) {
	if o.Store == nil || o.Clock == nil || o.RecoveryCodeCount < 0 {
		return nil, errors.New("MFA requires a store, a clock and a nonnegative recovery code count")
	}
	if _, err := o.TOTP.params(); err != nil {
		return nil, err
	}
	if o.Limiter == nil {
		o.Limiter = DefaultRateLimiter{Store: NewMemoryRateLimitStore(), Clock: o.Clock}
	}
	w := 1
	if o.Window != nil {
		w = *o.Window
	}
	if w < 0 || w > 10 {
		return nil, errors.New("invalid TOTP window")
	}
	if o.RecoveryCodeCount == 0 {
		o.RecoveryCodeCount = 10
	}
	return &MFAService{o: o, window: w}, nil
}

// MFAEnrollment is a started enrollment: the secret and its otpauth URI, to
// show as a QR code.
type MFAEnrollment struct{ Secret, ProvisioningURI oauth2.Secret }

// MFAConfirmation reports whether enrollment was confirmed and carries the
// recovery codes to show once.
type MFAConfirmation struct {
	Confirmed     bool
	RecoveryCodes []oauth2.Secret
}

// MFAMethod is the factor a verification used.
type MFAMethod string

const (
	// FactorTOTP is an authenticator app code.
	FactorTOTP MFAMethod = "totp"
	// FactorRecovery is a recovery code.
	FactorRecovery MFAMethod = "recovery"
)

// MFAVerification is the result of Verify. Reason says why it failed, for logs
// only.
type MFAVerification struct {
	Valid                  bool
	Method                 MFAMethod
	Reason                 string
	RemainingRecoveryCodes int
}

// MFAStatus is a user's TOTP enrollment state.
type MFAStatus string

const (
	// MFANone means no TOTP is set up.
	MFANone MFAStatus = "none"
	// MFAPending means enrollment started but was not confirmed.
	MFAPending MFAStatus = "pending"
	// MFAActive means TOTP is required.
	MFAActive MFAStatus = "active"
)

// Status reports whether the user has no TOTP, a pending enrollment, or an
// active one.
func (s *MFAService) Status(ctx context.Context, user string) (MFAStatus, error) {
	if user == "" {
		return "", errors.New("missing MFA user")
	}
	r, err := s.o.Store.GetTOTP(ctx, user)
	if err != nil {
		return "", err
	}
	if r != nil && r.Secret.Expose() != "" {
		return MFAActive, nil
	}
	if r != nil && r.Pending.Expose() != "" {
		return MFAPending, nil
	}
	return MFANone, nil
}

// StartEnrollment creates a pending TOTP secret and returns it with an otpauth
// provisioning URI for issuer and account.
func (s *MFAService) StartEnrollment(ctx context.Context, user, issuer, account string) (*MFAEnrollment, error) {
	if user == "" {
		return nil, errors.New("missing MFA user")
	}
	secret := NewTOTPSecret()
	uri, err := s.o.TOTP.ProvisioningURI(secret, issuer, account)
	if err != nil {
		return nil, err
	}
	if err := s.o.Store.StartMFA(ctx, user, secret); err != nil {
		return nil, err
	}
	return &MFAEnrollment{oauth2.MustSecret(secret), oauth2.MustSecret(uri)}, nil
}

func (s *MFAService) emit(ctx context.Context, event MFAEvent) {
	if s.o.OnEvent != nil {
		// Auditing cannot reverse a committed credential change.
		defer func() { _ = recover() }()
		s.o.OnEvent(ctx, event)
	}
}
func (s *MFAService) admit(ctx context.Context, user string) error {
	if user == "" {
		return errors.New("missing MFA user")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.o.Limiter == nil {
		return nil
	}
	r, err := s.o.Limiter.Check(ctx, "mfa:verify:"+user)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return limiterFailure(&AccountError{Code: "rate_limited", Cause: err}, s.o.LogOnly)
	}
	if r.Allowed {
		return nil
	}
	s.emit(ctx, MFAEvent{Type: "mfa.verify.rate_limited", UserID: user, RetryAfter: r.RetryAfter, Enforced: !s.o.LogOnly})
	if s.o.LogOnly {
		return nil
	}
	return &AccountError{Code: "rate_limited", RetryAfter: r.RetryAfter}
}
func (s *MFAService) reset(ctx context.Context, user string) {
	if s.o.Limiter != nil {
		_ = s.o.Limiter.Reset(ctx, "mfa:verify:"+user)
	}
}
func (s *MFAService) recoverySet() ([]oauth2.Secret, []string, error) {
	codes, err := NewRecoveryCodes(s.o.RecoveryCodeCount)
	if err != nil {
		return nil, nil, err
	}
	plain, hashes := make([]oauth2.Secret, len(codes)), make([]string, len(codes))
	for i, c := range codes {
		plain[i], hashes[i] = c.Code, c.Hash
	}
	return plain, hashes, nil
}
func (s *MFAService) match(secret, code string) (int64, bool, error) {
	key, err := DecodeTOTPSecret(secret)
	if err != nil {
		return 0, false, err
	}
	return s.o.TOTP.Match(key, code, s.o.Clock(), s.window)
}

// ConfirmEnrollment activates the pending secret when code matches and returns
// new recovery codes. Attempts are rate limited.
func (s *MFAService) ConfirmEnrollment(ctx context.Context, user, code string) (MFAConfirmation, error) {
	if err := s.admit(ctx, user); err != nil {
		return MFAConfirmation{}, err
	}
	r, err := s.o.Store.GetTOTP(ctx, user)
	if err != nil || r == nil {
		return MFAConfirmation{}, err
	}
	if r.Secret.Expose() != "" {
		return MFAConfirmation{}, &AccountError{Code: "mfa_already_enrolled"}
	}
	if r.Pending.Expose() == "" {
		return MFAConfirmation{}, nil
	}
	step, ok, err := s.match(r.Pending.Expose(), code)
	if err != nil || !ok {
		return MFAConfirmation{}, err
	}
	plain, hashes, err := s.recoverySet()
	if err != nil {
		return MFAConfirmation{}, err
	}
	ok, err = s.o.Store.ConfirmMFA(ctx, user, r.Pending.Expose(), step, hashes)
	if err != nil || !ok {
		return MFAConfirmation{}, err
	}
	s.reset(ctx, user)
	s.emit(ctx, MFAEvent{Type: "mfa.enrollment.confirmed", UserID: user})
	return MFAConfirmation{true, plain}, nil
}

// Verify accepts either factor when method is empty. A successful result has
// already spent the matching TOTP step or recovery hash.
func (s *MFAService) Verify(ctx context.Context, user, code string, method MFAMethod) (MFAVerification, error) {
	if method != "" && method != FactorTOTP && method != FactorRecovery {
		return MFAVerification{}, errors.New("invalid MFA method")
	}
	if err := s.admit(ctx, user); err != nil {
		return MFAVerification{}, err
	}
	r, err := s.o.Store.GetTOTP(ctx, user)
	if err != nil {
		return MFAVerification{}, err
	}
	result := MFAVerification{Reason: "invalid"}
	if r != nil && r.Secret.Expose() != "" {
		if method != FactorRecovery {
			step, match, err := s.match(r.Secret.Expose(), code)
			if err != nil {
				return MFAVerification{}, err
			}
			if match {
				spent, err := s.o.Store.AdvanceTOTP(ctx, user, r.Secret.Expose(), step)
				if err != nil {
					return MFAVerification{}, err
				}
				if spent {
					result = MFAVerification{Valid: true, Method: FactorTOTP}
				} else {
					result.Reason = "replayed"
				}
			}
		}
		if method != FactorTOTP && !result.Valid && result.Reason != "replayed" && len(NormalizeRecoveryCode(code)) == RecoveryCodeLength {
			left, spent, err := s.o.Store.SpendRecoveryHash(ctx, user, r.Secret.Expose(), RecoveryHash(code))
			if err != nil {
				return MFAVerification{}, err
			}
			if spent {
				result = MFAVerification{Valid: true, Method: FactorRecovery, RemainingRecoveryCodes: left}
			}
		}
	}
	event := MFAEvent{Type: "mfa.verify.failed", UserID: user, Reason: result.Reason}
	if result.Valid {
		s.reset(ctx, user)
		event = MFAEvent{Type: "mfa.verify.succeeded", UserID: user, Method: string(result.Method), RemainingRecoveryCodes: result.RemainingRecoveryCodes}
	}
	s.emit(ctx, event)
	return result, nil
}

// RegenerateRecoveryCodes replaces the user's recovery codes and returns the
// new ones.
func (s *MFAService) RegenerateRecoveryCodes(ctx context.Context, user string) ([]oauth2.Secret, error) {
	if user == "" {
		return nil, errors.New("missing MFA user")
	}
	r, err := s.o.Store.GetTOTP(ctx, user)
	if err != nil {
		return nil, err
	}
	if r == nil || r.Secret.Expose() == "" {
		return nil, &AccountError{Code: "mfa_not_enrolled"}
	}
	plain, hashes, err := s.recoverySet()
	if err != nil {
		return nil, err
	}
	replaced, err := s.o.Store.RotateRecoveryHashes(ctx, user, r.Secret.Expose(), hashes)
	if err != nil {
		return nil, err
	}
	if !replaced {
		return nil, &AccountError{Code: "mfa_not_enrolled"}
	}
	s.emit(ctx, MFAEvent{Type: "mfa.recovery_codes.regenerated", UserID: user})
	return plain, nil
}

// Disable removes the user's TOTP secret and recovery codes.
func (s *MFAService) Disable(ctx context.Context, user string) error {
	if user == "" {
		return errors.New("missing MFA user")
	}
	if err := s.o.Store.DisableMFA(ctx, user); err != nil {
		return err
	}
	s.emit(ctx, MFAEvent{Type: "mfa.disabled", UserID: user})
	return nil
}
