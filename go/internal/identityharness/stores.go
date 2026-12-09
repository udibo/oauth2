package identityharness

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

type profile struct{ Login, Email string }

type user struct{ ID, Login, Email string }

func (u user) UserID() string { return u.ID }

type userRecord struct {
	user       user
	credential *identity.PasswordCredential
	legacy     *string
	verified   bool
}

// users is the harness's in-memory UserStore. Every method passes through
// its users.<method> fault point first.
type users struct {
	mu          sync.Mutex
	next        int
	byID        map[string]*userRecord
	sessions    map[string]string
	nextSession int
	failReset   string
	hit         func(context.Context, string) (bool, error)
}

func newUsers() *users {
	return &users{byID: map[string]*userRecord{}, sessions: map[string]string{}}
}

// startSession records a live session for the user, for the user-store
// contract's revocation cases.
func (s *users) startSession(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextSession++
	key := "session-" + strconv.Itoa(s.nextSession)
	s.sessions[key] = id
	return key
}

func (s *users) sessionLive(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sessions[key]
	return ok
}

func (s *users) enter(ctx context.Context, point string) error {
	_, err := s.hit(ctx, "users."+point)
	return err
}

func (s *users) find(match func(user) bool) (user, bool) {
	for _, r := range s.byID {
		if match(r.user) {
			return r.user, true
		}
	}
	return user{}, false
}

// peek reads a user's stored state around the fault points, so inspecting
// state never trips or uses up a fault armed for the scenario.
func (s *users) peek(id string) (cred *identity.PasswordCredential, legacy, verified bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return nil, false, false
	}
	return r.credential, r.legacy != nil, r.verified
}

// clashes reports whether a new login or email would reach u as a sign-in
// identifier.
func clashes(u user, login, email string) bool {
	if u.Login == login {
		return true
	}
	for _, v := range []string{login, email} {
		if v != "" && (v == u.Login || v == u.Email) {
			return true
		}
	}
	return false
}

// seed adds a user with no password credential, around the fault points.
func (s *users) seed(login, email string, legacy *string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.find(func(u user) bool { return clashes(u, login, email) }); taken {
		return "", false
	}
	s.next++
	u := user{ID: "user-" + strconv.Itoa(s.next), Login: login, Email: email}
	s.byID[u.ID] = &userRecord{user: u, legacy: legacy}
	return u.ID, true
}

// byLogin reads the user with a login, around the fault points.
func (s *users) byLogin(login string) (user, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.find(func(u user) bool { return u.Login == login })
}

func (s *users) Create(ctx context.Context, p profile, c identity.PasswordCredential) (user, error) {
	if err := s.enter(ctx, "create"); err != nil {
		return user{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.find(func(u user) bool { return clashes(u, p.Login, p.Email) }); taken {
		return user{}, &identity.AccountError{Code: "identifier_taken"}
	}
	s.next++
	u := user{ID: "user-" + strconv.Itoa(s.next), Login: p.Login, Email: p.Email}
	s.byID[u.ID] = &userRecord{user: u, credential: &c}
	return u, nil
}

func (s *users) FindByIdentifier(ctx context.Context, id string) (user, bool, error) {
	if err := s.enter(ctx, "find_by_identifier"); err != nil {
		return user{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.find(func(u user) bool { return u.Login == id || (u.Email != "" && u.Email == id) })
	return u, ok, nil
}

func (s *users) FindByEmail(ctx context.Context, email string) (user, bool, error) {
	if err := s.enter(ctx, "find_by_email"); err != nil {
		return user{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.find(func(u user) bool { return u.Email != "" && u.Email == email })
	return u, ok, nil
}

func (s *users) EmailOf(ctx context.Context, u user) (string, error) {
	if err := s.enter(ctx, "email_of"); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[u.ID]; ok {
		return r.user.Email, nil
	}
	return "", nil
}

func (s *users) GetCredential(ctx context.Context, id string) (*identity.PasswordCredential, error) {
	if err := s.enter(ctx, "get_credential"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok && r.credential != nil {
		c := *r.credential
		return &c, nil
	}
	return nil, nil
}

func (s *users) SetCredential(ctx context.Context, id string, c identity.PasswordCredential) error {
	if err := s.enter(ctx, "set_credential"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok {
		r.credential = &c
	}
	return nil
}

func (s *users) ReplaceCredential(ctx context.Context, id string, expected *identity.PasswordCredential, next identity.PasswordCredential, imported *string) (bool, error) {
	if err := s.enter(ctx, "replace_credential"); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok || !reflect.DeepEqual(r.credential, expected) {
		return false, nil
	}
	if imported != nil {
		if r.legacy == nil || *r.legacy != *imported {
			return false, nil
		}
		r.legacy = nil
	}
	r.credential = &next
	return true, nil
}

func (s *users) ResetCredential(ctx context.Context, id string, c identity.PasswordCredential) (int, error) {
	if err := s.enter(ctx, "reset_credential"); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return 0, nil
	}
	if s.failReset != "" {
		step := s.failReset
		s.failReset = ""
		return 0, errors.New("injected " + step + " failure")
	}
	n := 0
	for key, owner := range s.sessions {
		if owner == id {
			delete(s.sessions, key)
			n++
		}
	}
	r.credential, r.legacy = &c, nil
	return n, nil
}

func (s *users) MarkEmailVerified(ctx context.Context, id string, issuedFor *string) error {
	if err := s.enter(ctx, "mark_email_verified"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok && (issuedFor == nil || *issuedFor == r.user.Email) {
		r.verified = true
	}
	return nil
}

func (s *users) GetLegacyCredential(ctx context.Context, id string) (*string, error) {
	if err := s.enter(ctx, "get_legacy_credential"); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok && r.legacy != nil {
		v := *r.legacy
		return &v, nil
	}
	return nil, nil
}

func (s *users) ClearLegacyCredential(ctx context.Context, id string) error {
	if err := s.enter(ctx, "clear_legacy_credential"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok {
		r.legacy = nil
	}
	return nil
}

// lockStore passes each LockoutStore method through its fault point.
type lockStore struct {
	*identity.MemoryLockoutStore
	st *state
}

func (s *lockStore) Get(ctx context.Context, u string, now time.Time) (identity.LockoutRecord, bool, error) {
	if _, err := s.st.hit(ctx, "lockout_store.get"); err != nil {
		return identity.LockoutRecord{}, false, err
	}
	return s.MemoryLockoutStore.Get(ctx, u, now)
}

func (s *lockStore) Increment(ctx context.Context, u string, now time.Time) (identity.LockoutRecord, error) {
	if _, err := s.st.hit(ctx, "lockout_store.increment"); err != nil {
		return identity.LockoutRecord{}, err
	}
	return s.MemoryLockoutStore.Increment(ctx, u, now)
}

func (s *lockStore) Lock(ctx context.Context, u string, observed int, until, now time.Time) (time.Time, error) {
	refused, err := s.st.hit(ctx, "lockout_store.lock")
	if err != nil || refused {
		return time.Time{}, err
	}
	return s.MemoryLockoutStore.Lock(ctx, u, observed, until, now)
}

func (s *lockStore) Release(ctx context.Context, u string, max int, now time.Time) error {
	if _, err := s.st.hit(ctx, "lockout_store.release"); err != nil {
		return err
	}
	return s.MemoryLockoutStore.Release(ctx, u, max, now)
}

func (s *lockStore) Clear(ctx context.Context, u string) error {
	if _, err := s.st.hit(ctx, "lockout_store.clear"); err != nil {
		return err
	}
	return s.MemoryLockoutStore.Clear(ctx, u)
}

// rateStore passes each RateLimitStore method through its fault point.
// tokenStore wraps the memory token store with the token_store fault points.
type tokenStore struct {
	*identity.MemoryTokenFlowStore
	st *state
}

func (s *tokenStore) Save(ctx context.Context, r identity.TokenFlowRecord) error {
	if _, err := s.st.hit(ctx, "token_store.save"); err != nil {
		return err
	}
	return s.MemoryTokenFlowStore.Save(ctx, r)
}

func (s *tokenStore) Get(ctx context.Context, hash string) (*identity.TokenFlowRecord, error) {
	if _, err := s.st.hit(ctx, "token_store.get"); err != nil {
		return nil, err
	}
	return s.MemoryTokenFlowStore.Get(ctx, hash)
}

func (s *tokenStore) MarkConsumed(ctx context.Context, hash string, at time.Time) (bool, error) {
	if _, err := s.st.hit(ctx, "token_store.mark_consumed"); err != nil {
		return false, err
	}
	return s.MemoryTokenFlowStore.MarkConsumed(ctx, hash, at)
}

func (s *tokenStore) DeleteBySubject(ctx context.Context, purpose, subject string) error {
	if _, err := s.st.hit(ctx, "token_store.delete_by_subject"); err != nil {
		return err
	}
	return s.MemoryTokenFlowStore.DeleteBySubject(ctx, purpose, subject)
}

func (s *tokenStore) ReplacePending(ctx context.Context, r identity.TokenFlowRecord) error {
	if _, err := s.st.hit(ctx, "token_store.replace_pending"); err != nil {
		return err
	}
	return s.MemoryTokenFlowStore.ReplacePending(ctx, r)
}

type rateStore struct {
	*identity.MemoryRateLimitStore
	st *state
}

func (s *rateStore) Increment(ctx context.Context, key string, window time.Duration, now time.Time) (identity.RateBucket, error) {
	if _, err := s.st.hit(ctx, "rate_store.increment"); err != nil {
		return identity.RateBucket{}, err
	}
	return s.MemoryRateLimitStore.Increment(ctx, key, window, now)
}

func (s *rateStore) Reset(ctx context.Context, key string) error {
	if _, err := s.st.hit(ctx, "rate_store.reset"); err != nil {
		return err
	}
	return s.MemoryRateLimitStore.Reset(ctx, key)
}

// mfaStore maps the MFA store's writes onto the semantic fault points:
// confirm (the write that activates an enrollment), rotate_recovery,
// advance, spend_recovery, disable and get.
type mfaStore struct {
	*identity.MemoryMFAStore
	st *state
}

func (s *mfaStore) GetTOTP(ctx context.Context, u string) (*identity.TOTPRecord, error) {
	if _, err := s.st.hit(ctx, "mfa_store.get"); err != nil {
		return nil, err
	}
	return s.MemoryMFAStore.GetTOTP(ctx, u)
}

func (s *mfaStore) AdvanceTOTP(ctx context.Context, u, secret string, step int64) (bool, error) {
	if _, err := s.st.hit(ctx, "mfa_store.advance"); err != nil {
		return false, err
	}
	return s.MemoryMFAStore.AdvanceTOTP(ctx, u, secret, step)
}

func (s *mfaStore) ConfirmMFA(ctx context.Context, u, secret string, step int64, hashes []string) (bool, error) {
	if _, err := s.st.hit(ctx, "mfa_store.confirm"); err != nil {
		return false, err
	}
	return s.MemoryMFAStore.ConfirmMFA(ctx, u, secret, step, hashes)
}

func (s *mfaStore) RotateRecoveryHashes(ctx context.Context, u, secret string, hashes []string) (bool, error) {
	if _, err := s.st.hit(ctx, "mfa_store.rotate_recovery"); err != nil {
		return false, err
	}
	return s.MemoryMFAStore.RotateRecoveryHashes(ctx, u, secret, hashes)
}

func (s *mfaStore) SpendRecoveryHash(ctx context.Context, u, secret, hash string) (int, bool, error) {
	if _, err := s.st.hit(ctx, "mfa_store.spend_recovery"); err != nil {
		return 0, false, err
	}
	return s.MemoryMFAStore.SpendRecoveryHash(ctx, u, secret, hash)
}

func (s *mfaStore) DisableMFA(ctx context.Context, u string) error {
	if _, err := s.st.hit(ctx, "mfa_store.disable"); err != nil {
		return err
	}
	return s.MemoryMFAStore.DisableMFA(ctx, u)
}

// identityEvent serialises an IdentityEvent with canonical field names,
// leaving out zero values except where a type always carries the field.
func identityEvent(e identity.IdentityEvent) map[string]any {
	out := map[string]any{"type": e.Kind}
	put := func(key string, v any, zero bool) {
		if !zero {
			out[key] = v
		}
	}
	put("user_id", e.UserID, e.UserID == "")
	put("identifier", e.Identifier, e.Identifier == "" && !withIdentifier[e.Kind])
	put("email", e.Email, e.Email == "")
	put("reason", string(e.Reason), e.Reason == "")
	put("flow", e.Flow, e.Flow == "")
	put("hook", e.Hook, e.Hook == "")
	put("error", e.Error, e.Error == "")
	put("verifier_id", e.VerifierID, e.VerifierID == "")
	put("retry_after_ms", e.RetryAfter.Milliseconds(), e.RetryAfter == 0 && !alwaysRetry[e.Kind])
	put("failures", e.Failures, e.Failures == 0 && e.Kind != "lockout")
	put("sessions_revoked", e.SessionsRevoked, e.SessionsRevoked == 0 && e.Kind != "password_reset.completed")
	put("locked_until_ms", ms(e.LockedUntil), e.LockedUntil.IsZero())
	put("invalidated", e.Invalidated, !e.Invalidated && e.Kind != "delivery.failed")
	put("enforced", e.Enforced, !e.Enforced && !alwaysEnforced[e.Kind])
	return out
}

var alwaysRetry = map[string]bool{"sign_in.rate_limited": true}

// withIdentifier lists the events identity-ops.yaml gives a required
// identifier, which an empty identifier must not drop.
var withIdentifier = map[string]bool{"sign_in.succeeded": true, "sign_in.failed": true, "sign_in.rate_limited": true, "sign_in.locked": true, "lockout": true}

var alwaysEnforced = map[string]bool{"sign_in.rate_limited": true, "sign_in.locked": true, "lockout": true}

// mfaEvent serialises an MFAEvent with canonical field names.
func mfaEvent(e identity.MFAEvent) map[string]any {
	out := map[string]any{"type": e.Type, "user_id": e.UserID}
	if e.Method != "" {
		out["method"] = e.Method
	}
	if e.Reason != "" {
		out["reason"] = e.Reason
	}
	if e.Method == string(identity.FactorRecovery) || e.RemainingRecoveryCodes != 0 {
		out["remaining_recovery_codes"] = e.RemainingRecoveryCodes
	}
	if e.Type == "mfa.verify.rate_limited" || e.RetryAfter != 0 || e.Enforced {
		out["retry_after_ms"] = e.RetryAfter.Milliseconds()
		out["enforced"] = e.Enforced
	}
	return out
}

// otpStore passes each OTP store method through its fault point.
type otpStore struct {
	*identity.MemoryOTPStore
	st *state
}

func (s *otpStore) Create(ctx context.Context, r identity.OTPRecord) error {
	if _, err := s.st.hit(ctx, "otp_store.create"); err != nil {
		return err
	}
	return s.MemoryOTPStore.Create(ctx, r)
}

func (s *otpStore) FindActive(ctx context.Context, email, purpose string) (*identity.OTPRecord, error) {
	if _, err := s.st.hit(ctx, "otp_store.find_active"); err != nil {
		return nil, err
	}
	return s.MemoryOTPStore.FindActive(ctx, email, purpose)
}

func (s *otpStore) RecordAttempt(ctx context.Context, id string) (int, error) {
	if _, err := s.st.hit(ctx, "otp_store.record_attempt"); err != nil {
		return 0, err
	}
	return s.MemoryOTPStore.RecordAttempt(ctx, id)
}

func (s *otpStore) Consume(ctx context.Context, id string) (bool, error) {
	if _, err := s.st.hit(ctx, "otp_store.consume"); err != nil {
		return false, err
	}
	return s.MemoryOTPStore.Consume(ctx, id)
}

func (s *otpStore) InvalidateByID(ctx context.Context, id string) error {
	if _, err := s.st.hit(ctx, "otp_store.invalidate_by_id"); err != nil {
		return err
	}
	return s.MemoryOTPStore.InvalidateByID(ctx, id)
}

func (s *otpStore) Invalidate(ctx context.Context, email, purpose string) error {
	if _, err := s.st.hit(ctx, "otp_store.invalidate"); err != nil {
		return err
	}
	return s.MemoryOTPStore.Invalidate(ctx, email, purpose)
}
