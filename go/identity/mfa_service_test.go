package identity_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type attemptLimiter struct {
	denied bool
	fail   bool
	resets int
}

func (l *attemptLimiter) Check(_ context.Context, key string) (identity.RateLimitResult, error) {
	if key != "mfa:verify:user" {
		return identity.RateLimitResult{}, errors.New("wrong key")
	}
	if l.fail {
		return identity.RateLimitResult{}, errors.New("store unavailable")
	}
	return identity.RateLimitResult{Allowed: !l.denied, RetryAfter: time.Minute}, nil
}
func (l *attemptLimiter) Reset(context.Context, string) error {
	l.resets++
	return errors.New("reset unavailable")
}

func TestMFAEnrollmentLifecycle(t *testing.T) {
	clock := time.Unix(1000, 0)
	store := identity.NewMemoryMFAStore()
	limiter := new(attemptLimiter)
	var events []identity.MFAEvent
	options := identity.MFAOptions{Clock: func() time.Time { return clock }, Store: store, RecoveryCodeCount: 3, Limiter: limiter, OnEvent: func(_ context.Context, e identity.MFAEvent) { events = append(events, e) }}
	s, err := identity.NewMFAService(options)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	status := func(want identity.MFAStatus) {
		t.Helper()
		got, err := s.Status(ctx, "user")
		if err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	status(identity.MFANone)
	if _, err := s.RegenerateRecoveryCodes(ctx, "user"); err == nil {
		t.Fatal("issued codes before enrollment")
	}
	start, err := s.StartEnrollment(ctx, "user", "Example", "User")
	if err != nil || !strings.Contains(start.ProvisioningURI.Expose(), start.Secret.Expose()) {
		t.Fatal(err)
	}
	status(identity.MFAPending)
	secret, _ := identity.DecodeTOTPSecret(start.Secret.Expose())
	code, _ := options.TOTP.Code(secret, clock)
	limiter.denied = true
	if _, err := s.ConfirmEnrollment(ctx, "user", code); err == nil {
		t.Fatal("unthrottled confirmation")
	}
	status(identity.MFAPending)
	limiter.denied = false
	confirm, err := s.ConfirmEnrollment(ctx, "user", code)
	if err != nil || !confirm.Confirmed || len(confirm.RecoveryCodes) != 3 || limiter.resets != 1 {
		t.Fatal(confirm.Confirmed, err)
	}
	status(identity.MFAActive)
	if _, err := s.StartEnrollment(ctx, "user", "Example", "User"); err == nil {
		t.Fatal("replaced active credential")
	}
	verify := func(code string, method identity.MFAMethod, valid bool, reason string) identity.MFAVerification {
		t.Helper()
		r, err := s.Verify(ctx, "user", code, method)
		if err != nil || r.Valid != valid || r.Reason != reason {
			t.Fatal(r, err)
		}
		return r
	}
	verify(code, "", false, "replayed")
	verify("abc", "", false, "invalid")
	verify(confirm.RecoveryCodes[0].Expose(), identity.FactorTOTP, false, "invalid")
	if r := verify(confirm.RecoveryCodes[0].Expose(), "", true, ""); r.Method != identity.FactorRecovery || r.RemainingRecoveryCodes != 2 {
		t.Fatal(r)
	}
	verify(confirm.RecoveryCodes[0].Expose(), "", false, "invalid")
	newCodes, err := s.RegenerateRecoveryCodes(ctx, "user")
	if err != nil || len(newCodes) != 3 {
		t.Fatal(err)
	}
	verify(confirm.RecoveryCodes[1].Expose(), identity.FactorRecovery, false, "invalid")
	clock = clock.Add(time.Minute)
	code, _ = options.TOTP.Code(secret, clock)
	limiter.fail = true
	if _, err := s.Verify(ctx, "user", code, identity.FactorTOTP); err == nil {
		t.Fatal("accepted unavailable enforcing limiter")
	}
	options.LogOnly = true
	observing, err := identity.NewMFAService(options)
	if err != nil {
		t.Fatal(err)
	}
	res, err := observing.Verify(ctx, "user", code, identity.FactorTOTP)
	if err != nil || !res.Valid {
		t.Fatal(res, err)
	}
	if events[len(events)-2].Type == "mfa.verify.rate_limited" || events[len(events)-1].Type != "mfa.verify.succeeded" {
		t.Fatal(events)
	}
	limiter.fail = false
	if err := s.Disable(ctx, "user"); err != nil {
		t.Fatal(err)
	}
	status(identity.MFANone)
	verify(newCodes[0].Expose(), identity.FactorRecovery, false, "invalid")
	hashes, err := store.RecoveryHashes(ctx, "user")
	if err != nil || len(hashes) != 0 {
		t.Fatal("retained disabled hashes")
	}
}

func TestMFAAtomicCredentialTransitions(t *testing.T) {
	ctx := t.Context()
	store := identity.NewMemoryMFAStore()
	if err := store.StartMFA(ctx, "u", "first"); err != nil {
		t.Fatal(err)
	}
	if err := store.StartMFA(ctx, "u", "second"); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ConfirmMFA(ctx, "u", "first", 5, []string{"x"}); err != nil || ok {
		t.Fatal("stale enrollment", err)
	}
	if ok, err := store.ConfirmMFA(ctx, "u", "second", 5, []string{"x", "x"}); err == nil || ok {
		t.Fatal("partial enrollment")
	}
	r, _ := store.GetTOTP(ctx, "u")
	if r.Secret.Expose() != "" || r.Pending.Expose() != "second" {
		t.Fatal("committed before validating codes")
	}
	if ok, err := store.ConfirmMFA(ctx, "u", "second", 5, []string{"x", "y"}); err != nil || !ok {
		t.Fatal("confirmation", err)
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			n, ok, err := store.SpendRecoveryHash(ctx, "u", "second", "x")
			if err != nil {
				t.Error(err)
			}
			if ok {
				if n != 1 {
					t.Error("wrong remaining count")
				}
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal(winners.Load())
	}
	if err := store.DisableMFA(ctx, "u"); err != nil {
		t.Fatal(err)
	}
	if err := store.StartMFA(ctx, "u", "third"); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ConfirmMFA(ctx, "u", "third", 6, []string{"new"}); err != nil || !ok {
		t.Fatal("reenrollment", err)
	}
	if ok, err := store.RotateRecoveryHashes(ctx, "u", "second", []string{"bad"}); err != nil || ok {
		t.Fatal("changed newer credential")
	}
	if _, ok, err := store.SpendRecoveryHash(ctx, "u", "second", "new"); err != nil || ok {
		t.Fatal("spent newer credential")
	}
}

func TestMFAVerifyIsLimitedPerUserWithoutAConfiguredLimiter(t *testing.T) {
	clock := time.Unix(1000, 0)
	options := identity.MFAOptions{Clock: func() time.Time { return clock }, Store: identity.NewMemoryMFAStore(), RecoveryCodeCount: 3}
	s, err := identity.NewMFAService(options)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	start, err := s.StartEnrollment(ctx, "user", "Example", "User")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := identity.DecodeTOTPSecret(start.Secret.Expose())
	code, _ := options.TOTP.Code(secret, clock)
	if r, err := s.ConfirmEnrollment(ctx, "user", code); err != nil || !r.Confirmed {
		t.Fatal(err)
	}
	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	for i := range 10 {
		if r, err := s.Verify(ctx, "user", wrong, identity.FactorTOTP); err != nil || r.Valid {
			t.Fatal(i, r.Valid, err)
		}
	}
	_, err = s.Verify(ctx, "user", wrong, identity.FactorTOTP)
	var limited *identity.AccountError
	if !errors.As(err, &limited) || limited.Code != "rate_limited" {
		t.Fatal("eleventh guess admitted", err)
	}
	clock = clock.Add(30 * time.Second)
	unused, _ := options.TOTP.Code(secret, clock)
	if r, err := s.Verify(ctx, "user", unused, identity.FactorTOTP); r.Valid || !errors.As(err, &limited) || limited.Code != "rate_limited" {
		t.Fatal("the right code was checked while the limit was spent", r.Valid, err)
	}
}
