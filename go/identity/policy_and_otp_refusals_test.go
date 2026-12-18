package identity_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type recordingOTPStore struct {
	*identity.MemoryOTPStore
	attempted []string
}

func (s *recordingOTPStore) RecordAttempt(ctx context.Context, id string) (int, error) {
	s.attempted = append(s.attempted, id)
	return s.MemoryOTPStore.RecordAttempt(ctx, id)
}

func TestPasswordPolicyLimitsAndValidators(t *testing.T) {
	ctx := t.Context()
	four, six := 4, 6
	p := identity.PasswordPolicy{MinLength: &four, MaxLength: &six, Validators: []func(context.Context, string) (string, error){
		func(_ context.Context, pw string) (string, error) {
			if pw == "abcd" {
				return "Password is too common.", nil
			}
			return "", nil
		},
	}}
	if issues, err := p.Check(ctx, "abcde"); err != nil || len(issues) != 0 {
		t.Error("custom limits", issues, err)
	}
	if issues, _ := p.Check(ctx, "abcdefg"); len(issues) != 1 {
		t.Error("custom maximum", issues)
	}
	if issues, _ := p.Check(ctx, "abcd"); !slices.Contains(issues, "Password is too common.") {
		t.Error("validator issue", issues)
	}
	if issues, err := p.Check(ctx, "ab\xffcd"); err != nil || len(issues) != 1 || issues[0] != "Password must be valid UTF-8." {
		t.Error("invalid UTF-8", issues, err)
	}
	failure := errors.New("breach list down")
	failing := identity.PasswordPolicy{Validators: []func(context.Context, string) (string, error){
		func(context.Context, string) (string, error) { return "", failure },
	}}
	if _, err := failing.Check(ctx, "long enough password"); !errors.Is(err, failure) {
		t.Error("validator failure", err)
	}
	var weak *identity.AccountError
	if err := failing.Require(ctx, "long enough password"); !errors.As(err, &weak) || weak.Code != "weak_password" {
		t.Error("a failing validator must fail closed as weak_password", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.Check(cancelled, "abcde"); !errors.Is(err, context.Canceled) {
		t.Error("cancelled check", err)
	}
	if err := p.Require(cancelled, "abcde"); !errors.Is(err, context.Canceled) {
		t.Error("cancelled require", err)
	}
}

func TestEmailOTPRefusesInvalidSetupAndRequests(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	for name, o := range map[string]identity.EmailOTPOptions{
		"no store":          {Clock: clock},
		"no clock":          {Store: identity.NewMemoryOTPStore()},
		"negative digits":   {Store: identity.NewMemoryOTPStore(), Clock: clock, Digits: -1},
		"too many digits":   {Store: identity.NewMemoryOTPStore(), Clock: clock, Digits: 129},
		"negative attempts": {Store: identity.NewMemoryOTPStore(), Clock: clock, MaxAttempts: -1},
		"negative lifetime": {Store: identity.NewMemoryOTPStore(), Clock: clock, Lifetime: -time.Second},
	} {
		if _, err := identity.NewEmailOTP(o); err == nil {
			t.Error(name)
		}
	}
	limited := errors.New("slow down")
	otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: identity.NewMemoryOTPStore(), Clock: clock, RateLimit: func(_ context.Context, key string) error {
		if key == identity.OTPRateKey("sign_in", "limited@example.com") {
			return limited
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	deliver := func(context.Context, string, identity.IssuedOTP) error { return nil }
	ctx := t.Context()
	for name, tc := range map[string]struct {
		email, purpose string
		deliver        func(context.Context, string, identity.IssuedOTP) error
	}{
		"no email":         {"", "sign_in", deliver},
		"no purpose":       {"a@example.com", "", deliver},
		"header injection": {"a@example.com\r\nBcc: x@example.com", "sign_in", deliver},
		"no delivery":      {"a@example.com", "sign_in", nil},
	} {
		if _, err := otp.Request(ctx, tc.email, tc.purpose, tc.deliver); err == nil {
			t.Error(name)
		}
	}
	if _, err := otp.Request(ctx, "limited@example.com", "sign_in", deliver); !errors.Is(err, limited) {
		t.Error("rate limit", err)
	}
}

func TestEmailOTPMissingAndLiveRecordsEachReserveOneStoreAttempt(t *testing.T) {
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	store := &recordingOTPStore{MemoryOTPStore: identity.NewMemoryOTPStore()}
	otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: store, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	var code string
	issued, err := otp.Request(ctx, "a@example.com", "sign_in", func(_ context.Context, delivered string, _ identity.IssuedOTP) error {
		code = delivered
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if status, err := otp.Verify(ctx, "missing@example.com", "sign_in", "123456"); err != nil || status != identity.OTPInvalid {
		t.Fatal("missing record", status, err)
	}
	if len(store.attempted) != 1 || store.attempted[0] == issued.ID {
		t.Fatal("missing record did not reserve a distinct attempt", store.attempted)
	}
	record, err := store.FindActive(ctx, "a@example.com", "sign_in")
	if err != nil || record == nil || record.Attempts != 0 {
		t.Fatal("missing record spent the live budget", record, err)
	}

	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if status, err := otp.Verify(ctx, "a@example.com", "sign_in", wrong); err != nil || status != identity.OTPInvalid {
		t.Fatal("live wrong code", status, err)
	}
	if len(store.attempted) != 2 || store.attempted[1] != issued.ID {
		t.Fatal("live record did not reserve its attempt", store.attempted)
	}
	record, err = store.FindActive(ctx, "a@example.com", "sign_in")
	if err != nil || record == nil || record.Attempts != 1 {
		t.Fatal("live budget was not charged once", record, err)
	}
	if status, err := otp.Verify(ctx, "a@example.com", "sign_in", code); err != nil || status != identity.OTPSuccess {
		t.Fatal("legitimate code", status, err)
	}
}

func TestMemoryOTPStoreRefusesInvalidRecords(t *testing.T) {
	store := identity.NewMemoryOTPStore()
	ctx := t.Context()
	valid := identity.OTPRecord{ID: "1", Email: "a@example.com", Purpose: "sign_in", CodeHash: "h", MaxAttempts: 3, ExpiresAt: time.Unix(1_800_000_600, 0)}
	if err := store.Create(ctx, valid); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, valid); err == nil {
		t.Error("duplicate ID")
	}
	for name, r := range map[string]identity.OTPRecord{
		"no ID":            {Email: "a@example.com", Purpose: "p", CodeHash: "h", MaxAttempts: 1},
		"no hash":          {ID: "2", Email: "a@example.com", Purpose: "p", MaxAttempts: 1},
		"negative attempt": {ID: "3", Email: "a@example.com", Purpose: "p", CodeHash: "h", MaxAttempts: 1, Attempts: -1},
		"no attempts":      {ID: "4", Email: "a@example.com", Purpose: "p", CodeHash: "h"},
	} {
		if err := store.Create(ctx, r); err == nil {
			t.Error(name)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.Create(cancelled, identity.OTPRecord{ID: "5", Email: "a@example.com", Purpose: "p", CodeHash: "h", MaxAttempts: 1}); !errors.Is(err, context.Canceled) {
		t.Error("cancelled create", err)
	}
}

func TestEmailOTPCodeVerifiesOnlyForTheSubjectItWasIssuedFor(t *testing.T) {
	ctx := t.Context()
	store := &recordingOTPStore{MemoryOTPStore: identity.NewMemoryOTPStore()}
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	otp, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: store, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	var code string
	issued, err := otp.RequestForSubject(ctx, "a@example.com", "sign_in", "account-a", func(_ context.Context, delivered string, _ identity.IssuedOTP) error {
		code = delivered
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if status, err := otp.VerifyForSubject(ctx, "a@example.com", "sign_in", "account-b", code); err != nil || status != identity.OTPInvalid {
		t.Fatal("other subject", status, err)
	}
	if status, err := otp.Verify(ctx, "a@example.com", "sign_in", code); err != nil || status != identity.OTPInvalid {
		t.Fatal("unbound verify", status, err)
	}
	if slices.Contains(store.attempted, issued.ID) {
		t.Fatal("a refused subject spent the live budget", store.attempted)
	}
	if status, err := otp.VerifyForSubject(ctx, "a@example.com", "sign_in", "account-a", code); err != nil || status != identity.OTPSuccess {
		t.Fatal("issuing subject", status, err)
	}
}
