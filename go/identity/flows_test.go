package identity_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/identity"
)

func TestFlowStores(t *testing.T) {
	contracttest.TokenFlows(t, func(*testing.T) identity.TokenFlowStore { return identity.NewMemoryTokenFlowStore() })
	contracttest.SingleActiveEmailCodes(t, func(*testing.T) identity.OTPStore { return identity.NewSingleCodeOTPStore() })
	contracttest.EmailCodes(t, func(*testing.T) identity.OTPStore { return identity.NewMemoryOTPStore() })
}

func TestTokenFlow(t *testing.T) {
	now := time.Unix(1000, 0)
	store := identity.NewMemoryTokenFlowStore()
	f := identity.TokenFlow{Store: store, Clock: func() time.Time { return now }}
	opts := identity.TokenOptions{Purpose: identity.PurposePasswordReset, Subject: "user", Data: map[string]json.RawMessage{"email": []byte(`"one"`)}, Lifetime: time.Minute}
	ctx := t.Context()
	issued, err := f.Create(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Data["email"][1] = 'x'
	status, r, err := f.Inspect(ctx, opts.Purpose, issued.Token.Expose())
	if err != nil || status != identity.TokenValid || r.Subject != "user" || string(r.Data["email"]) != `"one"` || r.TokenHash == issued.Token.Expose() {
		t.Fatal("live record binding or ownership lost", err)
	}
	if r, err := f.Consume(ctx, identity.PurposeEmailVerification, issued.Token.Expose()); err != nil || r != nil {
		t.Fatal("cross-purpose token accepted", err)
	}
	if found, err := store.Get(ctx, issued.Token.Expose()); found != nil || err != nil {
		t.Fatal("raw token stored as key", err)
	}
	if r, err := f.Consume(ctx, opts.Purpose, issued.Token.Expose()); r == nil || err != nil {
		t.Fatal(err)
	}
	if status, r, err := f.Inspect(ctx, opts.Purpose, issued.Token.Expose()); err != nil || r != nil || status != identity.TokenConsumed {
		t.Fatal(status, r, err)
	}
	second, err := f.Create(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	now = second.ExpiresAt
	if r, err := f.Consume(ctx, opts.Purpose, second.Token.Expose()); r != nil || err != nil {
		t.Fatal("accepted at expiry", err)
	}
	if status, _, err := f.Inspect(ctx, opts.Purpose, second.Token.Expose()); err != nil || status != identity.TokenExpired {
		t.Fatal(status, err)
	}
}

func TestEmailOTP(t *testing.T) {
	now := time.Unix(1000, 0)
	s := identity.NewMemoryOTPStore()
	service, err := identity.NewEmailOTP(identity.EmailOTPOptions{Store: s, Clock: func() time.Time { return now }, MaxAttempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var code string
	send := func() (identity.IssuedOTP, error) {
		return service.Request(ctx, " User@Example.org ", "signin", func(_ context.Context, c string, _ identity.IssuedOTP) error { code = c; return nil })
	}
	verify := func(submitted string, want identity.OTPStatus) {
		t.Helper()
		got, err := service.Verify(ctx, "USER@example.org", "signin", submitted)
		if err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	if _, err = send(); err != nil {
		t.Fatal(err)
	}
	row, err := s.FindActive(ctx, "user@example.org", "signin")
	expected := sha256.Sum256([]byte("signin\nuser@example.org\n" + code))
	if err != nil || row == nil || len(code) != 6 || row.CodeHash != hex.EncodeToString(expected[:]) {
		t.Fatal("bad stored code", err)
	}
	verify("incorrect", identity.OTPInvalid)
	verify("incorrect", identity.OTPLocked)
	verify(code, identity.OTPInvalid)
	if _, err = send(); err != nil {
		t.Fatal(err)
	}
	verify(code[:3]+" "+code[3:], identity.OTPSuccess)
	verify(code, identity.OTPInvalid)
	v, err := send()
	if err != nil {
		t.Fatal(err)
	}
	now = v.ExpiresAt
	verify(code, identity.OTPExpired)
	fault := errors.New("delivery failed")
	_, err = service.Request(ctx, "user@example.org", "signin", func(context.Context, string, identity.IssuedOTP) error {
		_, err := send()
		if err != nil {
			t.Fatal(err)
		}
		return fault
	})
	if !errors.Is(err, fault) {
		t.Fatal(err)
	}
	verify(code, identity.OTPSuccess)
}
