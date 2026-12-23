package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestMFAServiceRefusesInvalidOptionsAndUsers(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	wide, negative := 11, -1
	for name, o := range map[string]identity.MFAOptions{
		"no store":               {Clock: clock},
		"no clock":               {Store: identity.NewMemoryMFAStore()},
		"negative recovery code": {Store: identity.NewMemoryMFAStore(), Clock: clock, RecoveryCodeCount: -1},
		"window too wide":        {Store: identity.NewMemoryMFAStore(), Clock: clock, Window: &wide},
		"negative window":        {Store: identity.NewMemoryMFAStore(), Clock: clock, Window: &negative},
	} {
		if _, err := identity.NewMFAService(o); err == nil {
			t.Error(name)
		}
	}
	s, err := identity.NewMFAService(identity.MFAOptions{Store: identity.NewMemoryMFAStore(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := s.Status(ctx, ""); err == nil {
		t.Error("status for no user")
	}
	if _, err := s.StartEnrollment(ctx, "", "Example", "ada"); err == nil {
		t.Error("enrollment for no user")
	}
	if _, err := s.RegenerateRecoveryCodes(ctx, ""); err == nil {
		t.Error("recovery codes for no user")
	}
	if _, err := s.ConfirmEnrollment(ctx, "", "123456"); err == nil {
		t.Error("confirmation for no user")
	}
	var account *identity.AccountError
	if _, err := s.RegenerateRecoveryCodes(ctx, "u1"); !errors.As(err, &account) || account.Code != "mfa_not_enrolled" {
		t.Error("recovery codes without enrollment", err)
	}
	if got, err := s.ConfirmEnrollment(ctx, "u1", "123456"); err != nil || got.RecoveryCodes != nil {
		t.Error("confirmation without a pending secret", got, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.ConfirmEnrollment(cancelled, "u1", "123456"); !errors.Is(err, context.Canceled) {
		t.Error("cancelled confirmation", err)
	}
}
