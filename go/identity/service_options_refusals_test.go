package identity_test

import (
	"context"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type stubLegacy struct{}

func (stubLegacy) ID() string                                           { return "stub" }
func (stubLegacy) CanVerify(string) bool                                { return false }
func (stubLegacy) Verify(context.Context, string, string) (bool, error) { return false, nil }

func TestNewServiceRefusesInvalidOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	deliver := func(context.Context, identity.DeliveryMessage) error { return nil }
	negative := -time.Second
	valid := func() identity.ServiceOptions[memProfile, memUser] {
		return identity.ServiceOptions[memProfile, memUser]{Users: newMemUsers(), Clock: clock}
	}
	for name, change := range map[string]func(*identity.ServiceOptions[memProfile, memUser]){
		"no users": func(o *identity.ServiceOptions[memProfile, memUser]) { o.Users = nil },
		"no clock": func(o *identity.ServiceOptions[memProfile, memUser]) { o.Clock = nil },
		"legacy without imported": func(o *identity.ServiceOptions[memProfile, memUser]) {
			o.LegacyVerifiers = []identity.LegacyPasswordVerifier{stubLegacy{}}
		},
		"delivery without token store": func(o *identity.ServiceOptions[memProfile, memUser]) {
			o.Mail = &identity.MailOptions{Deliver: deliver}
		},
		"codes without OTP": func(o *identity.ServiceOptions[memProfile, memUser]) {
			o.Mail = &identity.MailOptions{DeliverCode: func(context.Context, identity.CodeDeliveryMessage) error { return nil }}
		},
		"negative reset lifetime": func(o *identity.ServiceOptions[memProfile, memUser]) {
			o.Mail = &identity.MailOptions{PasswordResetTTL: -time.Second}
		},
		"negative link lifetime": func(o *identity.ServiceOptions[memProfile, memUser]) {
			o.Mail = &identity.MailOptions{SignInLinkTTL: -time.Second}
		},
		"relative base URL": func(o *identity.ServiceOptions[memProfile, memUser]) {
			o.Mail = &identity.MailOptions{BaseURL: "/reset"}
		},
		"negative sign-in floor": func(o *identity.ServiceOptions[memProfile, memUser]) { o.FailedSignInFloor = &negative },
	} {
		o := valid()
		change(&o)
		if _, err := identity.NewService(o); err == nil {
			t.Error(name)
		}
	}
	if _, err := identity.NewService(valid()); err != nil {
		t.Fatal(err)
	}
}
