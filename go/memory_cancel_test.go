package oauth2_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestMemoryTokenStoreHonoursCancelledContexts(t *testing.T) {
	s, sub, now := memoryFixture(t)
	end := now().Add(time.Hour)
	token := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &end}, AccessToken: oauth2.MustSecret("access")}
	refreshed := token
	refreshed.Refresh = &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh"), FamilyID: "family", FamilyCreatedAt: new(now())}
	code := oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("code"), Challenge: oauth2.S256Challenge(oauth2.NewVerifier()), ChallengeMethod: "S256", RedirectURI: "https://app.example/cb", ExpiresAt: end}
	device := oauth2.DeviceAuthorization{GrantSubject: sub, DeviceCode: oauth2.MustSecret("device"), UserCode: oauth2.MustSecret("user-code"), ExpiresAt: end}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var key oauth2.DeviceKey
	two := func(_ any, err error) error { return err }
	for name, err := range map[string]error{
		"SaveAuthorizationCode":      s.SaveAuthorizationCode(ctx, code),
		"GetAuthorizationCode":       two(s.GetAuthorizationCode(ctx, "c")),
		"ConsumeAuthorizationCode":   two(s.ConsumeAuthorizationCode(ctx, "c")),
		"SaveDeviceAuthorization":    s.SaveDeviceAuthorization(ctx, device),
		"GetDeviceAuthorization":     two(s.GetDeviceAuthorization(ctx, key)),
		"ConsumeDeviceAuthorization": two(s.ConsumeDeviceAuthorization(ctx, key)),
		"ApproveDevice":              s.ApproveDevice(ctx, key, sub.User, sub.Scope),
		"DenyDevice":                 s.DenyDevice(ctx, key),
		"RecordDevicePoll":           s.RecordDevicePoll(ctx, key, time.Second),
		"ExchangeCode":               two(s.ExchangeCode(ctx, "c", oauth2.AuthorizationCode{}, oauth2.Token{})),
		"ExchangeDeviceCode":         two(s.ExchangeDeviceCode(ctx, "c", oauth2.DeviceAuthorization{}, oauth2.Token{})),
		"PollDevice":                 two(s.PollDevice(ctx, key, "c")),
		"GetToken":                   two(s.GetToken(ctx, "t")),
		"GetRefreshToken":            two(s.GetRefreshToken(ctx, "t")),
		"GetRevokedRefreshToken":     two(s.GetRevokedRefreshToken(ctx, "t")),
		"Save":                       s.Save(ctx, token),
		"Revoke":                     two(s.Revoke(ctx, "t", "")),
		"RevokeFamily":               two(s.RevokeFamily(ctx, "f")),
		"RevokeByUser":               two(s.RevokeByUser(ctx, "u")),
		"RevokeCode":                 two(s.RevokeCode(ctx, "c", nil, nil)),
		"Rotate":                     two(s.Rotate(ctx, "t", refreshed)),
		"HasLiveRefreshToken":        two(s.HasLiveRefreshToken(ctx, "f")),
		"IsWithinReplayGrace":        two(s.IsWithinReplayGrace(ctx, "t", time.Second)),
	} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := s.GetToken(t.Context(), "access"); got != nil || err != nil {
		t.Fatal("cancelled save stored a token", got, err)
	}
	if got, err := s.GetAuthorizationCode(t.Context(), "code"); got != nil || err != nil {
		t.Fatal("cancelled save stored a code", got, err)
	}
}
