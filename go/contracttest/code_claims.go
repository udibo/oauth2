package contracttest

import (
	"context"
	"github.com/udibo/oauth2/go"
	"testing"
	"time"
)

// CodeClaimStore exercises both grant-specific claim operations and their code indexes.
type CodeClaimStore interface {
	ExchangeStore
	ConsumeAuthorizationCode(context.Context, string) (bool, error)
	ConsumeDeviceAuthorization(context.Context, oauth2.DeviceKey) (bool, error)
}

// CodeClaims runs the shared code claim contracts. fresh returns an empty
// store, a grant subject and its clock.
func CodeClaims(t *testing.T, fresh func(*testing.T) (CodeClaimStore, oauth2.GrantSubject, oauth2.Clock)) {
	t.Helper()
	for _, tc := range []struct {
		id      string
		device  bool
		missing bool
	}{
		{id: "code-exchange/claims-code-saves-token-call"},
		{id: "code-exchange/refuses-code-was-already-claimed", missing: true},
		{id: "device-code-exchange/claims-authorization-both-codes-saves", device: true},
		{id: "device-code-exchange/refuses-authorization-was-already-claimed", device: true, missing: true},
	} {
		t.Run("[contract:"+tc.id+"]", func(t *testing.T) {
			s, sub, now := fresh(t)
			ctx := t.Context()
			token := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("access")}
			end := now().Add(time.Minute)
			d := oauth2.DeviceAuthorization{GrantSubject: sub, Authorized: true, DeviceCode: oauth2.MustSecret("code"), UserCode: oauth2.MustSecret("user-code"), ExpiresAt: end}
			c := oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("code"), ExpiresAt: end}
			issue := func(key string) (oauth2.CodeExchange, error) { return s.ExchangeCode(ctx, key, c, token) }
			consume := func() (bool, error) { return s.ConsumeAuthorizationCode(ctx, c.Code.Expose()) }
			if tc.device {
				if err := s.SaveDeviceAuthorization(ctx, d); err != nil {
					t.Fatal(err)
				}
				issue = func(key string) (oauth2.CodeExchange, error) { return s.ExchangeDeviceCode(ctx, key, d, token) }
				consume = func() (bool, error) {
					return s.ConsumeDeviceAuthorization(ctx, oauth2.ByDeviceCode(d.DeviceCode.Expose()))
				}
			} else if err := s.SaveAuthorizationCode(ctx, c); err != nil {
				t.Fatal(err)
			}
			if tc.missing {
				if ok, err := consume(); !ok || err != nil {
					t.Fatal("could not claim fixture", err)
				}
				for _, key := range []string{"code", "never-issued"} {
					got, err := issue(key)
					if err != nil || got.Kind != oauth2.Claimed || got.Token != nil {
						t.Fatal("missing code not reported as claimed", err)
					}
				}
				if tok, err := s.GetToken(ctx, "access"); tok != nil || err != nil {
					t.Fatal("failed exchange persisted token", err)
				}
				return
			}
			got, err := issue("code")
			if err != nil || got.Kind != oauth2.Exchanged || got.Token == nil || got.Token.AccessToken.Expose() != "access" {
				t.Fatal("missing exchanged token", err)
			}
			if ok, err := consume(); ok || err != nil {
				t.Fatal("exchanged code remained claimable", err)
			}
			if tok, err := s.GetToken(ctx, "access"); tok == nil || err != nil {
				t.Fatal("exchanged token not persisted", err)
			}
			if tc.device {
				for _, key := range []oauth2.DeviceKey{oauth2.ByDeviceCode("code"), oauth2.ByUserCode("user-code")} {
					if d, err := s.GetDeviceAuthorization(ctx, key); err != nil || d != nil {
						t.Fatal("device index survived", err)
					}
				}
			} else {
				if c, err := s.GetAuthorizationCode(ctx, "code"); c != nil || err != nil {
					t.Fatal("code survived", err)
				}
				if ok, err := s.RevokeCode(ctx, "code", new(sub.Client.ClientID()), nil); !ok || err != nil {
					t.Fatal("code binding lost", err)
				}
				if tok, err := s.GetToken(ctx, "access"); tok != nil || err != nil {
					t.Fatal("code replay left token active", err)
				}
			}
		})
	}
}
