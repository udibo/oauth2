package oauth2_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
)

func memoryFixture(t *testing.T) (*oauth2.MemoryTokenStore, oauth2.GrantSubject, oauth2.Clock) {
	t.Helper()
	return memoryFixtureAt(t, func() time.Time { return time.Unix(1000, 0) })
}
func memoryFixtureAt(t *testing.T, now oauth2.Clock) (*oauth2.MemoryTokenStore, oauth2.GrantSubject, oauth2.Clock) {
	t.Helper()
	c := registeredClient("app")
	u := applicationUser{"u1", "Ada"}
	s, err := oauth2.NewMemoryTokenStore(now, oauth2.ModelLookup{
		Client: func(ctx context.Context, id string) (oauth2.Client, error) {
			if id == c.ClientID() {
				return c, nil
			}
			return nil, nil
		},
		User: func(ctx context.Context, id string) (oauth2.User, error) {
			if id == "u2" {
				return applicationUser{"u2", "Other"}, nil
			}
			if id == u.UserID() {
				return u, nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, oauth2.GrantSubject{Client: c, User: u, Scope: testScope(t, "read")}, now
}
func TestStoreContracts(t *testing.T) {
	contracttest.DPoPTokenStorage(t, func(t *testing.T) (oauth2.TokenStore, oauth2.GrantSubject, oauth2.Clock) {
		s, sub, now := memoryFixture(t)
		return s, sub, now
	})
	contracttest.TokenPersistence(t, func(t *testing.T, now oauth2.Clock) (contracttest.FamilyStore, oauth2.GrantSubject, oauth2.User) {
		s, sub, _ := memoryFixtureAt(t, now)
		return s, sub, applicationUser{"u2", "Other"}
	})
	contracttest.Delegation(t, func(t *testing.T) (oauth2.TokenStore, oauth2.GrantSubject) {
		s, sub, _ := memoryFixture(t)
		return s, sub
	})
	contracttest.DeviceAuthorizations(t, func(t *testing.T) (contracttest.DeviceStore, oauth2.GrantSubject, oauth2.Clock) {
		s, sub, clock := memoryFixture(t)
		return s, sub, clock
	})
	contracttest.CodeClaims(t, func(t *testing.T) (contracttest.CodeClaimStore, oauth2.GrantSubject, oauth2.Clock) {
		s, sub, now := memoryFixture(t)
		return s, sub, now
	})
	contracttest.CodeExchange(t, func(t *testing.T) (contracttest.ExchangeStore, oauth2.GrantSubject, oauth2.Clock) {
		s, sub, now := memoryFixture(t)
		return s, sub, now
	})
	contracttest.RefreshRotation(t, func(t *testing.T) (oauth2.RefreshTokenStore, oauth2.GrantSubject) {
		s, sub, _ := memoryFixture(t)
		return s, sub
	})
}
func TestTransactionalStore(t *testing.T) {
	for _, tc := range []struct {
		id     string
		device bool
	}{
		{"[contract:code-exchange/leaves-code-claimable-persists-nothing]", false},
		{"[contract:device-code-exchange/leaves-authorization-claimable-persists-nothing]", true},
	} {
		t.Run(tc.id, func(t *testing.T) {
			device := tc.device
			s, sub, now := memoryFixture(t)
			ctx := t.Context()
			token := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("collision")}
			token.Resource = "original"
			if err := s.Save(ctx, token); err != nil {
				t.Fatal(err)
			}
			code := oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("code"), ExpiresAt: now().Add(time.Minute)}
			d := oauth2.DeviceAuthorization{GrantSubject: sub, DeviceCode: oauth2.MustSecret("device"), UserCode: oauth2.MustSecret("CODE"), Interval: 5 * time.Second, ExpiresAt: code.ExpiresAt, Authorized: true}
			exchange := func() (oauth2.CodeExchange, error) { return s.ExchangeCode(ctx, "code", code, token) }
			if device {
				if err := s.SaveDeviceAuthorization(ctx, d); err != nil {
					t.Fatal(err)
				}
				if err := s.RecordDevicePoll(ctx, oauth2.ByDeviceCode("device"), d.Interval); err != nil {
					t.Fatal(err)
				}
				exchange = func() (oauth2.CodeExchange, error) { return s.ExchangeDeviceCode(ctx, "device", d, token) }
			} else if err := s.SaveAuthorizationCode(ctx, code); err != nil {
				t.Fatal(err)
			}
			token.Resource = "replacement"
			if _, err := exchange(); err == nil {
				t.Fatal("duplicate insert succeeded")
			}
			if device {
				record, err := s.GetDeviceAuthorization(ctx, oauth2.ByUserCode("CODE"))
				if err != nil || record == nil || record.LastPolled == nil || !record.LastPolled.Equal(now()) {
					t.Fatal("failed exchange lost the poll", err)
				}
			}
			old, err := s.GetToken(ctx, "collision")
			if err != nil || old == nil || old.Resource != "original" {
				t.Fatal("failed insert overwrote the existing token", err)
			}
			token.AccessToken = oauth2.MustSecret("new")
			winner, err := exchange()
			if err != nil || winner.Kind != oauth2.Exchanged {
				t.Fatalf("retry failed: %v (kind %v)", err, winner.Kind)
			}
			got, err := s.GetToken(ctx, "new")
			if err != nil || got == nil || got.User.(applicationUser).displayName != "Ada" {
				t.Fatal("host model was lost", err)
			}
			token.Scope.Tokens()[0] = "changed"
			if got.Scope.Tokens()[0] != "read" {
				t.Fatal("store retained caller's scope")
			}
			again, err := exchange()
			if err != nil || again.Kind != oauth2.Claimed {
				t.Fatalf("expected claimed on retry, got %v, %v", again.Kind, err)
			}
		})
	}
}
func TestTokenLookupErrors(t *testing.T) {
	s, sub, _ := memoryFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Save(ctx, oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("cancelled")}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r, err := s.GetToken(t.Context(), "cancelled")
	if err != nil || r != nil {
		t.Fatal("cancelled write committed", err)
	}
}

func TestMemoryReaderContract(t *testing.T) {
	store, subject, clock := memoryFixture(t)
	expiry := clock().Add(time.Hour)
	issued := oauth2.Token{AccessToken: oauth2.MustSecret("issued"), AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: subject, ExpiresAt: &expiry}}
	if err := store.Save(t.Context(), issued); err != nil {
		t.Fatal(err)
	}
	contracttest.TokenReader(t, store, issued, "unissued")
}
