package oauth2_test

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
)

type registeredClient string

func (c registeredClient) ClientID() string { return string(c) }

type applicationUser struct{ id, displayName string }

func (u applicationUser) UserID() string { return u.id }

func TestTokenServices(t *testing.T) {
	now := func() time.Time { return time.Unix(1000000, 0) }
	p, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	s := oauth2.GrantSubject{Client: registeredClient("web"), User: applicationUser{"user-1", "Ada"}, Scope: testScope(t, "read")}
	contracttest.TokenPolicy(t, p, s, now)
	contracttest.TokenGenerator(t, oauth2.OpaqueTokenGenerator{}, s)
}
func TestTokenPolicyLimits(t *testing.T) {
	now := func() time.Time { return time.Unix(1000000, 0) }
	p, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now, MaxFamilyLifetime: new(15 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	s := oauth2.GrantSubject{}
	access, _ := p.AccessTokenExpiresAt(t.Context(), s)
	refresh, _ := p.RefreshTokenExpiresAt(t.Context(), s)
	anchor := now().Add(-10 * time.Hour)
	family, _ := p.RefreshTokenFamilyExpiresAt(t.Context(), s, anchor)
	if access.Sub(now()) != time.Hour || refresh.Sub(now()) != 14*24*time.Hour || family.Sub(anchor) != 15*24*time.Hour {
		t.Fatal("incorrect default lifetime or family anchor")
	}
	if _, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now, MaxFamilyLifetime: new(time.Hour)}); err == nil {
		t.Fatal("accepted a family shorter than the refresh lifetime")
	}
	for _, id := range []string{"web", ""} {
		s := oauth2.GrantSubject{Client: registeredClient("web"), User: applicationUser{id, "Ada"}}
		if _, err := s.Subject(); err == nil {
			t.Fatal("accepted invalid user subject")
		}
	}
}

func testScope(t *testing.T, raw string) oauth2.Scope {
	t.Helper()
	s, err := oauth2.ParseScope(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
