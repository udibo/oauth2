package contracttest

import (
	"slices"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// TokenPolicy checks a policy against a supported fixture scope and the same
// time source that policy uses. The subject must name both a client and a user.
func TokenPolicy(t *testing.T, p oauth2.TokenPolicy, s oauth2.GrantSubject, clock oauth2.Clock) {
	t.Helper()
	public := s
	public.User = nil
	t.Run("[contract:token-policy/grants-supported-scope-client-user]", func(t *testing.T) {
		d, err := p.AcceptedScope(t.Context(), s)
		if err != nil || (d.Kind != oauth2.AcceptScope && !(d.Kind == oauth2.GrantScope && slices.Equal(d.Scope, s.Scope))) {
			t.Fatalf("unexpected scope decision: %v, %v", d, err)
		}
	})
	t.Run("[contract:token-policy/accepts-scope-client-no-user]", func(t *testing.T) {
		d, err := p.AcceptedScope(t.Context(), public)
		if err != nil || (d.Kind != oauth2.AcceptScope && d.Kind != oauth2.GrantScope) {
			t.Fatalf("unexpected scope decision: %v, %v", d, err)
		}
	})
	check := func(t *testing.T, after time.Time, expiry *time.Time, err error) {
		t.Helper()
		if err != nil || (expiry != nil && !expiry.After(after)) {
			t.Fatalf("expiry %v, %v; want after %v or nil", expiry, err, after)
		}
	}
	t.Run("[contract:token-policy/dates-access-expiry-after-now]", func(t *testing.T) {
		for _, subject := range []oauth2.GrantSubject{s, public} {
			now := clock()
			end, err := p.AccessTokenExpiresAt(t.Context(), subject)
			check(t, now, end, err)
		}
	})
	t.Run("[contract:token-policy/dates-refresh-expiry-after-now]", func(t *testing.T) {
		now := clock()
		end, err := p.RefreshTokenExpiresAt(t.Context(), s)
		check(t, now, end, err)
	})
	t.Run("[contract:token-policy/ends-family-after-anchor]", func(t *testing.T) {
		anchor := clock().Add(-time.Hour)
		end, err := p.RefreshTokenFamilyExpiresAt(t.Context(), s, anchor)
		check(t, anchor, end, err)
	})
}

// TokenGenerator checks opaque or signed generators using application models.
func TokenGenerator(t *testing.T, g oauth2.TokenGenerator, s oauth2.GrantSubject) {
	t.Helper()
	t.Run("[contract:token-generator/produces-unique-access-tokens]", func(t *testing.T) {
		request := oauth2.AccessTokenRequest{GrantSubject: s}
		a, e1 := g.GenerateAccessToken(t.Context(), request)
		b, e2 := g.GenerateAccessToken(t.Context(), request)
		if e1 != nil || e2 != nil || a == "" || b == "" || a == b {
			t.Fatalf("expected distinct access tokens: %v, %v", e1, e2)
		}
	})
	t.Run("[contract:token-generator/produces-unique-refresh-tokens]", func(t *testing.T) {
		a, e1 := g.GenerateRefreshToken(t.Context(), s)
		b, e2 := g.GenerateRefreshToken(t.Context(), s)
		if e1 != nil || e2 != nil || a == "" || b == "" || a == b {
			t.Fatalf("expected distinct refresh tokens: %v, %v", e1, e2)
		}
	})
	t.Run("[contract:token-generator/generates-access-token-client-no-user]", func(t *testing.T) {
		s.User = nil
		a, err := g.GenerateAccessToken(t.Context(), oauth2.AccessTokenRequest{GrantSubject: s})
		if err != nil || a == "" {
			t.Fatalf("expected an access token: %v", err)
		}
	})
}
