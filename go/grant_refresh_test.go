package oauth2_test

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// The first caller has authenticated the parent but has not yet claimed it.
// A second request can therefore see the same live parent and win the rotation.
type pausedRotation struct {
	oauth2.RefreshTokenStore
	first            atomic.Bool
	reached, release chan struct{}
}

func (s *pausedRotation) Rotate(ctx context.Context, parent string, next oauth2.Token) (bool, error) {
	if !s.first.Swap(true) {
		close(s.reached)
		select {
		case <-s.release:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	return s.RefreshTokenStore.Rotate(ctx, parent, next)
}

func TestRefreshContention(t *testing.T) {
	t.Run("[contract:token-rotation/answers-refresh-loses-claim-concurrent]", func(t *testing.T) {
		mem, sub, clock := memoryFixture(t)
		paused := &pausedRotation{RefreshTokenStore: mem, reached: make(chan struct{}), release: make(chan struct{})}
		policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
		if err != nil {
			t.Fatal(err)
		}
		s := oauth2.ServerServices{Clock: clock, Tokens: mem, RefreshTokens: paused, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}}
		parent := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("parent-access"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("parent-refresh"), FamilyID: "family", FamilyCreatedAt: new(clock())}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if err := mem.Save(ctx, parent); err != nil {
			t.Fatal(err)
		}
		client := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client, Public: true}, Method: oauth2.AuthNone}
		exchange := func() (*oauth2.Token, error) {
			return (oauth2.RefreshTokenGrant{}).Exchange(ctx, s, client, oauth2.GrantRequest{Form: url.Values{"refresh_token": {parent.Refresh.Value.Expose()}}})
		}
		loser := make(chan error, 1)
		go func() { _, err := exchange(); loser <- err }()
		select {
		case <-paused.reached:
		case err := <-loser:
			t.Fatalf("first caller never attempted rotation: %v", err)
		}
		winner, err := exchange()
		close(paused.release)
		if err != nil || winner == nil || winner.Refresh == nil {
			t.Fatal("second caller did not win", err)
		}
		if err := <-loser; err == nil || oauth2.ProtocolError(err).Code() != "invalid_grant" {
			t.Fatal("losing caller outcome", err)
		}
		for _, replay := range []bool{false, true} {
			if replay {
				if _, err := exchange(); err == nil || oauth2.ProtocolError(err).Code() != "invalid_grant" {
					t.Fatal("accepted a later replay")
				}
			}
			access, err := mem.GetToken(ctx, winner.AccessToken.Expose())
			if err != nil {
				t.Fatal(err)
			}
			refresh, err := mem.GetRefreshToken(ctx, winner.Refresh.Value.Expose())
			if err != nil {
				t.Fatal(err)
			}
			if (access != nil) == replay || (refresh != nil) == replay {
				t.Fatalf("winner liveness incorrect after later replay=%v", replay)
			}
		}
	})
}

func TestRefreshScopeSurvivesOneReducedAccessGrant(t *testing.T) {
	mem, sub, clock := memoryFixture(t)
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	s := oauth2.ServerServices{Clock: clock, Tokens: mem, RefreshTokens: mem, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}}
	sub.Scope, err = oauth2.ParseScope("openid email offline_access")
	if err != nil {
		t.Fatal(err)
	}
	parent := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("old"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh"), FamilyID: "family", FamilyCreatedAt: new(clock())}}
	ctx := t.Context()
	if err := mem.Save(ctx, parent); err != nil {
		t.Fatal(err)
	}
	client := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client, Public: true}, Method: oauth2.AuthNone}
	exchange := func(value, scope string) (*oauth2.Token, error) {
		form := url.Values{"refresh_token": {value}}
		if scope != "" {
			form.Set("scope", scope)
		}
		return (oauth2.RefreshTokenGrant{}).Exchange(ctx, s, client, oauth2.GrantRequest{Form: form})
	}
	first, err := exchange("refresh", "openid")
	if err != nil || first.Scope.String() != "openid" || !first.Refresh.Scope.Equal(sub.Scope) {
		t.Fatal("access grant changed family permissions", err)
	}
	next := first.Refresh.Value.Expose()
	if _, err := exchange(next, "admin"); err == nil || oauth2.ProtocolError(err).Code() != "invalid_scope" {
		t.Fatal("excess scope", err)
	}
	restored, err := exchange(next, "")
	if err != nil || !restored.Scope.Equal(sub.Scope) || restored.Refresh.FamilyID != "family" {
		t.Fatal("omitted scope lost family permissions", err)
	}
}

type legacyRefreshStore struct{ oauth2.RefreshTokenStore }

func (l legacyRefreshStore) Rotate(ctx context.Context, parent string, next oauth2.Token) (bool, error) {
	copy := *next.Refresh
	copy.Scope = oauth2.Scope{}
	next.Refresh = &copy
	return l.RefreshTokenStore.Rotate(ctx, parent, next)
}

type updatedRegistration struct{ oauth2.Client }

type currentPolicy struct {
	oauth2.TokenPolicy
	client                  oauth2.Client
	decision                oauth2.ScopeDecision
	access, refresh, family string
}

func (p *currentPolicy) AcceptedScope(_ context.Context, sub oauth2.GrantSubject) (oauth2.ScopeDecision, error) {
	if sub.Client != p.client {
		return oauth2.ScopeDecision{Kind: oauth2.AcceptScope}, nil
	}
	return p.decision, nil
}

func (p *currentPolicy) AccessTokenExpiresAt(ctx context.Context, sub oauth2.GrantSubject) (*time.Time, error) {
	p.access = sub.Scope.String()
	return p.TokenPolicy.AccessTokenExpiresAt(ctx, sub)
}
func (p *currentPolicy) RefreshTokenExpiresAt(ctx context.Context, sub oauth2.GrantSubject) (*time.Time, error) {
	p.refresh = sub.Scope.String()
	return p.TokenPolicy.RefreshTokenExpiresAt(ctx, sub)
}
func (p *currentPolicy) RefreshTokenFamilyExpiresAt(ctx context.Context, sub oauth2.GrantSubject, anchor time.Time) (*time.Time, error) {
	p.family = sub.Scope.String()
	return p.TokenPolicy.RefreshTokenFamilyExpiresAt(ctx, sub, anchor)
}

func TestRefreshUsesCurrentClientBeforeRotation(t *testing.T) {
	mem, sub, clock := memoryFixture(t)
	original, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	client := &updatedRegistration{sub.Client}
	policy := &currentPolicy{TokenPolicy: original, client: client}
	s := oauth2.ServerServices{Clock: clock, Tokens: mem, RefreshTokens: legacyRefreshStore{mem}, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}}
	sub.Scope = testScope(t, "read write")
	parent := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("old"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh"), FamilyID: "family", FamilyCreatedAt: new(clock())}}
	ctx := t.Context()
	if err := mem.Save(ctx, parent); err != nil {
		t.Fatal(err)
	}
	c := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: client, Public: true}, Method: oauth2.AuthNone}
	exchange := func() (*oauth2.Token, error) {
		return (oauth2.RefreshTokenGrant{}).Exchange(ctx, s, c, oauth2.GrantRequest{Form: url.Values{"refresh_token": {"refresh"}}})
	}
	for _, d := range []oauth2.ScopeDecision{{Kind: oauth2.RejectScope}, {Kind: oauth2.GrantScope, Scope: testScope(t, "admin")}} {
		policy.decision = d
		if _, err := exchange(); err == nil || oauth2.ProtocolError(err).Code() != "invalid_scope" {
			t.Fatal("expected policy refusal", err)
		}
	}
	policy.decision = oauth2.ScopeDecision{Kind: oauth2.GrantScope, Scope: testScope(t, "read")}
	next, err := exchange()
	if err != nil || next.Scope.String() != "read" || !next.Refresh.Scope.Equal(sub.Scope) {
		t.Fatal("expected current policy", err)
	}
	if policy.access != "read" || policy.refresh != "read write" || policy.family != "read write" {
		t.Fatal("expiry scopes", policy.access, policy.refresh, policy.family)
	}
	policy.decision = oauth2.ScopeDecision{Kind: oauth2.AcceptScope}
	legacy, err := (oauth2.RefreshTokenGrant{}).Exchange(ctx, s, c, oauth2.GrantRequest{Form: url.Values{"refresh_token": {next.Refresh.Value.Expose()}}})
	if err != nil || legacy.Scope.String() != "read" {
		t.Fatal("legacy store restored discarded scope", err)
	}
}
