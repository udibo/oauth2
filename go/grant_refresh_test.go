package oauth2_test

import (
	"context"
	"net/url"
	"sync/atomic"
	"testing"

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
