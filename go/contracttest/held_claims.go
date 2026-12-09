package contracttest

import (
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// HeldStore implements the three atomic claim-and-insert operations.
type HeldStore interface {
	ExchangeStore
	oauth2.RefreshTokenStore
}

// HeldClaimFixture arms a one-shot barrier inside the next atomic operation.
// HoldNextInsert must signal after claiming the presented credential and
// before insertion. If fail is true, insertion must fail on release with
// no partial write. Other operations must go through the ordinary store.
type HeldClaimFixture struct {
	Store          HeldStore
	Subject        oauth2.GrantSubject
	Clock          oauth2.Clock
	HoldNextInsert func(fail bool) (reached <-chan struct{}, release func())
}

type claimResult struct {
	token *oauth2.Token
	won   bool
	err   error
}

func callClaim(f func() claimResult) <-chan claimResult {
	done := make(chan claimResult, 1)
	go func() { done <- f() }()
	return done
}

func claimDone(t *testing.T, done <-chan claimResult) claimResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("claim did not finish")
		return claimResult{}
	}
}

// Start a second call while the first is held. Stores may finish the loser
// immediately or wait for commit. In either case only the first call may win.
func duringClaim(t *testing.T, f HeldClaimFixture, fail bool, first, second func() claimResult) (claimResult, claimResult) {
	t.Helper()
	reached, release := f.HoldNextInsert(fail)
	release = sync.OnceFunc(release)
	defer release()
	one := callClaim(first)
	select {
	case <-reached:
	case r := <-one:
		t.Fatalf("first operation finished before the insert barrier: %v", r.err)
	case <-time.After(5 * time.Second):
		t.Fatal("insert barrier was never reached")
	}
	var other claimResult
	if second != nil {
		started := make(chan struct{})
		two := callClaim(func() claimResult { close(started); return second() })
		<-started
		select {
		case other = <-two:
		case <-time.After(100 * time.Millisecond):
			release()
			other = claimDone(t, two)
		}
	}
	release()
	return claimDone(t, one), other
}

// HeldClaims runs the shared contention and rollback cases against adapters
// that can pause an insertion after a claim. Each case gets a fresh fixture.
func HeldClaims(t *testing.T, fresh func(*testing.T) HeldClaimFixture) {
	for _, kind := range []string{"code-exchange", "device-code-exchange", "token-rotation"} {
		for _, fail := range []bool{false, true} {
			id := "refuses-second-exchange-starts-first"
			if kind == "token-rotation" {
				id = "refuses-second-rotation-starts-first"
			}
			if fail {
				id = "rolls-claim-back-insert-fails"
			}
			t.Run("[contract:"+kind+"/"+id+"]", func(t *testing.T) {
				f := fresh(t)
				c := tokenCase{t: t, ctx: t.Context(), store: f.Store, sub: f.Subject, at: f.Clock()}
				parent, first, second := c.token("parent", "family"), c.token("first", "family"), c.token("second", "family")
				code := oauth2.AuthorizationCode{Code: oauth2.MustSecret("code"), GrantSubject: f.Subject, ExpiresAt: f.Clock().Add(time.Minute)}
				device := oauth2.DeviceAuthorization{DeviceCode: oauth2.MustSecret("device"), UserCode: oauth2.MustSecret("user-code"), Authorized: true, GrantSubject: f.Subject, ExpiresAt: code.ExpiresAt}
				var setupErr error
				switch kind {
				case "code-exchange":
					setupErr = f.Store.SaveAuthorizationCode(c.ctx, code)
				case "device-code-exchange":
					setupErr = f.Store.SaveDeviceAuthorization(c.ctx, device)
				case "token-rotation":
					c.save(parent)
				}
				if setupErr != nil {
					t.Fatal(setupErr)
				}
				run := func(v oauth2.Token) claimResult {
					if kind == "token-rotation" {
						ok, err := f.Store.Rotate(c.ctx, parent.Refresh.Value.Expose(), v)
						return claimResult{won: ok, err: err}
					}
					var out oauth2.CodeExchange
					var err error
					if kind == "code-exchange" {
						out, err = f.Store.ExchangeCode(c.ctx, code.Code.Expose(), code, v)
					} else {
						out, err = f.Store.ExchangeDeviceCode(c.ctx, device.DeviceCode.Expose(), device, v)
					}
					if err == nil && out.Kind != oauth2.Exchanged && out.Kind != oauth2.Claimed {
						t.Error("unexpected exchange outcome", out.Kind)
					}
					if out.Kind == oauth2.Exchanged && (out.Token == nil || !out.Token.AccessToken.Equal(v.AccessToken)) {
						t.Error("exchange returned the wrong token")
					}
					return claimResult{won: out.Kind == oauth2.Exchanged, err: err}
				}
				var competing func() claimResult
				if !fail {
					competing = func() claimResult { return run(second) }
				}
				winner, loser := duringClaim(t, f, fail, func() claimResult { return run(first) }, competing)
				if fail {
					if winner.won {
						t.Fatal("failed insert won the claim")
					}
					c.live(first, false)
					if c.tomb(first) != nil {
						t.Fatal("failed insert created a tombstone")
					}
					if kind == "token-rotation" {
						c.live(parent, true)
						if c.tomb(parent) != nil {
							t.Fatal("parent tombstoned on failure")
						}
					}
					switch kind {
					case "code-exchange":
						saved, err := f.Store.GetAuthorizationCode(c.ctx, code.Code.Expose())
						if err != nil || saved == nil {
							t.Fatal("failed insert lost the authorization code", err)
						}
					case "device-code-exchange":
						for _, key := range []oauth2.DeviceKey{oauth2.ByDeviceCode(device.DeviceCode.Expose()), oauth2.ByUserCode(device.UserCode.Expose())} {
							saved, err := f.Store.GetDeviceAuthorization(c.ctx, key)
							if err != nil || saved == nil || !saved.Authorized {
								t.Fatal("failed insert lost the approved device authorization", err)
							}
						}
					}
					retry := run(second)
					if retry.err != nil || !retry.won {
						t.Fatal("failed insert did not release the claim", retry.err)
					}
					c.live(second, true)
				} else {
					if !winner.won || winner.err != nil || loser.won || loser.err != nil {
						t.Fatalf("wrong winner: first %t (%v), second %t (%v)", winner.won, winner.err, loser.won, loser.err)
					}
					c.live(first, true)
					c.live(second, false)
				}
				if kind == "token-rotation" {
					c.live(parent, false)
				}
			})
		}
	}
	t.Run("[contract:token-rotation/leaves-no-live-member-revoke]", func(t *testing.T) {
		f := fresh(t)
		c := tokenCase{t: t, ctx: t.Context(), store: f.Store, sub: f.Subject, at: f.Clock()}
		parent, next := c.token("parent", "family"), c.token("next", "family")
		c.save(parent)
		rotate := func() claimResult {
			ok, err := f.Store.Rotate(c.ctx, parent.Refresh.Value.Expose(), next)
			return claimResult{won: ok, err: err}
		}
		revoke := func() claimResult {
			ok, err := revokeLikeTheEndpoint(&c, parent.Refresh.Value.Expose())
			return claimResult{won: ok, err: err}
		}
		rotated, revoked := duringClaim(t, f, false, rotate, revoke)
		if rotated.err != nil || revoked.err != nil {
			t.Fatal(rotated.err, revoked.err)
		}
		if !revoked.won {
			t.Fatal("revoking the token being rotated found neither the live token nor its rotated-out tombstone, so the family was never revoked")
		}
		c.live(parent, false)
		c.live(next, false)
	})
	t.Run("[contract:token-rotation/answers-replay-arrives-rotation-held]", func(t *testing.T) {
		f := fresh(t)
		c := tokenCase{t: t, ctx: t.Context(), store: f.Store, sub: f.Subject, at: f.Clock()}
		parent := c.token("parent", "family")
		c.save(parent)
		policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: f.Clock})
		if err != nil {
			t.Fatal(err)
		}
		services := oauth2.ServerServices{RefreshTokens: f.Store, Tokens: f.Store, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}, Clock: f.Clock}
		client := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: f.Subject.Client, Public: true}, Method: oauth2.AuthNone}
		refresh := func() claimResult {
			token, err := (oauth2.RefreshTokenGrant{}).Exchange(c.ctx, services, client, oauth2.GrantRequest{Form: url.Values{"refresh_token": {parent.Refresh.Value.Expose()}}})
			return claimResult{token: token, won: err == nil, err: err}
		}
		first, replay := duringClaim(t, f, false, refresh, refresh)
		if first.err != nil || first.token == nil || first.token.Refresh == nil || replay.err == nil || oauth2.ProtocolError(replay.err).Code() != "invalid_grant" {
			t.Fatal("concurrent refresh outcomes", first.err, replay.err)
		}
		c.live(parent, false)
		c.live(*first.token, true)
	})
}
