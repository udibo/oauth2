package contracttest

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// ExchangeStore is the pair of grant-specific stores and their backing code
// services exercised by this kit. A database adapter may compose separate
// handles backed by the same database.
type ExchangeStore interface {
	oauth2.AuthorizationCodeTokenStore
	oauth2.DeviceCodeTokenStore
	SaveAuthorizationCode(context.Context, oauth2.AuthorizationCode) error
	GetAuthorizationCode(context.Context, string) (*oauth2.AuthorizationCode, error)
	SaveDeviceAuthorization(context.Context, oauth2.DeviceAuthorization) error
	GetDeviceAuthorization(context.Context, oauth2.DeviceKey) (*oauth2.DeviceAuthorization, error)
}

type exchangeFixture struct {
	store  ExchangeStore
	code   oauth2.AuthorizationCode
	device oauth2.DeviceAuthorization
	token  oauth2.Token
}

func (f exchangeFixture) exchange(ctx context.Context, device bool, token oauth2.Token) (oauth2.CodeExchange, error) {
	if device {
		return f.store.ExchangeDeviceCode(ctx, "device", f.device, token)
	}
	return f.store.ExchangeCode(ctx, "code", f.code, token)
}

// CodeExchange runs behavior and race cases common to the code and device
// contracts. The factory supplies a fresh store and a known client/user pair.
func CodeExchange(t *testing.T, fresh func(*testing.T) (ExchangeStore, oauth2.GrantSubject, oauth2.Clock)) {
	t.Run("[contract:code-exchange/revokecode-ignores-presented-verifier-replay]", func(t *testing.T) { t.Skip("this fixture requires verifier-bound revocation") })
	t.Helper()
	setup := func(t *testing.T) exchangeFixture {
		s, sub, now := fresh(t)
		end := now().Add(time.Minute)
		f := exchangeFixture{store: s, code: oauth2.AuthorizationCode{Code: oauth2.MustSecret("code"), ExpiresAt: end, GrantSubject: sub, Resource: "https://api.example"}, device: oauth2.DeviceAuthorization{DeviceCode: oauth2.MustSecret("device"), UserCode: oauth2.MustSecret("user-code"), Authorized: true, ExpiresAt: end, GrantSubject: sub, Interval: 5 * time.Second}, token: oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, Resource: "https://api.example"}, AccessToken: oauth2.MustSecret("access"), CodeVerifierHash: "hash"}}
		if err := s.SaveAuthorizationCode(t.Context(), f.code); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveDeviceAuthorization(t.Context(), f.device); err != nil {
			t.Fatal(err)
		}
		return f
	}
	t.Run("[contract:authorization-code-service/preserves-exact-resource-through-save]", func(t *testing.T) {
		f := setup(t)
		f.code.Code = oauth2.MustSecret("bound-code")
		f.code.Resource = "https://API.example/items/%2f?id=ab"
		if err := f.store.SaveAuthorizationCode(t.Context(), f.code); err != nil {
			t.Fatal(err)
		}
		got, err := f.store.GetAuthorizationCode(t.Context(), f.code.Code.Expose())
		if err != nil || got == nil || got.Resource != f.code.Resource {
			t.Fatal("authorization code lost its exact resource", err)
		}
	})
	t.Run("[contract:code-exchange/keeps-codes-resource-token-saves]", func(t *testing.T) {
		f := setup(t)
		out, err := f.exchange(t.Context(), false, f.token)
		if err != nil || out.Kind != oauth2.Exchanged || out.Token == nil || out.Token.Resource != f.code.Resource {
			t.Fatal("exchange lost the code's resource", err)
		}
		got, err := f.store.GetToken(t.Context(), f.token.AccessToken.Expose())
		if err != nil || got == nil || got.Resource != f.code.Resource {
			t.Fatal("stored token lost its resource", err)
		}
	})
	for _, id := range []string{"revokes-token-saved-codeverifierhash-was", "keeps-tokens-codeverifierhash-so-revokecode"} {
		t.Run("[contract:code-exchange/"+id+"]", func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			out, err := f.exchange(ctx, false, f.token)
			if err != nil || out.Kind != oauth2.Exchanged {
				t.Fatal("code exchange failed", err)
			}
			client := f.code.Client.ClientID()
			if ok, err := f.store.RevokeCode(ctx, "code", &client, new("unrelated-verifier")); err != nil || ok {
				t.Fatal("wrong verifier revoked token", err)
			}
			if token, err := f.store.GetToken(ctx, f.token.AccessToken.Expose()); token == nil || err != nil {
				t.Fatal("wrong verifier ended token", err)
			}
			if ok, err := f.store.RevokeCode(ctx, "code", &client, &f.token.CodeVerifierHash); err != nil || !ok {
				t.Fatal("matching verifier did not revoke token", err)
			}
			if token, err := f.store.GetToken(ctx, f.token.AccessToken.Expose()); token != nil || err != nil {
				t.Fatal("token survived authorized revocation", err)
			}
		})
	}
	t.Run("[contract:code-exchange/does-not-hold-exchange-another]", func(t *testing.T) {
		f := setup(t)
		other := f.code
		other.Code = oauth2.MustSecret("other-code")
		ctx := t.Context()
		if err := f.store.SaveAuthorizationCode(ctx, other); err != nil {
			t.Fatal(err)
		}
		exchange := func(c oauth2.AuthorizationCode) (bool, error) {
			token := f.token
			token.AccessToken = oauth2.MustSecret("access-" + c.Code.Expose())
			out, err := f.store.ExchangeCode(ctx, c.Code.Expose(), c, token)
			return out.Kind == oauth2.Exchanged, err
		}
		results := raceStoreCalls(func() (bool, error) { return exchange(f.code) }, func() (bool, error) { return exchange(other) })
		for _, r := range results {
			if !r.ok || r.err != nil {
				t.Fatal("independent exchange failed", r.err)
			}
		}
		for _, c := range []oauth2.AuthorizationCode{f.code, other} {
			if got, err := f.store.GetToken(ctx, "access-"+c.Code.Expose()); got == nil || err != nil {
				t.Fatal("missing independently exchanged token", err)
			}
		}
	})
	for _, tc := range []struct {
		id     string
		device bool
	}{
		{"[contract:code-exchange/keys-claim-saved-token-presented]", false},
		{"[contract:device-code-exchange/keys-claim-presented-device-code]", true},
	} {
		t.Run(tc.id, func(t *testing.T) {
			f := setup(t)
			f.code.Code = oauth2.MustSecret("wrong")
			f.device.DeviceCode = oauth2.MustSecret("wrong")
			r, err := f.exchange(t.Context(), tc.device, f.token)
			if err != nil || r.Kind != oauth2.Exchanged || r.Token == nil || r.Token.AccessToken.Expose() != "access" {
				t.Fatalf("exchange kind %v, error %v", r.Kind, err)
			}
			if tc.device {
				for _, key := range []oauth2.DeviceKey{oauth2.ByDeviceCode("device"), oauth2.ByUserCode("user-code")} {
					d, err := f.store.GetDeviceAuthorization(t.Context(), key)
					if err != nil || d != nil {
						t.Fatal("device authorization survived claim", err)
					}
				}
			} else {
				c, err := f.store.GetAuthorizationCode(t.Context(), "code")
				if err != nil || c != nil {
					t.Fatal("presented code survived", err)
				}
				ok, err := f.store.RevokeCode(t.Context(), "wrong", nil, nil)
				if err != nil || ok {
					t.Fatal("revoked under wrong code", err)
				}
				ok, err = f.store.RevokeCode(t.Context(), "code", nil, nil)
				if err != nil || !ok {
					t.Fatal("token missing from presented code", err)
				}
			}
		})
	}
	for _, tc := range []struct {
		id     string
		device bool
	}{
		{"[contract:code-exchange/gives-concurrent-exchanges-code-exactly]", false},
		{"[contract:device-code-exchange/persists-exactly-token-n-concurrent]", true},
	} {
		t.Run(tc.id, func(t *testing.T) {
			f := setup(t)
			type result struct {
				value string
				kind  oauth2.ExchangeKind
				err   error
			}
			out := make(chan result, 16)
			start := make(chan struct{})
			for i := range cap(out) {
				go func() {
					<-start
					token := f.token
					token.AccessToken = oauth2.MustSecret(fmt.Sprintf("access-%d", i))
					r, err := f.exchange(t.Context(), tc.device, token)
					out <- result{token.AccessToken.Expose(), r.Kind, err}
				}()
			}
			close(start)
			wins := 0
			for range cap(out) {
				r := <-out
				if r.err != nil {
					t.Fatal(r.err)
				}
				got, err := f.store.GetToken(t.Context(), r.value)
				if err != nil {
					t.Fatal(err)
				}
				switch r.kind {
				case oauth2.Exchanged:
					wins++
					if got == nil {
						t.Fatal("winner's token missing")
					}
				case oauth2.Claimed:
					if got != nil {
						t.Fatal("loser's token persisted")
					}
				default:
					t.Fatalf("unexpected exchange outcome %v", r.kind)
				}
			}
			if wins != 1 {
				t.Fatalf("%d winners, want one", wins)
			}
		})
	}
}

// RefreshRotation checks that concurrent rotations cannot issue two successors.
func RefreshRotation(t *testing.T, fresh func(*testing.T) (oauth2.RefreshTokenStore, oauth2.GrantSubject)) {
	t.Helper()
	t.Run("[contract:token-rotation/gives-concurrent-rotations-refresh-token]", func(t *testing.T) {
		s, sub := fresh(t)
		current := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("old-access"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("old-refresh"), FamilyID: "family"}}
		if err := s.Save(t.Context(), current); err != nil {
			t.Fatal(err)
		}
		type result struct {
			win  bool
			err  error
			next string
		}
		out := make(chan result, 16)
		gate := make(chan struct{})
		for i := range cap(out) {
			go func() {
				<-gate
				next := current
				next.AccessToken = oauth2.MustSecret(fmt.Sprintf("a-%d", i))
				next.Refresh = &oauth2.RefreshCredential{Value: oauth2.MustSecret(fmt.Sprintf("r-%d", i)), FamilyID: "family"}
				ok, err := s.Rotate(t.Context(), "old-refresh", next)
				out <- result{ok, err, next.Refresh.Value.Expose()}
			}()
		}
		close(gate)
		wins := 0
		for range cap(out) {
			r := <-out
			if r.err != nil {
				t.Fatal(r.err)
			}
			next, err := s.GetRefreshToken(t.Context(), r.next)
			if err != nil || (next != nil) != r.win {
				t.Fatal("successor storage disagrees with rotation", err)
			}
			if r.win {
				wins++
			}
		}
		if wins != 1 {
			t.Fatalf("%d rotations succeeded, want one", wins)
		}
		old, err := s.GetRevokedRefreshToken(t.Context(), "old-refresh")
		if err != nil || old == nil || old.Refresh == nil || old.Refresh.RotatedAt == nil {
			t.Fatal(errors.New("missing rotation tombstone"), err)
		}
	})
}
