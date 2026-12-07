package contracttest

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

// IndependentCodeStore is the authorization-code slice exercised across connections.
type IndependentCodeStore interface {
	oauth2.TokenReader
	SaveAuthorizationCode(context.Context, oauth2.AuthorizationCode) error
	GetAuthorizationCode(context.Context, string) (*oauth2.AuthorizationCode, error)
	ExchangeCode(context.Context, string, oauth2.AuthorizationCode, oauth2.Token) (oauth2.CodeExchange, error)
}

// IndependentDeviceStore is the device-code slice exercised across connections.
type IndependentDeviceStore interface {
	oauth2.TokenReader
	SaveDeviceAuthorization(context.Context, oauth2.DeviceAuthorization) error
	GetDeviceAuthorization(context.Context, oauth2.DeviceKey) (*oauth2.DeviceAuthorization, error)
	ExchangeDeviceCode(context.Context, string, oauth2.DeviceAuthorization, oauth2.Token) (oauth2.CodeExchange, error)
}

// IndependentRotationStore is the refresh-token slice exercised across connections.
type IndependentRotationStore interface {
	oauth2.TokenReader
	Save(context.Context, oauth2.Token) error
	GetRefreshToken(context.Context, string) (*oauth2.Token, error)
	Rotate(context.Context, string, oauth2.Token) (bool, error)
}

// OpenGrantHandle opens a new, independently closable connection to the same
// isolated backend. One call saves the parent and closes before workers open.
type OpenGrantHandle[S any] func(*testing.T) (S, func())

type grantCase[S oauth2.TokenReader] struct {
	suite, restart, race string
	save                 func(context.Context, S, string) error
	claim                func(context.Context, S, string, oauth2.Token) (bool, error)
	checkSpent           func(context.Context, S, string) error
	checkSuccessor       func(context.Context, S, oauth2.Token, bool) error
}

func exchanged(out oauth2.CodeExchange, err error, expected string) (bool, error) {
	if err != nil {
		return false, err
	}
	switch out.Kind {
	case oauth2.Exchanged:
		if out.Token == nil || out.Token.AccessToken.Expose() != expected {
			return false, errors.New("exchange did not return the winning token")
		}
		return true, nil
	case oauth2.Claimed:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected exchange outcome %v", out.Kind)
	}
}

// IndependentCodeExchange verifies persistence after close and a single
// redemption by eight concurrent connections.
func IndependentCodeExchange(t *testing.T, open OpenGrantHandle[IndependentCodeStore], sub oauth2.GrantSubject, clock oauth2.Clock) {
	expiresAt := clock().Add(time.Hour)
	code := func(id string) oauth2.AuthorizationCode {
		return oauth2.AuthorizationCode{Code: oauth2.MustSecret(id), GrantSubject: sub, ExpiresAt: expiresAt}
	}
	runGrantCases(t, open, sub, grantCase[IndependentCodeStore]{
		suite: "code-exchange", restart: "exchanges-code-after-writer-closes", race: "hands-code-exactly-n-handles",
		save: func(ctx context.Context, s IndependentCodeStore, id string) error {
			return s.SaveAuthorizationCode(ctx, code(id))
		},
		claim: func(ctx context.Context, s IndependentCodeStore, id string, token oauth2.Token) (bool, error) {
			out, err := s.ExchangeCode(ctx, id, code(id), token)
			return exchanged(out, err, token.AccessToken.Expose())
		},
		checkSpent: func(ctx context.Context, s IndependentCodeStore, id string) error {
			c, err := s.GetAuthorizationCode(ctx, id)
			if err == nil && c != nil {
				return errors.New("authorization code still claimable")
			}
			return err
		},
	})
}

// IndependentDeviceCodeExchange also checks that both device indexes are consumed.
func IndependentDeviceCodeExchange(t *testing.T, open OpenGrantHandle[IndependentDeviceStore], sub oauth2.GrantSubject, clock oauth2.Clock) {
	expiresAt := clock().Add(time.Hour)
	code := func(id string) oauth2.DeviceAuthorization {
		return oauth2.DeviceAuthorization{DeviceCode: oauth2.MustSecret(id), UserCode: oauth2.MustSecret("user-" + id), GrantSubject: sub, Authorized: true, ExpiresAt: expiresAt}
	}
	runGrantCases(t, open, sub, grantCase[IndependentDeviceStore]{
		suite: "device-code-exchange", restart: "exchanges-authorization-after-writer-closes", race: "hands-authorization-exactly-n-handles",
		save: func(ctx context.Context, s IndependentDeviceStore, id string) error {
			return s.SaveDeviceAuthorization(ctx, code(id))
		},
		claim: func(ctx context.Context, s IndependentDeviceStore, id string, token oauth2.Token) (bool, error) {
			out, err := s.ExchangeDeviceCode(ctx, id, code(id), token)
			return exchanged(out, err, token.AccessToken.Expose())
		},
		checkSpent: func(ctx context.Context, s IndependentDeviceStore, id string) error {
			for _, key := range []oauth2.DeviceKey{oauth2.ByDeviceCode(id), oauth2.ByUserCode(code(id).UserCode.Expose())} {
				c, err := s.GetDeviceAuthorization(ctx, key)
				if err != nil {
					return err
				}
				if c != nil {
					return errors.New("device authorization still claimable")
				}
			}
			return nil
		},
	})
}

// IndependentRefreshRotation verifies the parent and all losing successors
// disappear from both active token indexes.
func IndependentRefreshRotation(t *testing.T, open OpenGrantHandle[IndependentRotationStore], sub oauth2.GrantSubject) {
	runGrantCases(t, open, sub, grantCase[IndependentRotationStore]{
		suite: "token-rotation", restart: "rotates-token-after-writer-closes", race: "one-successor-n-handles",
		save: func(ctx context.Context, s IndependentRotationStore, id string) error {
			return s.Save(ctx, oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("parent-" + id), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret(id), FamilyID: id}})
		},
		claim: func(ctx context.Context, s IndependentRotationStore, id string, token oauth2.Token) (bool, error) {
			return s.Rotate(ctx, id, token)
		},
		checkSpent: func(ctx context.Context, s IndependentRotationStore, id string) error {
			parent, err := s.GetRefreshToken(ctx, id)
			if err != nil {
				return err
			}
			if parent != nil {
				return errors.New("parent refresh token still live")
			}
			access, err := s.GetToken(ctx, "parent-"+id)
			if err == nil && access != nil {
				return errors.New("parent access token still live")
			}
			return err
		},
		checkSuccessor: func(ctx context.Context, s IndependentRotationStore, token oauth2.Token, won bool) error {
			r, err := s.GetRefreshToken(ctx, token.Refresh.Value.Expose())
			if err == nil && (r != nil) != won {
				return errors.New("successor refresh index disagrees with rotation")
			}
			return err
		},
	})
}

func runGrantCases[S oauth2.TokenReader](t *testing.T, open OpenGrantHandle[S], sub oauth2.GrantSubject, c grantCase[S]) {
	t.Helper()
	t.Run("[contract:"+c.suite+"/independent-handles-not-covered]", func(t *testing.T) { t.Skip("this fixture exercises independent connections") })
	for _, row := range []struct {
		name    string
		workers int
	}{{c.restart, 1}, {c.race, 8}} {
		t.Run("[contract:"+c.suite+"/independent-handles/"+row.name+"]", func(t *testing.T) {
			ctx := t.Context()
			parent := c.suite + "-" + row.name
			writer, closeWriter := open(t)
			err := c.save(ctx, writer, parent)
			closeWriter()
			if err != nil {
				t.Fatal(err)
			}
			type result struct {
				token oauth2.Token
				won   bool
				err   error
			}
			start := make(chan struct{})
			done := make(chan result, row.workers)
			// Open every connection before starting any worker.
			handles := make([]S, row.workers)
			for i := range handles {
				h, closeHandle := open(t)
				handles[i] = h
				t.Cleanup(closeHandle)
			}
			for i, h := range handles {
				go func() {
					tok := oauth2.Token{AccessToken: oauth2.MustSecret(fmt.Sprintf("%s-%d", parent, i)), AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}}
					if c.checkSuccessor != nil {
						tok.Refresh = &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh-" + tok.AccessToken.Expose()), FamilyID: parent}
					}
					<-start
					won, err := c.claim(ctx, h, parent, tok)
					done <- result{tok, won, err}
				}()
			}
			close(start)
			results := make([]result, row.workers)
			for i := range results {
				results[i] = <-done
			}
			reader, closeReader := open(t)
			defer closeReader()
			wins := 0
			for _, r := range results {
				if r.err != nil {
					t.Fatal(r.err)
				}
				if r.won {
					wins++
				}
				token, err := reader.GetToken(ctx, r.token.AccessToken.Expose())
				if err != nil || (token != nil) != r.won || token != nil && !token.AccessToken.Equal(r.token.AccessToken) {
					t.Fatalf("stored access token disagrees with claim: won=%v err=%v", r.won, err)
				}
				if c.checkSuccessor != nil {
					if err := c.checkSuccessor(ctx, reader, r.token, r.won); err != nil {
						t.Fatal(err)
					}
				}
			}
			if wins != 1 {
				t.Fatalf("%d workers won, want one", wins)
			}
			if err := c.checkSpent(ctx, reader, parent); err != nil {
				t.Fatal(err)
			}
		})
	}
}
