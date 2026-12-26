package oauth2_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestExchangePolicyBounds(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		public, allowPublic, impersonate bool
		depth                            int
		want                             string
	}{
		{"depth refused", false, false, false, 1, "invalid_request"},
		{"public refused", true, false, false, 2, "invalid_client"},
		{"public opted in", true, true, false, 2, ""},
		{"retain existing chain on impersonation", false, false, true, 2, ""},
		{"invalid configuration", false, false, false, 9, "server_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, sub, clock := memoryFixture(t)
			ctx := t.Context()
			p, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
			now := clock()
			until := now.Add(time.Minute)
			original := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, Actor: &oauth2.Actor{Subject: "previous", ClientID: "previous"}, Authentication: &oauth2.AuthenticationContext{AuthTime: &now, AMR: []string{"pwd"}}, ExpiresAt: &until}, AccessToken: oauth2.MustSecret("presented")}
			if err := store.Save(ctx, original); err != nil {
				t.Fatal(err)
			}
			g := oauth2.TokenExchangeGrant{MaxActorDepth: tc.depth,
				MayAct: func(_ context.Context, c oauth2.TokenExchangeContext) (bool, error) {
					c.Actor.Actor.Subject = "mutated"
					*c.SubjectToken.ExpiresAt = until.Add(time.Hour)
					c.SubjectToken.Authentication.AMR[0] = "mutated"
					return true, nil
				},
				Impersonate: func(_ context.Context, c oauth2.TokenExchangeContext) (bool, error) {
					if c.Actor.Actor.Subject != "previous" || !c.SubjectToken.ExpiresAt.Equal(until) {
						t.Fatal("policy inputs shared")
					}
					return tc.impersonate, nil
				},
			}
			if tc.allowPublic {
				g.AllowPublicClient = func(_ context.Context, c oauth2.Client) (bool, error) {
					return c.ClientID() == sub.Client.ClientID(), nil
				}
			}
			svc := oauth2.ServerServices{Clock: clock, Tokens: store, Generator: oauth2.OpaqueTokenGenerator{}, Policy: p}
			client := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client, Public: tc.public}, Method: oauth2.AuthClientSecretBasic}
			if tc.public {
				client.Method = oauth2.AuthNone
			}
			req := oauth2.GrantRequest{Form: url.Values{"subject_token": {"presented"}, "subject_token_type": {oauth2.AccessTokenType}}}
			got, err := g.Exchange(ctx, svc, client, req)
			if tc.want != "" {
				if err == nil || oauth2.ProtocolError(err).Code() != tc.want || got != nil {
					t.Fatal(err, got)
				}
				return
			}
			if err != nil || got == nil {
				t.Fatal(err)
			}
			if got.Authentication == nil || got.Authentication.AMR[0] != "pwd" || !got.ExpiresAt.Equal(until) || got.Refresh != nil || got.ExchangedFrom == "" {
				t.Fatal(got)
			}
			a := got.Actor
			if !tc.impersonate {
				if a == nil || a.Subject != sub.Client.ClientID() {
					t.Fatal(a)
				}
				a = a.Actor
			}
			if a == nil || a.Subject != "previous" || a.Actor != nil {
				t.Fatal(a)
			}
		})
	}
}
