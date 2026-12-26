package oauth2_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestTokenExchangeRefusals(t *testing.T) {
	failure := errors.New("hook failed")
	allow := func(context.Context, oauth2.TokenExchangeContext) (bool, error) { return true, nil }
	type exchange struct {
		grant  oauth2.TokenExchangeGrant
		svc    oauth2.ServerServices
		client *oauth2.AuthenticatedClient
		req    oauth2.GrantRequest
	}
	for name, tc := range map[string]struct {
		change func(*exchange)
		want   string
		err    error
	}{
		"audience and resource differ": {change: func(e *exchange) {
			e.req.Form.Set("audience", "https://a.example/")
			e.req.Form.Set("resource", "https://b.example/")
		}, want: "invalid_target"},
		"placeholder subject token": {change: func(e *exchange) { e.req.Form.Set("subject_token", oauth2.SecretPlaceholder) }, want: "invalid_request"},
		"unknown subject token":     {change: func(e *exchange) { e.req.Form.Set("subject_token", "missing") }, want: "invalid_request"},
		"unknown actor token": {change: func(e *exchange) {
			e.req.Form.Set("actor_token", "missing")
			e.req.Form.Set("actor_token_type", oauth2.AccessTokenType)
		}, want: "invalid_request"},
		"actor depth out of range": {change: func(e *exchange) { e.grant.MaxActorDepth = 9 }},
		"public client not allowed": {change: func(e *exchange) {
			e.client.Method, e.client.Registration.Public = oauth2.AuthNone, true
			e.grant.AllowPublicClient = func(context.Context, oauth2.Client) (bool, error) { return false, nil }
		}, want: "invalid_client"},
		"public client check fails": {change: func(e *exchange) {
			e.client.Method, e.client.Registration.Public = oauth2.AuthNone, true
			e.grant.AllowPublicClient = func(context.Context, oauth2.Client) (bool, error) { return false, failure }
		}, err: failure},
		"malformed scope": {change: func(e *exchange) { e.req.Form.Set("scope", "read  write") }, want: "invalid_scope"},
		"resource refused": {change: func(e *exchange) {
			e.req.Form.Set("resource", "https://api.example/")
			e.svc.ResourcePolicy = func(context.Context, oauth2.GrantSubject, string, oauth2.GrantType) (bool, error) { return false, nil }
		}, want: "invalid_target"},
		"resource policy fails": {change: func(e *exchange) {
			e.svc.ResourcePolicy = func(context.Context, oauth2.GrantSubject, string, oauth2.GrantType) (bool, error) {
				return false, failure
			}
		}, err: failure},
		"no actor policy": {change: func(e *exchange) { e.grant.MayAct = nil }, want: "invalid_request"},
		"actor policy fails": {change: func(e *exchange) {
			e.grant.MayAct = func(context.Context, oauth2.TokenExchangeContext) (bool, error) { return false, failure }
		}, err: failure},
		"impersonation check fails": {change: func(e *exchange) {
			e.grant.Impersonate = func(context.Context, oauth2.TokenExchangeContext) (bool, error) { return false, failure }
		}, err: failure},
	} {
		t.Run(name, func(t *testing.T) {
			store, sub, now := memoryFixture(t)
			policy, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
			end := now().Add(time.Minute)
			if err := store.Save(t.Context(), oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &end}, AccessToken: oauth2.MustSecret("original")}); err != nil {
				t.Fatal(err)
			}
			e := exchange{
				grant:  oauth2.TokenExchangeGrant{MayAct: allow},
				svc:    oauth2.ServerServices{Clock: now, Tokens: store, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}},
				client: &oauth2.AuthenticatedClient{Method: oauth2.AuthClientSecretBasic, Registration: &oauth2.RegisteredClient{Client: sub.Client}},
				req:    oauth2.GrantRequest{Form: url.Values{"subject_token": {"original"}, "subject_token_type": {oauth2.AccessTokenType}}},
			}
			tc.change(&e)
			got, err := e.grant.Exchange(t.Context(), e.svc, e.client, e.req)
			switch {
			case got != nil || err == nil:
				t.Fatal(got, err)
			case tc.want != "" && (oauth2.ProtocolError(err) == nil || oauth2.ProtocolError(err).Code() != tc.want):
				t.Fatalf("%v, want %s", err, tc.want)
			case tc.err != nil && !errors.Is(err, tc.err):
				t.Fatalf("%v, want %v", err, tc.err)
			}
		})
	}
}
