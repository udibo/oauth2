package oauth2_test

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDelegationRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		subjectBinding, proof string
		mayAct                json.RawMessage
		allow                 bool
		want                  string
	}{
		{"bound subject without proof", "key", "", nil, true, "invalid_grant"},
		{"bound subject different key", "key", "other", nil, true, "invalid_grant"},
		{"may act denies", "", "", json.RawMessage(`{"sub":"somebody-else"}`), true, "invalid_grant"},
		{"may act unknown member", "", "", json.RawMessage(`{"unknown":"value"}`), true, "invalid_grant"},
		{"explicit policy denial", "", "", nil, false, "invalid_grant"},
		{"matching holder and actor", "key", "key", json.RawMessage(`{"sub":"app","client_id":"app"}`), true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, sub, now := memoryFixture(t)
			policy, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
			end := now().Add(time.Minute)
			tok := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &end}, AccessToken: "original"}
			if tc.subjectBinding != "" {
				tok.Confirmation = &oauth2.Confirmation{Thumbprint: tc.subjectBinding}
			}
			tok.Claims = map[string]json.RawMessage{"may_act": tc.mayAct}
			if tc.mayAct == nil {
				delete(tok.Claims, "may_act")
			}
			ctx := t.Context()
			if err := store.Save(ctx, tok); err != nil {
				t.Fatal(err)
			}
			grant := oauth2.TokenExchangeGrant{MayAct: func(context.Context, oauth2.TokenExchangeContext) (bool, error) { return tc.allow, nil }}
			svc := oauth2.ServerServices{Clock: now, Tokens: store, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}}
			c := &oauth2.AuthenticatedClient{Method: oauth2.AuthClientSecretBasic, Registration: &oauth2.RegisteredClient{Client: sub.Client}}
			req := oauth2.GrantRequest{Form: url.Values{"subject_token": {"original"}, "subject_token_type": {oauth2.AccessTokenType}}}
			if tc.proof != "" {
				req.Confirmation = &oauth2.Confirmation{Thumbprint: tc.proof}
			}
			got, err := grant.Exchange(ctx, svc, c, req)
			if tc.want != "" {
				if err == nil || oauth2.ProtocolError(err).Code() != tc.want || got != nil {
					t.Fatalf("expected %s, got %v", tc.want, err)
				}
				return
			}
			if err != nil || got == nil || got.Actor == nil || got.Confirmation == nil || got.Confirmation.Thumbprint != tc.proof || got.ExpiresAt == nil || !got.ExpiresAt.Equal(end) || got.Refresh != nil {
				t.Fatalf("did not preserve delegation bounds: %v", err)
			}
		})
	}
}
