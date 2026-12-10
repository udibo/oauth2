package oauth2_test

import (
	"context"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestGenerateTokenRefusesIncompleteServices(t *testing.T) {
	store, sub, now := memoryFixture(t)
	policy, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
	full := oauth2.ServerServices{Clock: now, Tokens: store, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}}
	req := oauth2.AccessTokenRequest{GrantSubject: sub}
	later := now().Add(time.Hour)
	noClock := full
	noClock.Clock = nil
	noPolicy := full
	noPolicy.Policy = nil
	for name, tc := range map[string]struct {
		s    oauth2.ServerServices
		req  oauth2.AccessTokenRequest
		opts oauth2.TokenGenerationOptions
	}{
		"no policy":                {noPolicy, req, oauth2.TokenGenerationOptions{}},
		"refresh without a clock":  {noClock, req, oauth2.TokenGenerationOptions{AllowRefresh: true}},
		"family expiry, no clock":  {noClock, req, oauth2.TokenGenerationOptions{FamilyExpiresAt: &later}},
		"rotation without refresh": {full, req, oauth2.TokenGenerationOptions{PreviousRefresh: &oauth2.RefreshCredential{FamilyID: "f"}}},
		"rotation without a user":  {full, oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: sub.Client, Scope: sub.Scope}}, oauth2.TokenGenerationOptions{AllowRefresh: true, PreviousRefresh: &oauth2.RefreshCredential{FamilyID: "f"}}},
		"no client":                {full, oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{User: sub.User}}, oauth2.TokenGenerationOptions{}},
	} {
		if tok, err := tc.s.GenerateToken(t.Context(), tc.req, tc.opts); err == nil {
			t.Error(name, tok)
		}
	}
}

func TestMemoryTokenStoreRefusesUnsafeRotation(t *testing.T) {
	store, sub, now := memoryFixture(t)
	ctx := t.Context()
	end := now().Add(time.Hour)
	current := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &end}, AccessToken: oauth2.MustSecret("a1"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("r1"), FamilyID: "f1"}}
	if err := store.Save(ctx, current); err != nil {
		t.Fatal(err)
	}
	next := current
	next.AccessToken = oauth2.MustSecret("a2")
	if _, err := store.Rotate(ctx, "r1", oauth2.Token{AccessTokenRequest: next.AccessTokenRequest, AccessToken: oauth2.MustSecret("a2")}); err == nil {
		t.Error("rotation without a refresh token")
	}
	next.Refresh = &oauth2.RefreshCredential{Value: oauth2.MustSecret("r2"), FamilyID: "other"}
	if _, err := store.Rotate(ctx, "r1", next); err == nil {
		t.Error("rotation into another family")
	}
	next.Refresh.FamilyID = "f1"
	next.User = applicationUser{id: "u2"}
	if _, err := store.Rotate(ctx, "r1", next); err == nil {
		t.Error("rotation to another user")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	next.User = sub.User
	if _, err := store.Rotate(cancelled, "r1", next); err == nil {
		t.Error("cancelled rotation")
	}
	if ok, err := store.Revoke(ctx, "a1", "id_token"); ok || err == nil {
		t.Error("unknown token hint", ok, err)
	}
}
