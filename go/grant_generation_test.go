package oauth2_test

import (
	"context"
	"errors"
	"github.com/udibo/oauth2/go"
	"strings"
	"testing"
	"time"
)

func TestCustomGrantGeneration(t *testing.T) {
	store, sub, now := memoryFixture(t)
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	opts := oauth2.JWTTokenGeneratorOptions{SigningKeys: keys, Issuer: "https://issuer.example", Audience: "https://api.example", Clock: now,
		UserClaims: func(_ context.Context, _ oauth2.GrantSubject, a *oauth2.AuthenticationContext) (map[string]any, error) {
			calls++
			if a != nil {
				a.AMR[0] = "changed"
			}
			return map[string]any{"sub": "other", "scope": "extra", "scp": []string{"extra"}, "act": true, "cnf": false, "exp": 0, "dept": "sales"}, nil
		}}
	g, err := oauth2.NewJWTTokenGenerator(opts)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	services := oauth2.ServerServices{Clock: now, Policy: policy, Generator: g}
	scope, err := oauth2.ResolveGrantScope(t.Context(), policy, sub)
	if err != nil || !scope.Equal(sub.Scope) {
		t.Fatal(scope, err)
	}
	req := oauth2.AccessTokenRequest{GrantSubject: sub, Resource: "https://documents.example", Authentication: &oauth2.AuthenticationContext{AMR: []string{"otp"}}, Confirmation: &oauth2.Confirmation{Thumbprint: "key"}}
	deadline := now().Add(30 * time.Second)
	settings := oauth2.TokenGenerationOptions{AllowRefresh: true, FamilyExpiresAt: &deadline}
	tok, err := services.GenerateToken(t.Context(), req, settings)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(tk string) map[string]string {
		t.Helper()
		claims, err := oauth2.VerifyJWT(tk, key.Public(), oauth2.JWTVerificationOptions{Clock: now, Type: "at+jwt"})
		if err != nil || claims == nil {
			t.Fatal(err)
		}
		result := map[string]string{}
		for k, v := range claims {
			result[k] = string(v)
		}
		return result
	}
	c := verify(tok.AccessToken.Expose())
	if calls != 1 || tok.Refresh == nil || !tok.Refresh.ExpiresAt.Equal(deadline) || !tok.ExpiresAt.Equal(deadline) || c["exp"] != "1030" || c["aud"] != `"https://documents.example"` || c["sub"] != `"u1"` || c["dept"] != `"sales"` || c["act"] != "" || c["cnf"] != `{"jkt":"key"}` || c["scope"] == `"extra"` || c["scp"] != "" || req.Authentication.AMR[0] != "otp" {
		t.Fatal(tok.ExpiresAt, c, calls)
	}
	if got, err := store.GetToken(t.Context(), tok.AccessToken.Expose()); err != nil || got != nil {
		t.Fatal("unexpected persisted token", err)
	}
	if err := store.Save(t.Context(), *tok); err != nil {
		t.Fatal(err)
	}
	if next, err := services.GenerateToken(t.Context(), req, oauth2.TokenGenerationOptions{AllowRefresh: true, PreviousRefresh: tok.Refresh}); err != nil || next.Refresh.FamilyID != tok.Refresh.FamilyID || next.Refresh.Value.Equal(tok.Refresh.Value) {
		t.Fatal(next, err)
	}
	req.User = nil
	req.Resource = ""
	req.Confirmation = nil
	cli, err := services.GenerateToken(t.Context(), req, settings)
	if err != nil {
		t.Fatal(err)
	}
	c = verify(cli.AccessToken.Expose())
	if cli.Refresh != nil || cli.Authentication != nil || c["dept"] != "" || c["cnf"] != "" || c["aud"] != `"https://api.example"` || calls != 2 {
		t.Fatal(c, calls)
	}
	settings.FamilyExpiresAt = new(now())
	if _, err = services.GenerateToken(t.Context(), req, settings); err == nil {
		t.Fatal("expired family")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = g.GenerateAccessToken(canceled, req); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, l := range []time.Duration{-time.Second, time.Millisecond} {
		opts.Lifetime = l
		if _, err = oauth2.NewJWTTokenGenerator(opts); err == nil {
			t.Fatal(l)
		}
	}
	opts.Lifetime = 0
	opts.MaxTokenBytes = 1
	tiny, err := oauth2.NewJWTTokenGenerator(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tiny.GenerateAccessToken(t.Context(), req); err == nil {
		t.Fatal("ignored budget")
	}
	opts.MaxTokenBytes = 0
	opts.UserClaims = nil
	plain, err := oauth2.NewJWTTokenGenerator(opts)
	if err != nil {
		t.Fatal(err)
	}
	v, err := plain.GenerateAccessToken(t.Context(), req)
	if err != nil || !strings.Contains(v, ".") || verify(v)["exp"] != "4600" {
		t.Fatal(err)
	}
}

type placeholderGenerator struct {
	oauth2.OpaqueTokenGenerator
	refresh bool
}

func (g placeholderGenerator) GenerateAccessToken(ctx context.Context, r oauth2.AccessTokenRequest) (string, error) {
	if g.refresh {
		return g.OpaqueTokenGenerator.GenerateAccessToken(ctx, r)
	}
	return oauth2.SecretPlaceholder, nil
}

func (g placeholderGenerator) GenerateRefreshToken(ctx context.Context, s oauth2.GrantSubject) (string, error) {
	if g.refresh {
		return oauth2.SecretPlaceholder, nil
	}
	return g.OpaqueTokenGenerator.GenerateRefreshToken(ctx, s)
}

func TestGeneratorsReturningThePlaceholderFailAsServerErrors(t *testing.T) {
	_, sub, now := memoryFixture(t)
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	for _, refresh := range []bool{false, true} {
		services := oauth2.ServerServices{Clock: now, Policy: policy, Generator: placeholderGenerator{refresh: refresh}}
		tok, err := services.GenerateToken(t.Context(), oauth2.AccessTokenRequest{GrantSubject: sub}, oauth2.TokenGenerationOptions{AllowRefresh: true})
		var e *oauth2.Error
		if tok != nil || !errors.Is(err, oauth2.ErrSecretPlaceholder) || errors.As(err, &e) {
			t.Fatalf("refresh=%v: a placeholder credential was issued or reported as a client error: %v", refresh, err)
		}
	}
}
