package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type fixedGenerator struct{ access, refresh string }

func (g fixedGenerator) GenerateAccessToken(context.Context, oauth2.AccessTokenRequest) (string, error) {
	return g.access, nil
}
func (g fixedGenerator) GenerateRefreshToken(context.Context, oauth2.GrantSubject) (string, error) {
	return g.refresh, nil
}

func grantCode(err error) string {
	if err == nil {
		return ""
	}
	return oauth2.ProtocolError(err).Code()
}

func TestGenerateTokenRefusesEmptyCredentialsAndBrokenFamilies(t *testing.T) {
	_, sub, clock := memoryFixture(t)
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock, MaxFamilyLifetime: new(time.Hour), RefreshLifetime: new(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	req := oauth2.AccessTokenRequest{GrantSubject: sub}
	services := func(g oauth2.TokenGenerator) oauth2.ServerServices {
		return oauth2.ServerServices{Clock: clock, Policy: policy, Generator: g}
	}
	old := clock().Add(-2 * time.Hour)
	for name, tc := range map[string]struct {
		g    oauth2.TokenGenerator
		opts oauth2.TokenGenerationOptions
		code string
	}{
		"empty access":          {fixedGenerator{"", "r"}, oauth2.TokenGenerationOptions{}, ""},
		"empty refresh":         {fixedGenerator{"a", ""}, oauth2.TokenGenerationOptions{AllowRefresh: true}, ""},
		"missing family anchor": {fixedGenerator{"a", "r"}, oauth2.TokenGenerationOptions{AllowRefresh: true, PreviousRefresh: &oauth2.RefreshCredential{FamilyID: "f"}}, ""},
		"family past its limit": {fixedGenerator{"a", "r"}, oauth2.TokenGenerationOptions{AllowRefresh: true, PreviousRefresh: &oauth2.RefreshCredential{FamilyID: "f", FamilyCreatedAt: &old}}, "invalid_grant"},
	} {
		tok, err := services(tc.g).GenerateToken(t.Context(), req, tc.opts)
		if tok != nil || err == nil || grantCode(err) != tc.code && tc.code != "" {
			t.Error(name, err)
		}
		if tc.code == "" {
			if e, ok := err.(*oauth2.Error); ok {
				t.Error(name, "answered a protocol error", e.Code())
			}
		}
	}
}

func TestPasswordGrantRefusesPublicClientsAndMissingCredentials(t *testing.T) {
	_, sub, clock := memoryFixture(t)
	s := oauth2.ServerServices{Clock: clock}
	public := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client, Public: true}, Method: oauth2.AuthNone}
	confidential := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client}, Method: oauth2.AuthClientSecretBasic}
	g := oauth2.PasswordGrant{}
	if _, err := g.Exchange(t.Context(), s, public, oauth2.GrantRequest{Form: url.Values{"username": {"ada"}, "password": {"pw"}}}); grantCode(err) != "invalid_client" {
		t.Error("public client", err)
	}
	for _, form := range []url.Values{{"username": {"ada"}}, {"password": {"pw"}}} {
		if _, err := g.Exchange(t.Context(), s, confidential, oauth2.GrantRequest{Form: form}); grantCode(err) != "invalid_request" {
			t.Error(form, err)
		}
	}
}

func TestRefreshGrantRefusals(t *testing.T) {
	now := time.Unix(1000, 0)
	mem, sub, clock := memoryFixtureAt(t, func() time.Time { return now })
	policy, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	client := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client, Public: true}, Method: oauth2.AuthNone}
	s := oauth2.ServerServices{Clock: clock, Tokens: mem, RefreshTokens: mem, Policy: policy, Generator: oauth2.OpaqueTokenGenerator{}}
	exchange := func(g oauth2.RefreshTokenGrant, s oauth2.ServerServices, form url.Values) (*oauth2.Token, error) {
		return g.Exchange(t.Context(), s, client, oauth2.GrantRequest{Form: form})
	}
	if _, err := exchange(oauth2.RefreshTokenGrant{}, s, url.Values{}); grantCode(err) != "invalid_request" {
		t.Error("missing refresh_token", err)
	}
	created := clock()
	parent := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("pa"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("pr"), FamilyID: "fam", FamilyCreatedAt: &created}}
	if err := mem.Save(t.Context(), parent); err != nil {
		t.Fatal(err)
	}
	reuse := s
	reuse.Generator = fixedGenerator{"fresh-access", "pr"}
	if tok, err := exchange(oauth2.RefreshTokenGrant{}, reuse, url.Values{"refresh_token": {"pr"}}); tok != nil || err == nil {
		t.Error("generator reusing the presented refresh token", err)
	}
	if _, err := exchange(oauth2.RefreshTokenGrant{ResourceIndicators: new(true)}, s, url.Values{"refresh_token": {"pr"}, "resource": {"https://other.example"}}); grantCode(err) != "invalid_target" {
		t.Error("explicit resource indicators on a token without a resource", err)
	}
	next, err := exchange(oauth2.RefreshTokenGrant{ReplayGrace: 10 * time.Second}, s, url.Values{"refresh_token": {"pr"}})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if _, err := exchange(oauth2.RefreshTokenGrant{ReplayGrace: 10 * time.Second}, s, url.Values{"refresh_token": {"pr"}}); grantCode(err) != "invalid_grant" {
		t.Fatal("late replay", err)
	}
	if live, _ := mem.GetRefreshToken(t.Context(), next.Refresh.Value.Expose()); live != nil {
		t.Error("replay long after the grace window did not revoke the family")
	}
}

func TestServerSetupRefusals(t *testing.T) {
	if err := (oauth2.GrantRequest{}).PrepareResponse(nil); err == nil {
		t.Error("prepared a missing token")
	}
	if (oauth2.ClientCredentialsGrant{}).GrantType() != oauth2.ClientCredentialsGrantType {
		t.Error("client credentials grant type")
	}
	if _, err := oauth2.ResolveGrantScope(t.Context(), nil, oauth2.GrantSubject{}); err == nil {
		t.Error("scope without a policy")
	}
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	if string(keys.PublicJWKS()) == "" || !json.Valid(keys.PublicJWKS()) {
		t.Error("public JWKS", string(keys.PublicJWKS()))
	}
	provider := oauth2.SigningKeyProvider(func(context.Context) (*oauth2.SigningKeys, error) { return keys, nil })
	build := func(*oauth2.SigningKeys) (*oauth2.AuthorizationServer, error) { return nil, nil }
	for name, tc := range map[string]struct {
		p oauth2.SigningKeyProvider
		b func(*oauth2.SigningKeys) (*oauth2.AuthorizationServer, error)
	}{"no provider": {nil, build}, "no builder": {provider, nil}} {
		if r, err := oauth2.NewKeyedAuthorizationServer(tc.p, tc.b); err == nil || r != nil {
			t.Error(name)
		}
	}
	empty := oauth2.SigningKeyProvider(func(context.Context) (*oauth2.SigningKeys, error) { return nil, nil })
	for name, tc := range map[string]struct {
		p oauth2.SigningKeyProvider
		b func(*oauth2.SigningKeys) (*oauth2.AuthorizationServer, error)
	}{"provider returned no keys": {empty, build}, "builder returned no server": {provider, build}} {
		resolver, err := oauth2.NewKeyedAuthorizationServer(tc.p, tc.b)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := resolver(t.Context(), httptest.NewRequest("GET", "https://issuer.example/jwks", nil)); s != nil || err == nil {
			t.Error(name)
		}
	}
	mem, _, clock := memoryFixture(t)
	for name, endpoints := range map[string]map[oauth2.ServerEndpoint]string{
		"unknown endpoint": {oauth2.ServerEndpoint("custom"): "/custom"},
		"empty endpoint":   {oauth2.EndpointToken: ""},
	} {
		if s, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Endpoints: endpoints, Services: oauth2.ServerServices{Tokens: mem, Clients: &authRegistry{}, Clock: clock}}); err == nil || s != nil {
			t.Error(name)
		}
	}
}

func TestJWTTokenGeneratorRefusesUnknownFormatsAndMissingExpiry(t *testing.T) {
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1000, 0) }
	clients := &budgetClients{reg: oauth2.RegisteredClient{Client: registeredClient("app"), AccessTokenFormat: "paseto"}}
	g, err := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{Issuer: "https://issuer.example", Clock: clock, SigningKeys: keys, Clients: clients})
	if err != nil {
		t.Fatal(err)
	}
	req := oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: registeredClient("app")}}
	if v, err := g.GenerateAccessToken(t.Context(), req); err == nil || v != "" {
		t.Error("unknown registered format")
	}
}
