package external

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestProvidersRefuseIncompleteRequests(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	assertion := func(context.Context) (string, error) { return "assertion", nil }
	for name, o := range map[string]AppleOptions{
		"no clock":            {AppleClientSecretOptions: AppleClientSecretOptions{ClientID: "web"}, ClientSecret: assertion},
		"no Services ID":      {AppleClientSecretOptions: AppleClientSecretOptions{Clock: clock}, ClientSecret: assertion},
		"padded Services ID":  {AppleClientSecretOptions: AppleClientSecretOptions{Clock: clock, ClientID: " web"}, ClientSecret: assertion},
		"no key for a secret": {AppleClientSecretOptions: AppleClientSecretOptions{Clock: clock, ClientID: "web"}},
	} {
		if _, err := NewAppleProvider(o); err == nil {
			t.Error("Apple", name)
		}
	}
	apple, err := NewAppleProvider(AppleOptions{AppleClientSecretOptions: AppleClientSecretOptions{Clock: clock, ClientID: "web"}, ClientSecret: assertion})
	if err != nil {
		t.Fatal(err)
	}
	oidc, err := NewOIDCProvider(OIDCOptions{ID: "corp", DisplayName: "Corp", Issuer: "https://idp.example", ClientID: "web", ClientSecret: oauth2.MustSecret("s"), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	complete := AuthorizationInput{RedirectURI: "https://app.example/cb", State: "s", Nonce: "n", CodeChallenge: "c"}
	for name, change := range map[string]func(*AuthorizationInput){
		"no state":          func(in *AuthorizationInput) { in.State = "" },
		"no nonce":          func(in *AuthorizationInput) { in.Nonce = "" },
		"plain HTTP":        func(in *AuthorizationInput) { in.RedirectURI = "http://app.example/cb" },
		"relative callback": func(in *AuthorizationInput) { in.RedirectURI = "/cb" },
	} {
		in := complete
		change(&in)
		for provider, p := range map[string]Provider{"apple": apple, "oidc": oidc} {
			if target, err := p.AuthorizationURL(t.Context(), in); err == nil {
				t.Error(provider, name, target)
			}
		}
	}
	in := complete
	in.CodeChallenge = ""
	if target, err := oidc.AuthorizationURL(t.Context(), in); err == nil {
		t.Error("OIDC without a PKCE challenge", target)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := apple.AuthorizationURL(cancelled, complete); err == nil {
		t.Error("Apple cancelled authorization")
	}
	if _, err := apple.FetchProfile(cancelled, ProfileInput{Code: oauth2.MustSecret("c"), RedirectURI: "https://app.example/cb", Nonce: "n"}); err == nil {
		t.Error("Apple cancelled profile")
	}
}

type namelessProvider struct{ Provider }

func (namelessProvider) Info() ProviderInfo { return ProviderInfo{} }

func TestNewFlowAndAppleKeyRefusals(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	for name, o := range map[string]Options{
		"no provider":         {Clock: clock},
		"no clock":            {Provider: namelessProvider{}},
		"negative transient":  {Provider: namelessProvider{}, Clock: clock, MaxTransientAge: -time.Second},
		"provider without ID": {Provider: namelessProvider{}, Clock: clock},
	} {
		if f, err := NewFlow(o); err == nil || f != nil {
			t.Error(name)
		}
	}
	for name, key := range map[string]string{
		"wrong PEM type": "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----",
		"trailing data":  "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\nextra",
		"unreadable PEM": "-----BEGIN PRIVATE KEY-----\n!!!",
	} {
		if _, err := NewAppleClientSecretFactory(AppleClientSecretOptions{Clock: clock, ClientID: "web", TeamID: "TEAM123456", KeyID: "KEY1234567", PrivateKey: oauth2.MustSecret(key)}); err == nil {
			t.Error(name)
		}
	}
}

func TestProvidersRefuseAnAuthMethodThatSendsNoSecret(t *testing.T) {
	for _, method := range []oauth2.ClientAuthMethod{oauth2.AuthNone, "private_key_jwt"} {
		_, oidc := NewOIDCProvider(OIDCOptions{Issuer: "https://idp.example", ClientID: "web", ClientSecret: oauth2.MustSecret("s"), TokenEndpointAuthMethod: method})
		_, plain := NewOAuth2Provider(OAuth2Options{ID: "acme", ClientID: "web", ClientSecret: oauth2.MustSecret("s"), TokenEndpointAuthMethod: method, AuthorizationEndpoint: "https://idp.example/a", TokenEndpoint: "https://idp.example/t",
			MapProfile: func(context.Context, map[string]json.RawMessage, TokenResult) (*Profile, error) {
				return &Profile{}, nil
			}})
		for provider, err := range map[string]error{"oidc": oidc, "oauth2": plain} {
			var refusal *Error
			if !errors.As(err, &refusal) || refusal.Code != Configuration {
				t.Error(provider, method, err)
			}
		}
	}
}
