package oauth2_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestNewAuthorizationServerRefusesInconsistentOptions(t *testing.T) {
	store, _, clock := memoryFixture(t)
	approve := func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
		return oauth2.AuthorizationApproval{}, nil
	}
	authenticate := func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
		return oauth2.AuthenticationResult{}, nil
	}
	consent := func(context.Context, *http.Request, oauth2.AuthorizationPrompt, oauth2.User, oauth2.Scope) (oauth2.ConsentResult, error) {
		return oauth2.ConsentResult{}, nil
	}
	mayAct := func(context.Context, oauth2.TokenExchangeContext) (bool, error) { return false, nil }
	base := func() oauth2.AuthorizationServerOptions {
		return oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, DeviceCodes: store, RefreshTokens: store, Clients: &browserClients{}, Clock: clock}}
	}
	extension := &funcGrant{name: "urn:example:grant"}
	cases := map[string]func(*oauth2.AuthorizationServerOptions){
		"http issuer":             func(o *oauth2.AuthorizationServerOptions) { o.Issuer = "http://issuer.example" },
		"issuer with query":       func(o *oauth2.AuthorizationServerOptions) { o.Issuer = "https://issuer.example/?x=1" },
		"issuer with empty query": func(o *oauth2.AuthorizationServerOptions) { o.Issuer = "https://issuer.example/?" },
		"two end-session callbacks": func(o *oauth2.AuthorizationServerOptions) {
			o.EndSession = func(context.Context, *http.Request, string) error { return nil }
			o.HandleEndSession = func(context.Context, *http.Request, oauth2.LogoutRequest) (oauth2.LogoutResult, error) {
				return oauth2.LogoutResult{}, nil
			}
		},
		"non-ASCII realm":          func(o *oauth2.AuthorizationServerOptions) { o.Realm = "Sérvice" },
		"control in Cache-Control": func(o *oauth2.AuthorizationServerOptions) { o.DiscoveryCacheControl = "no-store\n" },
		"no clock":                 func(o *oauth2.AuthorizationServerOptions) { o.Services.Clock = nil },
		"no clients":               func(o *oauth2.AuthorizationServerOptions) { o.Services.Clients = nil },
		"empty signing keys":       func(o *oauth2.AuthorizationServerOptions) { o.SigningKeys = &oauth2.SigningKeys{} },
		"unknown error format":     func(o *oauth2.AuthorizationServerOptions) { o.ErrorFormat = 7 },
		"invalid scope":            func(o *oauth2.AuthorizationServerOptions) { o.Scopes = []string{"has space"} },
		"code without approval":    func(o *oauth2.AuthorizationServerOptions) { o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{} },
		"code with both callbacks": func(o *oauth2.AuthorizationServerOptions) {
			o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: approve, Authenticate: authenticate}
		},
		"consent without login": func(o *oauth2.AuthorizationServerOptions) {
			o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: approve, Consent: consent}
		},
		"code without a code store": func(o *oauth2.AuthorizationServerOptions) {
			o.Services.AuthorizationCodes = nil
			o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: approve}
		},
		"S256 redefined": func(o *oauth2.AuthorizationServerOptions) {
			o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: approve, ExtraChallengeMethods: oauth2.ChallengeMethods{"S256": nil}}
		},
		"challenge method with space": func(o *oauth2.AuthorizationServerOptions) {
			o.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: approve, ExtraChallengeMethods: oauth2.ChallengeMethods{"a b": func(s string) string { return s }}}
		},
		"device without a store": func(o *oauth2.AuthorizationServerOptions) {
			o.Services.DeviceCodes = nil
			o.DeviceCode = &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: "https://issuer.example/device"}
		},
		"device over http": func(o *oauth2.AuthorizationServerOptions) {
			o.DeviceCode = &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: "http://issuer.example/device"}
		},
		"device without lifetime": func(o *oauth2.AuthorizationServerOptions) {
			o.DeviceCode = &oauth2.DeviceCodeGrant{VerificationURI: "https://issuer.example/device"}
		},
		"device half-second poll": func(o *oauth2.AuthorizationServerOptions) {
			o.DeviceCode = &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: "https://issuer.example/device", Interval: 1500 * time.Millisecond}
		},
		"negative replay grace": func(o *oauth2.AuthorizationServerOptions) {
			o.RefreshToken = &oauth2.RefreshTokenGrant{ReplayGrace: -1}
		},
		"refresh without rotation": func(o *oauth2.AuthorizationServerOptions) {
			o.Services.RefreshTokens = nil
			o.RefreshToken = &oauth2.RefreshTokenGrant{}
		},
		"password without verifier": func(o *oauth2.AuthorizationServerOptions) { o.Password = &oauth2.PasswordGrant{} },
		"deep actor chains": func(o *oauth2.AuthorizationServerOptions) {
			o.TokenExchange = &oauth2.TokenExchangeGrant{MayAct: mayAct, MaxActorDepth: 9}
		},
		"exchange without policy": func(o *oauth2.AuthorizationServerOptions) { o.TokenExchange = &oauth2.TokenExchangeGrant{} },
		"nil extra grant":         func(o *oauth2.AuthorizationServerOptions) { o.Extras = []oauth2.ServerGrant{nil} },
		"extra with a core name": func(o *oauth2.AuthorizationServerOptions) {
			o.Extras = []oauth2.ServerGrant{&funcGrant{name: "password"}}
		},
		"duplicate extra grant": func(o *oauth2.AuthorizationServerOptions) { o.Extras = []oauth2.ServerGrant{extension, extension} },
		"response for missing grant": func(o *oauth2.AuthorizationServerOptions) {
			o.ExtraGrantResponses = map[oauth2.GrantType]oauth2.GrantResponseOptions{"urn:example:grant": {}}
		},
		"relative issued token type": func(o *oauth2.AuthorizationServerOptions) {
			o.Extras = []oauth2.ServerGrant{extension}
			o.ExtraGrantResponses = map[oauth2.GrantType]oauth2.GrantResponseOptions{"urn:example:grant": {IssuedTokenType: "access_token"}}
		},
		"services refused by a grant": func(o *oauth2.AuthorizationServerOptions) {
			o.Extras = []oauth2.ServerGrant{extension}
			o.ExtraGrantResponses = map[oauth2.GrantType]oauth2.GrantResponseOptions{"urn:example:grant": {ValidateServices: func(oauth2.ServerServices) error { return errors.New("needs a ledger") }}}
		},
		"UserInfo without keys": func(o *oauth2.AuthorizationServerOptions) {
			o.UserInfoClaims = func(context.Context, oauth2.User, oauth2.Scope) (map[string]any, error) { return nil, nil }
		},
	}
	for name, change := range cases {
		o := base()
		change(&o)
		if _, err := oauth2.NewAuthorizationServer(o); err == nil {
			t.Error(name, "accepted")
		}
	}
	o := base()
	o.Extras = []oauth2.ServerGrant{extension}
	o.ExtraGrantResponses = map[oauth2.GrantType]oauth2.GrantResponseOptions{"urn:example:grant": {IssuedTokenType: "urn:ietf:params:oauth:token-type:access_token", ValidateServices: func(oauth2.ServerServices) error { return nil }}}
	o.DeviceCode = &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: "https://issuer.example/device"}
	o.RefreshToken = &oauth2.RefreshTokenGrant{}
	o.TokenExchange = &oauth2.TokenExchangeGrant{MayAct: mayAct}
	if _, err := oauth2.NewAuthorizationServer(o); err != nil {
		t.Fatal("valid options refused", err)
	}
}
