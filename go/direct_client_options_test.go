package oauth2_test

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestNewDirectClientRefusesUnsafeOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	keys := &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks"}
	cases := map[string]oauth2.DirectClientOptions{
		"negative clock tolerance":       {IDTokenClockTolerance: -1},
		"negative request lifetime":      {AuthRequestTTL: -1},
		"no client ID":                   {ClientID: ""},
		"no clock":                       {Clock: nil},
		"endpoint without issuer":        {Issuer: "", AuthorizationEndpoint: "https://issuer.example/authorize", IDTokenKeys: keys},
		"endpoint without ID token keys": {AuthorizationEndpoint: "https://issuer.example/authorize"},
		"device endpoint without keys":   {DeviceAuthorizationEndpoint: "https://issuer.example/device"},
		"issuer override alone":          {RequireAuthorizationResponseIssuer: new(false)},
		"reserved authorization param":   {AuthorizationParams: map[string]string{"state": "x"}},
		"no endpoints":                   {Issuer: ""},
		"empty algorithm list":           {IDTokenAlgorithms: []string{}},
		"unsupported algorithm":          {IDTokenAlgorithms: []string{"HS256"}},
		"keys over http":                 {IDTokenKeys: &oauth2.IDTokenKeySet{URL: "http://issuer.example/jwks"}},
		"negative key lifetime":          {IDTokenKeys: &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks", TTL: -1}},
		"public client with secret":      {TokenEndpointAuthMethod: oauth2.AuthNone, ClientSecret: oauth2.MustSecret("s")},
		"secret method without secret":   {TokenEndpointAuthMethod: oauth2.AuthClientSecretPost},
		"unknown auth method":            {TokenEndpointAuthMethod: "private_key_jwt_v9"},
		"token endpoint over http":       {TokenEndpoint: "http://issuer.example/token"},
		"issuer with query":              {Issuer: "https://issuer.example/?tenant=1"},
	}
	for name, o := range cases {
		if o.ClientID == "" && name != "no client ID" {
			o.ClientID = "app"
		}
		if o.Clock == nil && name != "no clock" {
			o.Clock = clock
		}
		if o.Issuer == "" && name != "no endpoints" && name != "endpoint without issuer" && name != "device endpoint without keys" {
			o.Issuer = "https://issuer.example"
		}
		if _, err := oauth2.NewDirectClient(o); err == nil {
			t.Error(name, "accepted")
		}
	}
	if _, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: clock, AuthorizationEndpoint: "https://issuer.example/authorize", IDTokenKeys: &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks", TTL: time.Hour}, RequireAuthorizationResponseIssuer: new(false), ClientSecret: oauth2.MustSecret("s"), TokenEndpointAuthMethod: oauth2.AuthClientSecretPost}); err != nil {
		t.Fatal("valid options refused", err)
	}
}
