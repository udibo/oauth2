package oauth2_test

import (
	"context"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func TestSigningKeysRefuseUnusableKeys(t *testing.T) {
	es, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := oauth2.GenerateSigningKey("ES256")
	noID := es
	noID.KeyID = ""
	unknownAlg := other
	unknownAlg.Algorithm = "HS256"
	other.KeyID = "second"
	for name, tc := range map[string]struct{ current, previous []jose.JSONWebKey }{
		"none":                 {nil, nil},
		"public current key":   {[]jose.JSONWebKey{es.Public()}, nil},
		"duplicate algorithm":  {[]jose.JSONWebKey{es, other}, nil},
		"no key ID":            {[]jose.JSONWebKey{noID}, nil},
		"unsupported previous": {[]jose.JSONWebKey{es}, []jose.JSONWebKey{unknownAlg}},
	} {
		if _, err := oauth2.NewRotatingSigningKeys(tc.current, tc.previous); err == nil {
			t.Error(name, "accepted")
		}
	}
	if _, err := oauth2.GenerateSigningKey("HS256"); err == nil {
		t.Error("generated an HMAC key")
	}
	keys, err := oauth2.NewRotatingSigningKeys([]jose.JSONWebKey{es}, []jose.JSONWebKey{es, other.Public()})
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1000, 0) }
	for name, o := range map[string]oauth2.JWTTokenGeneratorOptions{
		"no clock":          {SigningKeys: keys, Issuer: "https://issuer.example"},
		"no keys":           {Clock: clock, Issuer: "https://issuer.example"},
		"empty keys":        {SigningKeys: &oauth2.SigningKeys{}, Clock: clock, Issuer: "https://issuer.example"},
		"http issuer":       {SigningKeys: keys, Clock: clock, Issuer: "http://issuer.example"},
		"issuer with query": {SigningKeys: keys, Clock: clock, Issuer: "https://issuer.example/?x"},
		"fractional life":   {SigningKeys: keys, Clock: clock, Issuer: "https://issuer.example", Lifetime: 1500 * time.Millisecond},
		"negative budget":   {SigningKeys: keys, Clock: clock, Issuer: "https://issuer.example", MaxTokenBytes: -1},
	} {
		if _, err := oauth2.NewJWTTokenGenerator(o); err == nil {
			t.Error(name, "accepted")
		}
	}
	g, err := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{SigningKeys: keys, Clock: clock, Issuer: "https://issuer.example", Audience: "https://api.example", Clients: &authRegistry{}})
	if err != nil {
		t.Fatal(err)
	}
	read, _ := oauth2.ParseScope("read")
	if _, err := g.GenerateAccessToken(t.Context(), oauth2.AccessTokenRequest{}); err == nil {
		t.Error("token for no subject")
	}
	if _, err := g.GenerateAccessToken(t.Context(), oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: registeredClient("unregistered"), Scope: read}}); err == nil {
		t.Error("token for an unregistered client")
	}
}

func TestNewJWKSTokenReaderRefusesUnsafeOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	lookup := oauth2.ModelLookup{Client: func(context.Context, string) (oauth2.Client, error) { return nil, nil }, User: func(context.Context, string) (oauth2.User, error) { return nil, nil }}
	negative := -time.Second
	base := func() oauth2.JWKSOptions {
		return oauth2.JWKSOptions{Issuer: "https://issuer.example", Audience: "https://api.example", Clock: clock, Lookup: lookup}
	}
	for name, change := range map[string]func(*oauth2.JWKSOptions){
		"no clock":          func(o *oauth2.JWKSOptions) { o.Clock = nil },
		"no client lookup":  func(o *oauth2.JWKSOptions) { o.Lookup = oauth2.ModelLookup{} },
		"no audience":       func(o *oauth2.JWKSOptions) { o.Audience = "" },
		"http issuer":       func(o *oauth2.JWKSOptions) { o.Issuer = "http://issuer.example" },
		"issuer with query": func(o *oauth2.JWKSOptions) { o.Issuer = "https://issuer.example/?x=1" },
		"http JWKS URL":     func(o *oauth2.JWKSOptions) { o.JWKSURL = "http://issuer.example/jwks" },
		"negative skew":     func(o *oauth2.JWKSOptions) { o.ClockSkew = &negative },
		"no algorithms":     func(o *oauth2.JWKSOptions) { o.Algorithms = []string{} },
		"HMAC":              func(o *oauth2.JWKSOptions) { o.Algorithms = []string{"HS256"} },
		"empty token type":  func(o *oauth2.JWKSOptions) { o.Types = []string{""} },
	} {
		o := base()
		change(&o)
		if _, err := oauth2.NewJWKSTokenReader(o); err == nil {
			t.Error(name, "accepted")
		}
	}
	r, err := oauth2.NewJWKSTokenReader(base())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.GetToken(t.Context(), oauth2.SecretPlaceholder); got != nil || err != nil {
		t.Fatal("placeholder read as a token", got, err)
	}
}
