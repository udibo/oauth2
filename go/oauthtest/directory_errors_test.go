package oauthtest_test

import (
	"context"
	"errors"
	"testing"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

var cheapHasher = identity.PBKDF2PasswordHasher{Iterations: 2}

func cancelled(t *testing.T) context.Context {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}

func TestNewDirectoryRefusesAnInvalidHasherOrFixture(t *testing.T) {
	if _, err := oauthtest.NewDirectory(t.Context(), nil, nil, identity.PBKDF2PasswordHasher{Iterations: -1}); err == nil {
		t.Fatal("accepted an invalid work factor")
	}
	if _, err := oauthtest.NewDirectory(t.Context(), []oauthtest.UserFixture{{User: user{"u", ""}, Password: "pw"}}, nil, cheapHasher); err == nil {
		t.Fatal("accepted a password without a login name")
	}
	if _, err := oauthtest.NewDirectory(t.Context(), nil, []oauthtest.ClientFixture{{Registration: oauth2.RegisteredClient{Client: client("web"), GrantTypes: []oauth2.GrantType{"has space"}}, Secret: "s"}}, cheapHasher); err == nil {
		t.Fatal("accepted a malformed grant type")
	}
}

func TestDirectoryAddRefusesBadFixtures(t *testing.T) {
	d, err := oauthtest.NewDirectory(t.Context(), []oauthtest.UserFixture{{User: user{"u", "reader"}, Username: "reader", Password: "pw"}}, nil, cheapHasher)
	if err != nil {
		t.Fatal(err)
	}
	for name, fixture := range map[string]oauthtest.UserFixture{
		"no user":         {},
		"empty user ID":   {User: user{"", ""}},
		"duplicate ID":    {User: user{"u", ""}},
		"duplicate login": {User: user{"v", ""}, Username: "reader", Password: "pw"},
	} {
		if err := d.AddUser(t.Context(), fixture); err == nil {
			t.Errorf("AddUser accepted %s", name)
		}
	}
	for name, fixture := range map[string]oauthtest.ClientFixture{
		"secret on a public client":   {Registration: oauth2.RegisteredClient{Client: client("a"), Public: true}, Secret: "s"},
		"confidential without secret": {Registration: oauth2.RegisteredClient{Client: client("b")}},
		"client ID taken by a user":   {Registration: oauth2.RegisteredClient{Client: client("u"), Public: true}},
	} {
		if err := d.AddClient(t.Context(), fixture); err == nil {
			t.Errorf("AddClient accepted %s", name)
		}
	}
	if err := d.AddClient(t.Context(), oauthtest.ClientFixture{Registration: oauth2.RegisteredClient{Client: client("c"), Public: true}}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddClient(t.Context(), oauthtest.ClientFixture{Registration: oauth2.RegisteredClient{Client: client("c"), Public: true}}); err == nil {
		t.Fatal("AddClient accepted a duplicate client ID")
	}
}

func TestDirectoryHonoursACancelledContext(t *testing.T) {
	d, err := oauthtest.NewDirectory(t.Context(), nil, []oauthtest.ClientFixture{{Registration: oauth2.RegisteredClient{Client: client("web")}, Secret: "s"}}, cheapHasher)
	if err != nil {
		t.Fatal(err)
	}
	ctx := cancelled(t)
	for name, err := range map[string]error{
		"AddUser with a password":    d.AddUser(ctx, oauthtest.UserFixture{User: user{"a", ""}, Username: "a", Password: "pw"}),
		"AddUser without a password": d.AddUser(ctx, oauthtest.UserFixture{User: user{"b", ""}}),
		"AddClient confidential":     d.AddClient(ctx, oauthtest.ClientFixture{Registration: oauth2.RegisteredClient{Client: client("c")}, Secret: "s"}),
		"AddClient public":           d.AddClient(ctx, oauthtest.ClientFixture{Registration: oauth2.RegisteredClient{Client: client("d"), Public: true}}),
	} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := d.LookupClient(ctx, "web"); !errors.Is(err, context.Canceled) {
		t.Errorf("LookupClient: %v", err)
	}
	if _, err := d.LookupUser(ctx, "a"); !errors.Is(err, context.Canceled) {
		t.Errorf("LookupUser: %v", err)
	}
	if _, err := d.ModelLookup().Client(ctx, "web"); !errors.Is(err, context.Canceled) {
		t.Errorf("ModelLookup client: %v", err)
	}
	if _, err := oauthtest.NewDirectory(ctx, nil, nil, cheapHasher); !errors.Is(err, context.Canceled) {
		t.Errorf("NewDirectory: %v", err)
	}
	if got, err := d.LookupUser(t.Context(), "b"); got != nil || err != nil {
		t.Errorf("a cancelled AddUser stored the user: %v %v", got, err)
	}
}

func TestDirectoryVerifiesOnlyRegisteredConfidentialSecrets(t *testing.T) {
	d, err := oauthtest.NewDirectory(t.Context(), nil, []oauthtest.ClientFixture{
		{Registration: oauth2.RegisteredClient{Client: client("web")}, Secret: "s"},
		{Registration: oauth2.RegisteredClient{Client: client("spa"), Public: true}},
	}, cheapHasher)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		client oauth2.Client
		secret string
		want   bool
	}{
		"right secret":   {client("web"), "s", true},
		"wrong secret":   {client("web"), "x", false},
		"empty secret":   {client("web"), "", false},
		"public client":  {client("spa"), "s", false},
		"unknown client": {client("nope"), "s", false},
		"nil client":     {nil, "s", false},
	} {
		got, err := d.VerifyClientSecret(t.Context(), tc.client, tc.secret)
		if err != nil || got != tc.want {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	if got, err := d.LookupClient(t.Context(), "nope"); got != nil || err != nil {
		t.Errorf("LookupClient of an unknown client: %v %v", got, err)
	}
	if got, err := d.AuthenticateUser(t.Context(), "nobody", "pw"); got != nil || err != nil {
		t.Errorf("AuthenticateUser of an unknown login: %v %v", got, err)
	}
}
