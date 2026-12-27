package oauthtest_test

import (
	"testing"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

type client string

func (c client) ClientID() string { return string(c) }

type user struct{ id, username string }

func (u user) UserID() string { return u.id }

func TestDirectory(t *testing.T) {
	u := user{"42", "reader"}
	grants := []oauth2.GrantType{"client_credentials"}
	web := oauth2.RegisteredClient{Client: client("web"), Owner: u, GrantTypes: grants}
	public := oauth2.RegisteredClient{Client: client("public"), Public: true}
	d, err := oauthtest.NewDirectory(t.Context(), []oauthtest.UserFixture{{User: u, Username: u.username, Password: "password"}}, []oauthtest.ClientFixture{{Registration: web, Secret: "key"}, {Registration: public}}, identity.PBKDF2PasswordHasher{Iterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	contracttest.ClientAuthentication(t, d, "public", "web", "key", "unknown")
	contracttest.ClientOwners(t, d, "web", "public", u)
	contracttest.Users(t, d, u, u.username, "password", "unknown", func(u oauth2.User) string { return u.(user).username })
	grants[0] = "password"
	got, err := d.LookupClient(t.Context(), "web")
	if err != nil || got.GrantTypes[0] != "client_credentials" {
		t.Fatal("seed mutation changed registration", err)
	}
	got.GrantTypes[0] = "password"
	again, err := d.LookupClient(t.Context(), "web")
	if err != nil || again.GrantTypes[0] != "client_credentials" {
		t.Fatal("lookup mutation changed registration", err)
	}
}

func TestDirectoryRejectsInvalidRegistration(t *testing.T) {
	u := user{"u", "reader"}
	for _, tc := range []struct {
		name   string
		client oauth2.Client
		owner  oauth2.User
	}{
		{"ID collision", client("u"), nil},
		{"unknown owner", client("web"), user{"other", "missing"}},
		{"empty client ID", client(""), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := oauthtest.NewDirectory(t.Context(), []oauthtest.UserFixture{{User: u}}, []oauthtest.ClientFixture{{Registration: oauth2.RegisteredClient{Client: tc.client, Owner: tc.owner, Public: true}}}, identity.PBKDF2PasswordHasher{Iterations: 1000})
			if err == nil || d != nil {
				t.Fatal("accepted invalid registration")
			}
		})
	}
}
