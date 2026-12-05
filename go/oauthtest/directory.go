// Package oauthtest provides in-memory OAuth services for tests.
package oauthtest

import (
	"context"
	"errors"
	"slices"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
)

// UserFixture supplies an application model and optional password login.
type UserFixture struct {
	User               oauth2.User
	Username, Password string
}

// ClientFixture supplies a registration and its confidential client secret.
type ClientFixture struct {
	Registration oauth2.RegisteredClient
	Secret       string
}

type registeredClient struct {
	registration oauth2.RegisteredClient
	credential   identity.PasswordCredential
}

type login struct {
	user       oauth2.User
	credential identity.PasswordCredential
}

// Directory is an immutable registry. Application models must keep their IDs
// and profile fields immutable for the lifetime of the directory.
type Directory struct {
	clients map[string]registeredClient
	users   map[string]oauth2.User
	logins  map[string]login
	hasher  identity.PasswordHasher
	dummy   identity.PasswordCredential
}

// NewDirectory validates the entire fixture before exposing it. The zero
// password hasher selects the identity package's default work factor.
func NewDirectory(ctx context.Context, users []UserFixture, clients []ClientFixture, hasher identity.PasswordHasher) (*Directory, error) {
	dummy, err := hasher.Hash(ctx, oauth2.NewVerifier())
	if err != nil {
		return nil, err
	}
	d := &Directory{users: make(map[string]oauth2.User), clients: make(map[string]registeredClient), logins: make(map[string]login), hasher: hasher, dummy: dummy}
	for _, u := range users {
		if u.User == nil || u.User.UserID() == "" || d.users[u.User.UserID()] != nil {
			return nil, errors.New("invalid or duplicate user ID")
		}
		d.users[u.User.UserID()] = u.User
		if u.Password == "" {
			continue
		}
		if u.Username == "" || d.logins[u.Username].user != nil {
			return nil, errors.New("missing or duplicate login name")
		}
		credential, err := hasher.Hash(ctx, u.Password)
		if err != nil {
			return nil, err
		}
		d.logins[u.Username] = login{u.User, credential}
	}
	for _, fixture := range clients {
		reg := cloneRegistration(fixture.Registration)
		if reg.Client == nil || reg.Client.ClientID() == "" {
			return nil, errors.New("missing client ID")
		}
		for _, grant := range reg.GrantTypes {
			if _, err := oauth2.ParseGrantType(string(grant)); err != nil {
				return nil, err
			}
		}
		id := reg.Client.ClientID()
		if _, ok := d.clients[id]; ok || d.users[id] != nil {
			return nil, errors.New("duplicate or colliding client ID")
		}
		if reg.Owner != nil {
			reg.Owner = d.users[reg.Owner.UserID()]
			if reg.Owner == nil {
				return nil, errors.New("unregistered client owner")
			}
		}
		if reg.Public != (fixture.Secret == "") {
			return nil, errors.New("inconsistent client secret and authentication profile")
		}
		row := registeredClient{registration: reg}
		if !reg.Public {
			row.credential, err = hasher.Hash(ctx, fixture.Secret)
			if err != nil {
				return nil, err
			}
		}
		d.clients[id] = row
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d, nil
}

func cloneRegistration(r oauth2.RegisteredClient) oauth2.RegisteredClient {
	r.GrantTypes = slices.Clone(r.GrantTypes)
	r.RedirectURIs = slices.Clone(r.RedirectURIs)
	r.PostLogoutRedirectURIs = slices.Clone(r.PostLogoutRedirectURIs)
	return r
}

func (d *Directory) LookupClient(ctx context.Context, id string) (*oauth2.RegisteredClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	row, ok := d.clients[id]
	if !ok {
		return nil, nil
	}
	reg := cloneRegistration(row.registration)
	return &reg, nil
}

func (d *Directory) VerifyClientSecret(ctx context.Context, client oauth2.Client, secret string) (bool, error) {
	if client == nil {
		return false, ctx.Err()
	}
	row, ok := d.clients[client.ClientID()]
	if !ok || row.registration.Public || secret == "" {
		return false, ctx.Err()
	}
	return d.hasher.Verify(ctx, secret, row.credential)
}

func (d *Directory) LookupUser(ctx context.Context, id string) (oauth2.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.users[id], nil
}

func (d *Directory) AuthenticateUser(ctx context.Context, username, password string) (oauth2.User, error) {
	row, known := d.logins[username]
	if !known {
		row.credential = d.dummy
	}
	ok, err := d.hasher.Verify(ctx, password, row.credential)
	if err != nil || !ok || !known {
		return nil, err
	}
	return row.user, nil
}

// ModelLookup hydrates tokens with the directory's application models.
func (d *Directory) ModelLookup() oauth2.ModelLookup {
	return oauth2.ModelLookup{Client: func(ctx context.Context, id string) (oauth2.Client, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return d.clients[id].registration.Client, nil
	}, User: d.LookupUser}
}
