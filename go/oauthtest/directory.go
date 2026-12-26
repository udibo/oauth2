// Package oauthtest provides in-memory OAuth services for tests.
// See [Run a flow against the test issuer] to check a sign-in and advance
// a [ManualClock] past the access token's lifetime.
//
// [Run a flow against the test issuer]: https://www.udibo.com/docs/oauth2/go/guides/testing#run-a-flow-against-the-test-issuer
package oauthtest

import (
	"context"
	"errors"
	"slices"
	"sync"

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

// Directory is a concurrency-safe fixture registry. Models must keep their IDs
// and profile fields immutable for the lifetime of the directory.
type Directory struct {
	mu        sync.RWMutex
	firstUser oauth2.User
	clients   map[string]registeredClient
	users     map[string]oauth2.User
	logins    map[string]login
	hasher    identity.PBKDF2PasswordHasher
	dummy     identity.PasswordCredential
}

// NewDirectory validates the entire fixture before exposing it. The zero
// password hasher selects the identity package's default work factor.
func NewDirectory(ctx context.Context, users []UserFixture, clients []ClientFixture, hasher identity.PBKDF2PasswordHasher) (*Directory, error) {
	dummy, err := hasher.Hash(ctx, oauth2.NewVerifier())
	if err != nil {
		return nil, err
	}
	d := &Directory{users: make(map[string]oauth2.User), clients: make(map[string]registeredClient), logins: make(map[string]login), hasher: hasher, dummy: dummy}
	for _, u := range users {
		if err := d.AddUser(ctx, u); err != nil {
			return nil, err
		}
	}
	for _, c := range clients {
		if err := d.AddClient(ctx, c); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d, nil
}

// AddUser adds a user fixture. A user with a password needs a username.
func (d *Directory) AddUser(ctx context.Context, u UserFixture) error {
	if u.User == nil || u.User.UserID() == "" || u.Password != "" && u.Username == "" {
		return errors.New("missing user ID or login name")
	}
	var credential identity.PasswordCredential
	if u.Password != "" {
		var err error
		credential, err = d.hasher.Hash(ctx, u.Password)
		if err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	id := u.User.UserID()
	if d.users[id] != nil || d.clients[id].registration.Client != nil || u.Password != "" && d.logins[u.Username].user != nil {
		return errors.New("duplicate or colliding user ID or login name")
	}
	d.users[id] = u.User
	if d.firstUser == nil {
		d.firstUser = u.User
	}
	if u.Password != "" {
		d.logins[u.Username] = login{u.User, credential}
	}
	return nil
}

// AddClient registers a client fixture.
func (d *Directory) AddClient(ctx context.Context, fixture ClientFixture) error {
	reg := cloneRegistration(fixture.Registration)
	if reg.Client == nil || reg.Client.ClientID() == "" {
		return errors.New("missing client ID")
	}
	for _, grant := range reg.GrantTypes {
		if _, err := oauth2.ParseGrantType(string(grant)); err != nil {
			return err
		}
	}
	if reg.Public != (fixture.Secret == "") {
		return errors.New("inconsistent client secret and authentication profile")
	}
	var credential identity.PasswordCredential
	if !reg.Public {
		var err error
		credential, err = d.hasher.Hash(ctx, fixture.Secret)
		if err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	id := reg.Client.ClientID()
	if _, ok := d.clients[id]; ok || d.users[id] != nil {
		return errors.New("duplicate or colliding client ID")
	}
	if reg.Owner != nil {
		reg.Owner = d.users[reg.Owner.UserID()]
		if reg.Owner == nil {
			return errors.New("unregistered client owner")
		}
	}
	d.clients[id] = registeredClient{reg, credential}
	return nil
}

func cloneRegistration(r oauth2.RegisteredClient) oauth2.RegisteredClient {
	r.GrantTypes = slices.Clone(r.GrantTypes)
	r.RedirectURIs = slices.Clone(r.RedirectURIs)
	r.PostLogoutRedirectURIs = slices.Clone(r.PostLogoutRedirectURIs)
	return r
}

// LookupClient returns the registered client id, or nil.
func (d *Directory) LookupClient(ctx context.Context, id string) (*oauth2.RegisteredClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.RLock()
	row, ok := d.clients[id]
	d.mu.RUnlock()
	if !ok {
		return nil, nil
	}
	reg := cloneRegistration(row.registration)
	return &reg, nil
}

// VerifyClientSecret checks a client's secret in constant time.
func (d *Directory) VerifyClientSecret(ctx context.Context, client oauth2.Client, secret string) (bool, error) {
	if client == nil {
		return false, ctx.Err()
	}
	d.mu.RLock()
	row, ok := d.clients[client.ClientID()]
	d.mu.RUnlock()
	if !ok || row.registration.Public || secret == "" {
		return false, ctx.Err()
	}
	return d.hasher.Verify(ctx, secret, row.credential)
}

// LookupUser returns the user id, or nil.
func (d *Directory) LookupUser(ctx context.Context, id string) (oauth2.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.users[id], nil
}

// AuthenticateUser checks a username and password and returns the user, or nil.
func (d *Directory) AuthenticateUser(ctx context.Context, username, password string) (oauth2.User, error) {
	d.mu.RLock()
	row, known := d.logins[username]
	d.mu.RUnlock()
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
		d.mu.RLock()
		defer d.mu.RUnlock()
		return d.clients[id].registration.Client, nil
	}, User: d.LookupUser}
}
