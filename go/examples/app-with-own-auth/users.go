package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"

	"github.com/udibo/oauth2/go/identity"
)

// account is this app's user model. Admin decides whether the user may be
// granted the admin scope.
type account struct {
	ID, Username string
	Admin        bool
}

func (a *account) UserID() string { return a.ID }

type signUp struct{}

type userRow struct {
	account    *account
	credential *identity.PasswordCredential
}

// users is an in-memory identity.UserStore. A real app implements the same
// interface over its database.
type users struct {
	mu   sync.Mutex
	byID map[string]*userRow
}

func newUsers(ctx context.Context, hasher identity.CredentialHasher, seed map[*account]string) (*users, error) {
	u := &users{byID: map[string]*userRow{}}
	for a, password := range seed {
		credential, err := hasher.Hash(ctx, password)
		if err != nil {
			return nil, err
		}
		u.byID[a.ID] = &userRow{account: a, credential: &credential}
	}
	return u, nil
}

func (u *users) lookup(id string) *account {
	u.mu.Lock()
	defer u.mu.Unlock()
	if row := u.byID[id]; row != nil {
		return row.account
	}
	return nil
}

func (u *users) Create(context.Context, signUp, identity.PasswordCredential) (*account, error) {
	return nil, errors.New("sign-up is not part of this example")
}

func (u *users) FindByIdentifier(_ context.Context, identifier string) (*account, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, row := range u.byID {
		if strings.EqualFold(row.account.Username, identifier) {
			return row.account, true, nil
		}
	}
	return nil, false, nil
}

func (u *users) FindByEmail(context.Context, string) (*account, bool, error) { return nil, false, nil }

func (u *users) EmailOf(context.Context, *account) (string, error) { return "", nil }

func (u *users) GetCredential(_ context.Context, id string) (*identity.PasswordCredential, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if row := u.byID[id]; row != nil && row.credential != nil {
		c := *row.credential
		return &c, nil
	}
	return nil, nil
}

func (u *users) SetCredential(_ context.Context, id string, c identity.PasswordCredential) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	row := u.byID[id]
	if row == nil {
		return errors.New("unknown user")
	}
	row.credential = &c
	return nil
}

func (u *users) ReplaceCredential(_ context.Context, id string, expected *identity.PasswordCredential, next identity.PasswordCredential, imported *string) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	row := u.byID[id]
	if row == nil || imported != nil || !reflect.DeepEqual(row.credential, expected) {
		return false, nil
	}
	row.credential = &next
	return true, nil
}

func (u *users) ResetCredential(ctx context.Context, id string, c identity.PasswordCredential) (int, error) {
	return 0, u.SetCredential(ctx, id, c)
}

func (u *users) MarkEmailVerified(context.Context, string, *string) error { return nil }
