package identity_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"sync"

	"github.com/udibo/oauth2/go/identity"
)

type memProfile struct{ Login, Email string }

type memUser struct{ ID, Login, Email string }

func (u memUser) UserID() string { return u.ID }

type memRecord struct {
	user       memUser
	credential *identity.PasswordCredential
	legacy     *string
}

// memUsers is an in-memory UserStore and ImportedCredentials for service
// tests.
type memUsers struct {
	mu    sync.Mutex
	next  int
	byID  map[string]*memRecord
	calls map[string]int
}

func newMemUsers() *memUsers {
	return &memUsers{byID: map[string]*memRecord{}, calls: map[string]int{}}
}

func (s *memUsers) Create(_ context.Context, p memProfile, c identity.PasswordCredential) (memUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.byID {
		if r.user.Login == p.Login || (p.Email != "" && r.user.Email == p.Email) {
			return memUser{}, errors.New("duplicate account")
		}
	}
	s.next++
	u := memUser{ID: strconv.Itoa(s.next), Login: p.Login, Email: p.Email}
	s.byID[u.ID] = &memRecord{user: u, credential: &c}
	return u, nil
}

func (s *memUsers) find(match func(memUser) bool) (memUser, bool) {
	for _, r := range s.byID {
		if match(r.user) {
			return r.user, true
		}
	}
	return memUser{}, false
}

func (s *memUsers) FindByIdentifier(_ context.Context, id string) (memUser, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["FindByIdentifier"]++
	u, ok := s.find(func(u memUser) bool { return u.Login == id || (u.Email != "" && u.Email == id) })
	return u, ok, nil
}

func (s *memUsers) FindByEmail(_ context.Context, email string) (memUser, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.find(func(u memUser) bool { return u.Email != "" && u.Email == email })
	return u, ok, nil
}

func (s *memUsers) EmailOf(_ context.Context, u memUser) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[u.ID]; ok {
		return r.user.Email, nil
	}
	return "", nil
}

func (s *memUsers) GetCredential(_ context.Context, id string) (*identity.PasswordCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok && r.credential != nil {
		c := *r.credential
		return &c, nil
	}
	return nil, nil
}

func (s *memUsers) SetCredential(_ context.Context, id string, c identity.PasswordCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok {
		r.credential = &c
	}
	return nil
}

func (s *memUsers) ReplaceCredential(_ context.Context, id string, expected *identity.PasswordCredential, next identity.PasswordCredential, imported *string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok || !reflect.DeepEqual(r.credential, expected) {
		return false, nil
	}
	if imported != nil {
		if r.legacy == nil || *r.legacy != *imported {
			return false, nil
		}
		r.legacy = nil
	}
	r.credential = &next
	return true, nil
}

func (s *memUsers) ResetCredential(_ context.Context, id string, c identity.PasswordCredential) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return 0, nil
	}
	r.credential, r.legacy = &c, nil
	return 0, nil
}

func (s *memUsers) MarkEmailVerified(context.Context, string, *string) error { return nil }

func (s *memUsers) GetLegacyCredential(_ context.Context, id string) (*string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok && r.legacy != nil {
		v := *r.legacy
		return &v, nil
	}
	return nil, nil
}

func (s *memUsers) ClearLegacyCredential(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byID[id]; ok {
		r.legacy = nil
	}
	return nil
}
