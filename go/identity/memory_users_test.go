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
	verified   bool
	sessions   int
}

// memUsers is an in-memory UserStore and ImportedCredentials for service
// tests. fail makes the named method return an error.
type memUsers struct {
	mu    sync.Mutex
	next  int
	byID  map[string]*memRecord
	fail  map[string]error
	calls map[string]int
}

func newMemUsers() *memUsers {
	return &memUsers{byID: map[string]*memRecord{}, fail: map[string]error{}, calls: map[string]int{}}
}

func (s *memUsers) enter(method string) error {
	s.calls[method]++
	return s.fail[method]
}

func (s *memUsers) Create(_ context.Context, p memProfile, c identity.PasswordCredential) (memUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("Create"); err != nil {
		return memUser{}, err
	}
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
	if err := s.enter("FindByIdentifier"); err != nil {
		return memUser{}, false, err
	}
	u, ok := s.find(func(u memUser) bool { return u.Login == id || (u.Email != "" && u.Email == id) })
	return u, ok, nil
}

func (s *memUsers) FindByEmail(_ context.Context, email string) (memUser, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("FindByEmail"); err != nil {
		return memUser{}, false, err
	}
	u, ok := s.find(func(u memUser) bool { return u.Email != "" && u.Email == email })
	return u, ok, nil
}

func (s *memUsers) EmailOf(_ context.Context, u memUser) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("EmailOf"); err != nil {
		return "", err
	}
	if r, ok := s.byID[u.ID]; ok {
		return r.user.Email, nil
	}
	return "", nil
}

func (s *memUsers) GetCredential(_ context.Context, id string) (*identity.PasswordCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("GetCredential"); err != nil {
		return nil, err
	}
	if r, ok := s.byID[id]; ok && r.credential != nil {
		c := *r.credential
		return &c, nil
	}
	return nil, nil
}

func (s *memUsers) SetCredential(_ context.Context, id string, c identity.PasswordCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("SetCredential"); err != nil {
		return err
	}
	if r, ok := s.byID[id]; ok {
		r.credential = &c
	}
	return nil
}

func (s *memUsers) ReplaceCredential(_ context.Context, id string, expected *identity.PasswordCredential, next identity.PasswordCredential, imported *string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("ReplaceCredential"); err != nil {
		return false, err
	}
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
	if err := s.enter("ResetCredential"); err != nil {
		return 0, err
	}
	r, ok := s.byID[id]
	if !ok {
		return 0, nil
	}
	n := r.sessions
	r.credential, r.legacy, r.sessions = &c, nil, 0
	return n, nil
}

func (s *memUsers) MarkEmailVerified(_ context.Context, id string, issuedFor *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("MarkEmailVerified"); err != nil {
		return err
	}
	if r, ok := s.byID[id]; ok && (issuedFor == nil || *issuedFor == r.user.Email) {
		r.verified = true
	}
	return nil
}

func (s *memUsers) GetLegacyCredential(_ context.Context, id string) (*string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("GetLegacyCredential"); err != nil {
		return nil, err
	}
	if r, ok := s.byID[id]; ok && r.legacy != nil {
		v := *r.legacy
		return &v, nil
	}
	return nil, nil
}

func (s *memUsers) ClearLegacyCredential(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("ClearLegacyCredential"); err != nil {
		return err
	}
	if r, ok := s.byID[id]; ok {
		r.legacy = nil
	}
	return nil
}
