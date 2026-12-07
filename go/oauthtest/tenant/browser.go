package tenant

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/udibo/oauth2/go"
)

const loginCookie = "fake_tenant_session"

// SignIn selects the organization and browser metadata for fixture sign-ins.
type SignIn struct{ OrganizationID, UserAgent, IPAddress string }
type chosenUser struct {
	user string
	SignIn
}
type browserSession struct {
	id, user             string
	created, lastActive  time.Time
	userAgent, ipAddress string
	secret               [32]byte
	generation           uint64
}
type credentialBinding struct {
	org, session string
	generation   uint64
	thirdParty   bool
}
type loginRequest struct {
	credentialBinding
	create   *browserSession
	cookie   *http.Cookie
	response http.Header
}
type loginContextKey struct{}

func loginContext(ctx context.Context) *loginRequest {
	v, _ := ctx.Value(loginContextKey{}).(*loginRequest)
	return v
}

// SignInAs selects the fixture user for future browser authorizations. An
// empty user clears the selection. Already-issued grants retain their binding.
func (t *Tenant) SignInAs(user string, signIn SignIn) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if user != "" && t.users[user].ID == "" {
		return errors.New("unknown fixture user")
	}
	if signIn.OrganizationID != "" {
		if _, ok := t.members[signIn.OrganizationID][user]; !ok {
			return errors.New("user has no membership in the chosen organization")
		}
	}
	t.chosen = chosenUser{user, signIn}
	return nil
}

func (t *Tenant) approve(ctx context.Context, r *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
	state := loginContext(ctx)
	if state == nil {
		return oauth2.AuthorizationApproval{}, errors.New("missing browser authorization context")
	}
	t.mu.RLock()
	chosen := t.chosen
	u := t.users[chosen.user]
	org := chosen.OrganizationID
	requested := p.Parameters.Get("organization")
	if requested != "" {
		org = ""
		for _, id := range t.orgOrder {
			if id == requested || t.orgs[id].Slug == requested {
				org = id
				break
			}
		}
	} else if org == "" {
		org = t.soleOrganization(chosen.user)
	}
	_, member := t.members[org][chosen.user]
	third := t.clients[p.Client.ClientID()].ThirdParty
	t.mu.RUnlock()
	if u.ID == "" {
		return oauth2.AuthorizationApproval{}, nil
	}
	if (requested != "" || org != "") && !member {
		e, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_request"})
		return oauth2.AuthorizationApproval{}, e
	}
	now := t.services.Clock()
	state.org, state.thirdParty = org, third
	s := t.sessions
	s.mu.Lock()
	defer s.mu.Unlock()
	if cookies := r.CookiesNamed(loginCookie); len(cookies) == 1 {
		row := s.sessions[s.secrets[hash(cookies[0].Value)]]
		if row != nil && row.user == u.ID {
			state.session = row.id
		}
	}
	if state.session == "" {
		secret := oauth2.NewVerifier()
		row := &browserSession{id: newID(), user: u.ID, created: now, lastActive: now, userAgent: chosen.UserAgent, ipAddress: chosen.IPAddress, secret: hash(secret)}
		state.session, state.create = row.id, row
		state.cookie = &http.Cookie{Name: loginCookie, Value: secret, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: true}
	}
	return oauth2.AuthorizationApproval{User: u, Scope: p.Scope, Reauthenticated: true, Authentication: &oauth2.AuthenticationContext{AuthTime: &now}}, nil
}

func (t *Tenant) soleOrganization(user string) string {
	var org string
	for id, m := range t.members {
		if _, ok := m[user]; ok {
			if org != "" {
				return ""
			}
			org = id
		}
	}
	return org
}

func hash(v string) [32]byte { return sha256.Sum256([]byte(v)) }

// The wrapper binds an OAuth store operation and its fixture session update
// under the same lock. It only indexes credential digests.
type browserStore struct {
	*oauth2.MemoryTokenStore
	clock              oauth2.Clock
	mu                 sync.Mutex
	sessions           map[string]*browserSession
	secrets            map[[32]byte]string
	codes, credentials map[[32]byte]credentialBinding
	families           map[string]credentialBinding
}

func newBrowserStore(store *oauth2.MemoryTokenStore, clock oauth2.Clock) *browserStore {
	return &browserStore{MemoryTokenStore: store, clock: clock, sessions: map[string]*browserSession{}, secrets: map[[32]byte]string{}, codes: map[[32]byte]credentialBinding{}, credentials: map[[32]byte]credentialBinding{}, families: map[string]credentialBinding{}}
}

func (s *browserStore) SaveAuthorizationCode(ctx context.Context, code oauth2.AuthorizationCode) error {
	state := loginContext(ctx)
	if state == nil || state.session == "" {
		return errors.New("missing sign-in binding")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if state.create == nil && s.sessions[state.session] == nil {
		return errors.New("sign-in session ended")
	}
	if err := s.MemoryTokenStore.SaveAuthorizationCode(ctx, code); err != nil {
		return err
	}
	if row := state.create; row != nil {
		s.sessions[row.id] = row
		s.secrets[row.secret] = row.id
		state.response.Add("Set-Cookie", state.cookie.String())
	}
	s.sessions[state.session].lastActive = s.clock()
	s.codes[hash(code.Code.Expose())] = state.credentialBinding
	return nil
}
func (s *browserStore) GetAuthorizationCode(ctx context.Context, value string) (*oauth2.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, e := s.MemoryTokenStore.GetAuthorizationCode(ctx, value)
	if code != nil {
		if state := loginContext(ctx); state != nil {
			state.credentialBinding = s.codes[hash(value)]
		}
	}
	return code, e
}
func (s *browserStore) live(b credentialBinding) bool {
	if b.session == "" || b.thirdParty {
		return true
	}
	row := s.sessions[b.session]
	return row != nil && row.generation == b.generation
}
func (s *browserStore) remember(token oauth2.Token, b credentialBinding) {
	s.credentials[hash(token.AccessToken.Expose())] = b
	if token.Refresh != nil {
		s.credentials[hash(token.Refresh.Value.Expose())] = b
		s.families[token.Refresh.FamilyID] = b
	}
}
func bindOrg(token *oauth2.Token, b credentialBinding) {
	if b.org != "" {
		raw, _ := json.Marshal(b.org)
		if token.Claims == nil {
			token.Claims = map[string]json.RawMessage{}
		}
		token.Claims["org_id"] = raw
	}
}

func (s *browserStore) ExchangeCode(ctx context.Context, v string, c oauth2.AuthorizationCode, t oauth2.Token) (oauth2.CodeExchange, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.codes[hash(v)]
	row := s.sessions[b.session]
	if ok && !b.thirdParty && row == nil {
		e, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_grant"})
		return oauth2.CodeExchange{Kind: oauth2.Refused, Refusal: e}, nil
	}
	bindOrg(&t, b)
	result, err := s.MemoryTokenStore.ExchangeCode(ctx, v, c, t)
	if err == nil && result.Kind == oauth2.Exchanged {
		if row != nil {
			row.lastActive = s.clock()
			if !b.thirdParty {
				row.generation++
				b.generation = row.generation
			}
		}
		s.codes[hash(v)] = b
		s.remember(t, b)
	}
	return result, err
}

func (s *browserStore) GetToken(ctx context.Context, value string) (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(s.credentials[hash(value)]) {
		return nil, nil
	}
	return s.MemoryTokenStore.GetToken(ctx, value)
}
func (s *browserStore) GetRefreshToken(ctx context.Context, value string) (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.credentials[hash(value)]
	if !s.live(b) {
		return nil, nil
	}
	tok, err := s.MemoryTokenStore.GetRefreshToken(ctx, value)
	if tok != nil {
		if state := loginContext(ctx); state != nil {
			state.credentialBinding = b
		}
	}
	return tok, err
}
func (s *browserStore) Rotate(ctx context.Context, value string, t oauth2.Token) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.credentials[hash(value)]
	if !s.live(b) {
		return false, nil
	}
	bindOrg(&t, b)
	ok, err := s.MemoryTokenStore.Rotate(ctx, value, t)
	if ok {
		s.remember(t, b)
		if row := s.sessions[b.session]; row != nil {
			row.lastActive = s.clock()
		}
	}
	return ok, err
}
func (s *browserStore) endBound(b credentialBinding) {
	if !b.thirdParty && b.session != "" && s.live(b) {
		s.end(b.session)
	}
}
func (s *browserStore) end(id string) {
	if row := s.sessions[id]; row != nil {
		delete(s.secrets, row.secret)
		delete(s.sessions, id)
	}
}
func (s *browserStore) Revoke(ctx context.Context, value string, h oauth2.TokenHint) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, err := s.MemoryTokenStore.Revoke(ctx, value, h)
	if ok {
		s.endBound(s.credentials[hash(value)])
	}
	return ok, err
}
func (s *browserStore) RevokeFamily(ctx context.Context, family string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, err := s.MemoryTokenStore.RevokeFamily(ctx, family)
	if ok {
		s.endBound(s.families[family])
	}
	return ok, err
}
func (s *browserStore) RevokeCode(ctx context.Context, code string, id, verifier *string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok, err := s.MemoryTokenStore.RevokeCode(ctx, code, id, verifier)
	if ok {
		s.endBound(s.codes[hash(code)])
	}
	return ok, err
}
