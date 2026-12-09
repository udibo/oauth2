package oauth2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
)

// ModelLookup resolves the current application models when a stored token is read.
// A missing or deleted model must return (nil,nil).
type ModelLookup struct {
	Client func(context.Context, string) (Client, error)
	User   func(context.Context, string) (User, error)
}

type storedToken struct {
	token                 Token
	clientID, userID      string
	access, refresh, code string
}

type codeTokens struct {
	clientID, verifier string
	access, families   map[string]bool
}

// MemoryTokenStore stores hashed credential indexes in one process. Its code
// and device indexes share the token mutex so a claim and insert commit together.
// It is for development and tests: records are lost on restart and expired
// ones are never reclaimed, so production needs a database-backed TokenStore.
type MemoryTokenStore struct {
	mu                       sync.Mutex
	inFlight                 sync.Map // memoryClaim -> chan struct{}
	now                      Clock
	lookup                   ModelLookup
	access, refresh, revoked map[string]*storedToken
	revokedFamily            map[string]bool
	byCode                   map[string]*codeTokens
	codes                    map[string]AuthorizationCode
	devices                  map[string]DeviceAuthorization
	userCodes                map[string]string
}

// NewMemoryTokenStore returns an in-memory token store for one process. lookup
// resolves the clients and users of stored tokens.
func NewMemoryTokenStore(now Clock, lookup ModelLookup) (*MemoryTokenStore, error) {
	if now == nil || lookup.Client == nil || lookup.User == nil {
		return nil, errors.New("token store requires clock and model lookups")
	}
	return &MemoryTokenStore{now: now, lookup: lookup, access: make(map[string]*storedToken), refresh: make(map[string]*storedToken), revoked: make(map[string]*storedToken), revokedFamily: make(map[string]bool), byCode: make(map[string]*codeTokens), codes: make(map[string]AuthorizationCode), devices: make(map[string]DeviceAuthorization), userCodes: make(map[string]string)}, nil
}

// Reserve one presented credential while application-owned models are being
// snapshotted. Authorization-code replays must see the result of the first
// transaction before the grant runs its bound token revocation check.
type memoryClaim struct {
	grant GrantType
	key   string
}

func (s *MemoryTokenStore) reserve(grant GrantType, key string) (release func(), pending <-chan struct{}) {
	claim := memoryClaim{grant, key}
	done := make(chan struct{})
	current, loaded := s.inFlight.LoadOrStore(claim, done)
	if loaded {
		return nil, current.(chan struct{})
	}
	return func() {
		s.inFlight.Delete(claim)
		close(done)
	}, nil
}

func digest(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}
func copyPtr[T any](v *T) *T {
	if v == nil {
		return nil
	}
	return new(*v)
}
func copyAuth(v *AuthenticationContext) *AuthenticationContext {
	if v == nil {
		return nil
	}
	return &AuthenticationContext{AuthTime: copyPtr(v.AuthTime), ACR: v.ACR, AMR: slices.Clone(v.AMR)}
}
func cloneToken(t Token) (Token, error) {
	t.ExpiresAt = copyPtr(t.ExpiresAt)
	t.Authentication = copyAuth(t.Authentication)
	t.Confirmation = copyPtr(t.Confirmation)
	if t.Refresh != nil {
		r := *t.Refresh
		r.ExpiresAt = copyPtr(r.ExpiresAt)
		r.FamilyCreatedAt = copyPtr(r.FamilyCreatedAt)
		r.RotatedAt = copyPtr(r.RotatedAt)
		t.Refresh = &r
	}
	if t.Claims != nil {
		claims := make(map[string]json.RawMessage, len(t.Claims))
		for name, v := range t.Claims {
			claims[name] = bytes.Clone(v)
		}
		t.Claims = claims
	}
	actor, err := copyActor(t.Actor)
	t.Actor = actor
	return t, err
}

func prepareToken(input Token) (*storedToken, error) {
	if _, err := input.Subject(); err != nil {
		return nil, err
	}
	if input.AccessToken.IsEmpty() {
		return nil, errors.New("missing access token")
	}
	if input.Refresh != nil && input.Refresh.Value.IsEmpty() {
		return nil, errors.New("missing refresh token")
	}
	token, err := cloneToken(input)
	if err != nil {
		return nil, err
	}
	r := &storedToken{token: token, clientID: input.Client.ClientID(), access: digest(input.AccessToken.Expose())}
	if input.User != nil {
		r.userID = input.User.UserID()
	}
	r.token.Client = nil
	r.token.User = nil
	r.token.AccessToken = Secret{}
	if r.token.Refresh != nil {
		r.refresh = digest(r.token.Refresh.Value.Expose())
		r.token.Refresh.Value = Secret{}
	}
	if !input.Code.IsEmpty() {
		r.code = digest(input.Code.Expose())
		r.token.Code = Secret{}
	}
	return r, nil
}

func (s *MemoryTokenStore) lookupToken(ctx context.Context, value string, table map[string]*storedToken, refresh bool) (*Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	r := table[digest(value)]
	if r != nil && !refresh {
		seen := map[string]bool{r.access: true}
		for parent := r.token.ExchangedFrom; parent != ""; {
			p := s.access[parent]
			if p == nil || seen[parent] {
				r = nil
				break
			}
			seen[parent] = true
			parent = p.token.ExchangedFrom
		}
	}
	// Stored records are immutable once published. Rotation publishes a new tombstone.
	s.mu.Unlock()
	if r == nil {
		return nil, nil
	}
	t, err := cloneToken(r.token)
	if err != nil {
		return nil, err
	}
	subject, ok, err := s.hydrateSubject(ctx, r.clientID, r.userID, t.Scope)
	if err != nil || !ok {
		return nil, err
	}
	t.GrantSubject = subject
	if refresh {
		t.Refresh.Value = secret(value)
	} else {
		t.AccessToken = secret(value)
	}
	return &t, nil
}

// GetToken returns the live access token, or nil.
func (s *MemoryTokenStore) GetToken(ctx context.Context, value string) (*Token, error) {
	return s.lookupToken(ctx, value, s.access, false)
}

// GetRefreshToken returns the live token whose refresh token is value, or nil.
func (s *MemoryTokenStore) GetRefreshToken(ctx context.Context, value string) (*Token, error) {
	return s.lookupToken(ctx, value, s.refresh, true)
}

// GetRevokedRefreshToken returns a rotated-out or revoked refresh token, for
// replay detection, or nil.
func (s *MemoryTokenStore) GetRevokedRefreshToken(ctx context.Context, value string) (*Token, error) {
	return s.lookupToken(ctx, value, s.revoked, true)
}

func (s *MemoryTokenStore) canInsert(r *storedToken) error {
	if s.access[r.access] != nil || (r.refresh != "" && (s.refresh[r.refresh] != nil || s.revoked[r.refresh] != nil)) {
		return errors.New("credential already issued")
	}
	if b := s.byCode[r.code]; b != nil && (b.clientID != r.clientID || b.verifier != r.token.CodeVerifierHash) {
		return errors.New("inconsistent code binding")
	}
	return nil
}
func (s *MemoryTokenStore) insert(r *storedToken) {
	family := ""
	if r.token.Refresh != nil {
		family = r.token.Refresh.FamilyID
	}
	if r.code != "" {
		b := s.byCode[r.code]
		if b == nil {
			b = &codeTokens{r.clientID, r.token.CodeVerifierHash, make(map[string]bool), make(map[string]bool)}
			s.byCode[r.code] = b
		}
		b.access[r.access] = true
		if family != "" {
			b.families[family] = true
		}
	}
	if r.refresh != "" {
		if s.revokedFamily[family] {
			s.revoked[r.refresh] = r
			return
		}
		s.refresh[r.refresh] = r
	}
	s.access[r.access] = r
}

// Save stores the access and refresh tokens of t together.
func (s *MemoryTokenStore) Save(ctx context.Context, t Token) error {
	r, err := prepareToken(t)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.canInsert(r); err != nil {
		return err
	}
	s.insert(r)
	return nil
}
func (s *MemoryTokenStore) remove(r *storedToken) {
	delete(s.access, r.access)
	if r.refresh != "" {
		delete(s.refresh, r.refresh)
		s.revoked[r.refresh] = r
	}
}

// Revoke implements TokenStore.
func (s *MemoryTokenStore) Revoke(ctx context.Context, value string, hint TokenHint) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var r *storedToken
	switch hint {
	case AccessTokenHint:
		r = s.access[digest(value)]
	case RefreshTokenHint:
		r = s.refresh[digest(value)]
	default:
		return false, errors.New("unknown token hint")
	}
	if r == nil {
		return false, nil
	}
	s.remove(r)
	return true, nil
}
func (s *MemoryTokenStore) revokeFamily(id string) bool {
	if id == "" {
		return false
	}
	s.revokedFamily[id] = true
	found := false
	for _, r := range s.refresh {
		if r.token.Refresh.FamilyID == id {
			s.remove(r)
			found = true
		}
	}
	return found
}

// RevokeFamily revokes every token in the refresh family id.
func (s *MemoryTokenStore) RevokeFamily(ctx context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return s.revokeFamily(id), nil
}

// RevokeByUser revokes every token issued to the user id.
func (s *MemoryTokenStore) RevokeByUser(ctx context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if id == "" {
		return false, nil
	}
	found := false
	for _, r := range s.access {
		if r.userID == id {
			s.remove(r)
			found = true
		}
	}
	for _, r := range s.revoked {
		if r.userID == id && r.token.Refresh.FamilyID != "" {
			if s.revokeFamily(r.token.Refresh.FamilyID) {
				found = true
			}
		}
	}
	return found, nil
}

// RevokeCode implements AuthorizationCodeTokenStore.
func (s *MemoryTokenStore) RevokeCode(ctx context.Context, code string, clientID, verifier *string) (bool, error) {
	key := digest(code)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	b := s.byCode[key]
	if b == nil || (clientID != nil && b.clientID != *clientID) || (verifier != nil && (b.verifier == "" || b.verifier != *verifier)) {
		return false, nil
	}
	for id := range b.families {
		s.revokeFamily(id)
	}
	for hash := range b.access {
		if r := s.access[hash]; r != nil && r.code == key {
			s.remove(r)
		}
	}
	delete(s.byCode, key)
	return true, nil
}

// Rotate implements RefreshTokenStore.
func (s *MemoryTokenStore) Rotate(ctx context.Context, current string, next Token) (bool, error) {
	if next.Refresh == nil {
		return false, errors.New("rotation requires a refresh token")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := digest(current)
	release, pending := s.reserve(RefreshTokenGrantType, key)
	if pending != nil {
		return false, nil
	}
	defer release()
	r, err := prepareToken(next)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	old := s.refresh[key]
	if old == nil || s.revokedFamily[old.token.Refresh.FamilyID] || s.revokedFamily[next.Refresh.FamilyID] {
		return false, nil
	}
	if r.clientID != old.clientID || r.userID != old.userID || (old.token.Refresh.FamilyID != "" && old.token.Refresh.FamilyID != next.Refresh.FamilyID) {
		return false, errors.New("rotation changes token owner or family")
	}
	if err := s.canInsert(r); err != nil {
		return false, err
	}
	tomb := *old
	tomb.token.Refresh = copyPtr(old.token.Refresh)
	tomb.token.Refresh.RotatedAt = new(s.now())
	s.remove(&tomb)
	s.insert(r)
	return true, nil
}

// HasLiveRefreshToken reports whether the family id still has an unrevoked
// refresh token.
func (s *MemoryTokenStore) HasLiveRefreshToken(ctx context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	now := s.now()
	for _, r := range s.refresh {
		if r.token.Refresh.FamilyID == id && !StoredExpired(now, r.token.Refresh.ExpiresAt, 0) {
			return true, nil
		}
	}
	return false, nil
}

// IsWithinReplayGrace reports whether the rotated-out refresh token value was
// rotated less than grace ago.
func (s *MemoryTokenStore) IsWithinReplayGrace(ctx context.Context, value string, grace time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r := s.revoked[digest(value)]
	if r == nil || r.token.Refresh.RotatedAt == nil || grace < 0 {
		return false, nil
	}
	return s.now().Sub(*r.token.Refresh.RotatedAt) <= grace, nil
}
