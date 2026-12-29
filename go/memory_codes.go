package oauth2

import (
	"context"
	"errors"
	"time"
)

type clientID string

func (id clientID) ClientID() string { return string(id) }

type userID string

func (id userID) UserID() string { return string(id) }

func snapshotSubject(s GrantSubject) (GrantSubject, error) {
	if _, err := s.Subject(); err != nil {
		return GrantSubject{}, err
	}
	s.Client = clientID(s.Client.ClientID())
	if s.User != nil {
		s.User = userID(s.User.UserID())
	}
	return s, nil
}
func (s *MemoryTokenStore) hydrateSubject(ctx context.Context, cid, uid string, scope Scope) (GrantSubject, bool, error) {
	c, err := s.lookup.Client(ctx, cid)
	if err != nil || c == nil || c.ClientID() != cid {
		return GrantSubject{}, false, err
	}
	result := GrantSubject{Client: c, Scope: scope}
	if uid != "" {
		u, err := s.lookup.User(ctx, uid)
		if err != nil || u == nil || u.UserID() != uid {
			return GrantSubject{}, false, err
		}
		result.User = u
	}
	return result, true, nil
}
func (s *MemoryTokenStore) hydrateCodeSubject(ctx context.Context, v GrantSubject) (GrantSubject, bool, error) {
	uid := ""
	if v.User != nil {
		uid = v.User.UserID()
	}
	return s.hydrateSubject(ctx, v.Client.ClientID(), uid, v.Scope)
}

// SaveAuthorizationCode adds a fresh code. The presented credential is hashed
// before it is stored. Replacing a live or already exchanged code is refused.
func (s *MemoryTokenStore) SaveAuthorizationCode(ctx context.Context, code AuthorizationCode) error {
	if code.Code.IsEmpty() || code.User == nil {
		return errors.New("authorization code requires a credential and user")
	}
	key := digest(code.Code.Expose())
	sub, err := snapshotSubject(code.GrantSubject)
	if err != nil {
		return err
	}
	code.Actor, err = copyActor(code.Actor)
	if err != nil {
		return err
	}
	code.Code = Secret{}
	code.GrantSubject = sub
	code.Authentication = copyAuth(code.Authentication)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, found := s.codes[key]; found || s.byCode[key] != nil {
		return errors.New("authorization code already issued")
	}
	s.codes[key] = code
	return nil
}

// GetAuthorizationCode returns the stored code, or nil. The caller checks
// ExpiresAt.
func (s *MemoryTokenStore) GetAuthorizationCode(ctx context.Context, value string) (*AuthorizationCode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	c, ok := s.codes[digest(value)]
	s.mu.Unlock()
	if !ok {
		return nil, nil
	}
	sub, ok, err := s.hydrateCodeSubject(ctx, c.GrantSubject)
	if err != nil || !ok {
		return nil, err
	}
	c.Actor, err = copyActor(c.Actor)
	if err != nil {
		return nil, err
	}
	c.Code = secret(value)
	c.GrantSubject = sub
	c.Authentication = copyAuth(c.Authentication)
	return &c, nil
}

// ConsumeAuthorizationCode marks the code used. It reports false when the code
// was unknown or already used.
func (s *MemoryTokenStore) ConsumeAuthorizationCode(ctx context.Context, value string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := digest(value)
	_, ok := s.codes[key]
	delete(s.codes, key)
	return ok, nil
}

// SaveDeviceAuthorization indexes one record by the two independent code namespaces.
func (s *MemoryTokenStore) SaveDeviceAuthorization(ctx context.Context, d DeviceAuthorization) error {
	if d.DeviceCode.IsEmpty() || d.UserCode.IsEmpty() || d.Interval < 0 {
		return errors.New("invalid device authorization")
	}
	if d.Authorized && (d.Denied || d.User == nil) {
		return errors.New("invalid device authorization decision")
	}
	sub, err := snapshotSubject(d.GrantSubject)
	if err != nil {
		return err
	}
	d.GrantSubject = sub
	d.DeviceCode = secret(digest(d.DeviceCode.Expose()))
	d.UserCode = secret(digest(d.UserCode.Expose()))
	d.LastPolled = copyPtr(d.LastPolled)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := s.devices[d.DeviceCode.Expose()]; ok || s.userCodes[d.UserCode.Expose()] != "" {
		return errors.New("device authorization already exists")
	}
	s.devices[d.DeviceCode.Expose()] = d
	s.userCodes[d.UserCode.Expose()] = d.DeviceCode.Expose()
	return nil
}
func (s *MemoryTokenStore) device(key DeviceKey) (DeviceAuthorization, bool) {
	hash := digest(key.value)
	switch key.kind {
	case 1:
	case 2:
		hash = s.userCodes[hash]
	default:
		return DeviceAuthorization{}, false
	}
	d, ok := s.devices[hash]
	return d, ok
}

// GetDeviceAuthorization returns the device authorization for key, or nil.
func (s *MemoryTokenStore) GetDeviceAuthorization(ctx context.Context, key DeviceKey) (*DeviceAuthorization, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	d, ok := s.device(key)
	s.mu.Unlock()
	if !ok {
		return nil, nil
	}
	sub, ok, err := s.hydrateCodeSubject(ctx, d.GrantSubject)
	if err != nil || !ok {
		return nil, err
	}
	d.DeviceCode = Secret{}
	d.UserCode = Secret{}
	if key.kind == 1 {
		d.DeviceCode = secret(key.value)
	} else {
		d.UserCode = secret(key.value)
	}
	d.GrantSubject = sub
	d.LastPolled = copyPtr(d.LastPolled)
	return &d, nil
}
func (s *MemoryTokenStore) removeDevice(d DeviceAuthorization) {
	delete(s.devices, d.DeviceCode.Expose())
	delete(s.userCodes, d.UserCode.Expose())
}

// ConsumeDeviceAuthorization removes the device authorization. It reports false
// when there was none.
func (s *MemoryTokenStore) ConsumeDeviceAuthorization(ctx context.Context, key DeviceKey) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	d, ok := s.device(key)
	if ok {
		s.removeDevice(d)
	}
	return ok, nil
}

// ApproveDevice records that user approved the device request for scope.
func (s *MemoryTokenStore) ApproveDevice(ctx context.Context, key DeviceKey, user User, scope Scope) error {
	if user == nil || user.UserID() == "" {
		return errors.New("device approval requires a user")
	}
	return s.decideDevice(ctx, key, userID(user.UserID()), scope)
}

// DenyDevice records that the user denied the device request.
func (s *MemoryTokenStore) DenyDevice(ctx context.Context, key DeviceKey) error {
	return s.decideDevice(ctx, key, nil, Scope{})
}
func (s *MemoryTokenStore) decideDevice(ctx context.Context, key DeviceKey, user User, scope Scope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	d, ok := s.device(key)
	if !ok || d.Denied || d.Authorized || StoredExpired(s.now(), &d.ExpiresAt, 0) {
		return errors.New("no pending device authorization")
	}
	if user == nil {
		d.Denied = true
	} else {
		if user.UserID() == d.Client.ClientID() {
			return errors.New("user and client IDs collide")
		}
		if scope.Present() && !d.Scope.Contains(scope) {
			return oauthFailure("invalid_scope")
		}
		d.Authorized = true
		d.User = user
		if scope.Present() {
			d.Scope = scope
		}
	}
	s.devices[d.DeviceCode.Expose()] = d
	return nil
}

// RecordDevicePoll commits the poll independently of token issuance. A grant
// records the poll before attempting an exchange so a failed insert counts.
func (s *MemoryTokenStore) RecordDevicePoll(ctx context.Context, key DeviceKey, interval time.Duration) error {
	if interval < 0 {
		return errors.New("negative polling interval")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	d, ok := s.device(key)
	if !ok {
		return errors.New("unknown device authorization")
	}
	d.LastPolled = new(s.now())
	d.Interval = interval
	s.devices[d.DeviceCode.Expose()] = d
	return nil
}

func refusedGrant() CodeExchange {
	e, _ := NewError(ErrorOptions{Code: "invalid_grant"})
	return CodeExchange{Kind: Refused, Refusal: e}
}

// ExchangeCode uses the presented credential as its sole index, even when
// the record supplied by a grant carries a different copy of that field.
func (s *MemoryTokenStore) ExchangeCode(ctx context.Context, value string, _ AuthorizationCode, t Token) (CodeExchange, error) {
	t.Code = secret(value)
	if err := ctx.Err(); err != nil {
		return CodeExchange{}, err
	}
	key := digest(value)
	for {
		release, pending := s.reserve(AuthorizationCodeGrantType, key)
		if pending == nil {
			defer release()
			break
		}
		select {
		case <-ctx.Done():
			return CodeExchange{}, ctx.Err()
		case <-pending:
		}
	}
	r, err := prepareToken(t)
	if err != nil {
		return CodeExchange{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return CodeExchange{}, err
	}
	code, ok := s.codes[key]
	if !ok {
		return CodeExchange{Kind: Claimed}, nil
	}
	if code.Client.ClientID() != r.clientID || code.User.UserID() != r.userID || StoredExpired(s.now(), &code.ExpiresAt, 0) {
		return refusedGrant(), nil
	}
	if err := s.canInsert(r); err != nil {
		return CodeExchange{}, err
	}
	delete(s.codes, key)
	s.insert(r)
	return CodeExchange{Kind: Exchanged, Token: &t}, nil
}

// ExchangeDeviceCode implements DeviceCodeTokenStore.
func (s *MemoryTokenStore) ExchangeDeviceCode(ctx context.Context, value string, _ DeviceAuthorization, t Token) (CodeExchange, error) {
	if err := ctx.Err(); err != nil {
		return CodeExchange{}, err
	}
	key := digest(value)
	release, pending := s.reserve(DeviceCodeGrantType, key)
	if pending != nil {
		return CodeExchange{Kind: Claimed}, nil
	}
	defer release()
	r, err := prepareToken(t)
	if err != nil {
		return CodeExchange{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return CodeExchange{}, err
	}
	d, ok := s.devices[key]
	if !ok {
		return CodeExchange{Kind: Claimed}, nil
	}
	if !d.Authorized || d.Denied || d.User == nil || d.Client.ClientID() != r.clientID || d.User.UserID() != r.userID || StoredExpired(s.now(), &d.ExpiresAt, 0) {
		return refusedGrant(), nil
	}
	if err := s.canInsert(r); err != nil {
		return CodeExchange{}, err
	}
	s.removeDevice(d)
	s.insert(r)
	return CodeExchange{Kind: Exchanged, Token: &t}, nil
}

// PollDevice checks and updates polling state under the same lock. No
// application callback runs while the lock is held.
func (s *MemoryTokenStore) PollDevice(ctx context.Context, key DeviceKey, id string) (*DeviceAuthorization, error) {
	d, err := s.reserveDevicePoll(ctx, key, id)
	if err != nil {
		return nil, err
	}
	sub, ok, err := s.hydrateCodeSubject(ctx, d.GrantSubject)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, oauthFailure("invalid_grant")
	}
	d.GrantSubject = sub
	d.DeviceCode = secret(key.value)
	d.UserCode = Secret{}
	d.LastPolled = copyPtr(d.LastPolled)
	return &d, nil
}
func (s *MemoryTokenStore) reserveDevicePoll(ctx context.Context, key DeviceKey, id string) (DeviceAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty DeviceAuthorization
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	d, ok := s.device(key)
	if key.kind != 1 || !ok || d.Client.ClientID() != id {
		return empty, oauthFailure("invalid_grant")
	}
	now := s.now()
	if StoredExpired(now, &d.ExpiresAt, 0) {
		s.removeDevice(d)
		return empty, oauthFailure("expired_token")
	}
	tooEarly := d.LastPolled != nil && now.Sub(*d.LastPolled) < d.Interval
	d.LastPolled = &now
	if tooEarly {
		const increase = 5 * time.Second
		if d.Interval <= time.Duration(1<<63-1)-increase {
			d.Interval += increase
		}
		s.devices[d.DeviceCode.Expose()] = d
		return empty, oauthFailure("slow_down")
	}
	if d.Denied {
		s.removeDevice(d)
		e, err := newError(ErrorOptions{Code: "access_denied"}, 400)
		if err != nil {
			return empty, err
		}
		return empty, e
	}
	s.devices[d.DeviceCode.Expose()] = d
	if !d.Authorized {
		return empty, oauthFailure("authorization_pending")
	}
	return d, nil
}
