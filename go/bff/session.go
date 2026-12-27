package bff

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

// ErrSession reports a session that has expired, been revoked or never existed.
var ErrSession = errors.New("session expired or revoked")

// SessionLease is a session held under a refresh lock. Its methods fail once
// the session is gone.
type SessionLease interface {
	Read(context.Context) (*Session, error)
	Update(context.Context, Session) error
	Destroy(context.Context) error
}

// SessionStore keeps server-side sessions keyed by an opaque cookie value.
// WithRefreshLock must serialize refreshes of one session across instances.
type SessionStore interface {
	Create(context.Context, Session) (string, error)
	Read(context.Context, string) (*Session, error)
	Update(context.Context, string, Session) error
	Destroy(context.Context, string) error
	WithRefreshLock(ctx context.Context, cookie string, fn func(SessionLease) error) error
}

// SharedSessionStore attaches a completed OAuth login to a session that the
// application already authenticated. Attach must check the live session and
// verified subject atomically, preserve its original deadline, and serialize
// with refresh and revocation. Return the cookie the browser should keep.
type SharedSessionStore interface {
	SessionStore
	Attach(ctx context.Context, cookie string, authorized Session) (string, error)
}

// BoundedSessionStore advertises the maximum age it enforces, including after refresh.
type BoundedSessionStore interface {
	SessionStore
	MaxAge() time.Duration
}

// SessionStoreMaxAge returns the absolute lifetime advertised by a session store.
func SessionStoreMaxAge(store SessionStore) (time.Duration, bool) {
	bounded, ok := store.(BoundedSessionStore)
	if !ok {
		return 0, false
	}
	return bounded.MaxAge(), true
}

type sessionRow struct {
	logout   LogoutBinding
	data     []byte
	created  time.Time
	id, user string
	lock     chan struct{}
}

// MemorySessionStore is a process-local SessionStore for one instance in
// development and tests. Sessions are lost on restart and visible to no other
// instance; use a shared store in production.
type MemorySessionStore struct {
	mu     sync.Mutex
	rows   map[[32]byte]*sessionRow
	clock  func() time.Time
	maxAge time.Duration
}

// NewMemorySessionStore returns a store whose sessions expire maxAge after
// creation.
func NewMemorySessionStore(clock func() time.Time, maxAge time.Duration) (*MemorySessionStore, error) {
	if clock == nil || maxAge <= 0 {
		return nil, errors.New("session store requires a clock and positive maximum age")
	}
	return &MemorySessionStore{rows: map[[32]byte]*sessionRow{}, clock: clock, maxAge: maxAge}, nil
}

// MaxAge returns the absolute session lifetime.
func (s *MemorySessionStore) MaxAge() time.Duration { return s.maxAge }
func cookieID() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func sessionSubject(s Session) string {
	var sub string
	_ = json.Unmarshal(s.User["sub"], &sub)
	return sub
}
func (s *MemorySessionStore) live(key [32]byte) *sessionRow {
	r := s.rows[key]
	if r != nil && s.clock().UnixMilli() >= r.created.Add(s.maxAge).UnixMilli() {
		delete(s.rows, key)
		return nil
	}
	return r
}

// Create stores value and returns a new random cookie value.
func (s *MemorySessionStore) Create(ctx context.Context, value Session) (string, error) {
	if value.Tokens.AccessToken.IsEmpty() {
		return "", ErrSession
	}
	b, err := encodeSession(value)
	if err != nil {
		return "", err
	}
	created := time.UnixMilli(value.CreatedAt)
	now := s.clock()
	if created.After(now) || now.UnixMilli() >= created.Add(s.maxAge).UnixMilli() {
		return "", ErrSession
	}
	cookie := cookieID()
	row := &sessionRow{data: b, created: created, id: cookieID(), user: sessionSubject(value), lock: make(chan struct{}, 1)}
	if value.Logout != nil {
		row.logout = value.Logout.clone()
	}
	key := sha256.Sum256([]byte(cookie))
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	for k := range s.rows {
		s.live(k)
	}
	if s.rows[key] != nil {
		return "", errors.New("session ID collision")
	}
	s.rows[key] = row
	return cookie, nil
}

// Read returns the live session for cookie, or ErrSession.
func (s *MemorySessionStore) Read(ctx context.Context, cookie string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	row := s.live(sha256.Sum256([]byte(cookie)))
	if row == nil {
		return nil, nil
	}
	v, err := decodeSession(row.data)
	if err != nil {
		return nil, err
	}
	return &v, nil
}
func (s *MemorySessionStore) update(row *sessionRow, value Session) error {
	if row == nil || value.Tokens.AccessToken.IsEmpty() || sessionSubject(value) != row.user {
		return ErrSession
	}
	if row.logout.Issuer != "" || row.logout.ClientID != "" || row.logout.Subject != "" || row.logout.SID != nil {
		value.Logout = new(row.logout)
	} else {
		value.Logout = nil
	}
	value.CreatedAt = row.created.UnixMilli()
	data, err := encodeSession(value)
	if err != nil {
		return err
	}
	row.data = data
	return nil
}

// Update replaces the session for cookie.
func (s *MemorySessionStore) Update(ctx context.Context, cookie string, value Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.update(s.live(sha256.Sum256([]byte(cookie))), value)
}

// Destroy deletes the session for cookie.
func (s *MemorySessionStore) Destroy(ctx context.Context, cookie string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	delete(s.rows, sha256.Sum256([]byte(cookie)))
	return nil
}

type memoryLease struct {
	s      *MemorySessionStore
	key    [32]byte
	r      *sessionRow
	active bool
}

func (l *memoryLease) valid(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !l.active || l.s.live(l.key) != l.r {
		return ErrSession
	}
	return nil
}
func (l *memoryLease) Read(ctx context.Context) (*Session, error) {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if err := l.valid(ctx); err != nil {
		return nil, err
	}
	v, err := decodeSession(l.r.data)
	if err != nil {
		return nil, err
	}
	return &v, nil
}
func (l *memoryLease) Update(ctx context.Context, value Session) error {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if err := l.valid(ctx); err != nil {
		return err
	}
	return l.s.update(l.r, value)
}
func (l *memoryLease) Destroy(ctx context.Context) error {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if err := l.valid(ctx); err != nil {
		return err
	}
	delete(l.s.rows, l.key)
	return nil
}

// WithRefreshLock runs fn with exclusive access to the session for cookie.
func (s *MemorySessionStore) WithRefreshLock(ctx context.Context, cookie string, fn func(SessionLease) error) error {
	return s.withLease(ctx, cookie, func(l *memoryLease) error { return fn(l) })
}

func (s *MemorySessionStore) withLease(ctx context.Context, cookie string, fn func(*memoryLease) error) error {
	key := sha256.Sum256([]byte(cookie))
	s.mu.Lock()
	row := s.live(key)
	s.mu.Unlock()
	if row == nil {
		return ErrSession
	}
	select {
	case row.lock <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	lease := &memoryLease{s: s, key: key, r: row, active: true}
	defer func() { s.mu.Lock(); lease.active = false; s.mu.Unlock(); <-row.lock }()
	s.mu.Lock()
	err := lease.valid(ctx)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return fn(lease)
}

// Attach binds new credentials to the same authenticated subject without
// reissuing the application's session cookie or extending its lifetime.
func (s *MemorySessionStore) Attach(ctx context.Context, cookie string, next Session) (string, error) {
	err := s.withLease(ctx, cookie, func(l *memoryLease) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := l.valid(ctx); err != nil {
			return err
		}
		if l.r.user == "" || sessionSubject(next) != l.r.user || next.Tokens.AccessToken.IsEmpty() {
			return ErrSession
		}
		next.CreatedAt = l.r.created.UnixMilli()
		data, err := encodeSession(next)
		if err != nil {
			return err
		}
		binding := LogoutBinding{}
		if next.Logout != nil {
			binding = next.Logout.clone()
		}
		l.r.logout = binding
		l.r.data = data
		return nil
	})
	if err != nil {
		return "", err
	}
	return cookie, nil
}

// RevokeAllByUser deletes every session of user and returns how many.
func (s *MemorySessionStore) RevokeAllByUser(ctx context.Context, user string) (int, error) {
	return s.RevokeOthers(ctx, user, "")
}

// RevokeOthers deletes every session of user except keep and returns how many.
func (s *MemorySessionStore) RevokeOthers(ctx context.Context, user, keep string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	n := 0
	if user == "" {
		return 0, nil
	}
	for k := range s.rows {
		r := s.live(k)
		if r != nil && r.user == user && r.id != keep {
			delete(s.rows, k)
			n++
		}
	}
	return n, nil
}

// ListSessions returns the live sessions of user.
func (s *MemorySessionStore) ListSessions(ctx context.Context, user string) ([]identity.SessionSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []identity.SessionSummary
	if user == "" {
		return out, nil
	}
	for k := range s.rows {
		r := s.live(k)
		if r == nil || r.user != user {
			continue
		}
		v, err := decodeSession(r.data)
		if err != nil {
			return nil, err
		}
		out = append(out, identity.SessionSummary{ID: r.id, CreatedAt: r.created, LastSeenAt: time.UnixMilli(v.UpdatedAt)})
	}
	slices.SortFunc(out, func(a, b identity.SessionSummary) int { return b.LastSeenAt.Compare(a.LastSeenAt) })
	return out, nil
}
