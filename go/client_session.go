package oauth2

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
)

// ClientEventKind identifies a change to a single client's session.
type ClientEventKind string

const (
	ClientAuthenticated  ClientEventKind = "authenticated"
	ClientTokenRefreshed ClientEventKind = "token_refreshed"
	ClientLoggedOut      ClientEventKind = "logged_out"
	ClientFailed         ClientEventKind = "error"
)

// ClientEvent describes committed session state or an unsuccessful operation.
// Reason is "user" or "invalid_grant" for logout events.
type ClientEvent struct {
	Kind   ClientEventKind
	Reason string
	Err    error
	token  *ClientToken
}

// Tokens returns an independent copy of the access-token bundle after sign-in
// or rotation. Refresh credentials are private to the session.
func (e ClientEvent) Tokens() *ClientToken {
	t := copyClientToken(e.token)
	if t != nil {
		t.RefreshToken = ""
	}
	return t
}

func copyClientToken(t *ClientToken) *ClientToken {
	if t == nil {
		return nil
	}
	v := *t
	v.ExpiresAt = copyPtr(t.ExpiresAt)
	return &v
}

type clientListener struct{ receive func(ClientEvent) }
type clientDelivery struct {
	event     ClientEvent
	listeners []*clientListener
}

// ClientSession owns the pending login and current credentials for one user.
// Create it with DirectClient.NewSession. Operations that can change tokens
// serialize against each other, including resource requests that can refresh.
type ClientSession struct {
	client  *DirectClient
	gate    chan struct{}
	pending *AuthorizationRequest
	current atomic.Pointer[ClientToken]

	mu         sync.Mutex
	listeners  []*clientListener
	queue      []clientDelivery
	delivering bool
}

func (c *DirectClient) NewSession() *ClientSession {
	return &ClientSession{client: c, gate: make(chan struct{}, 1)}
}

// Token reads the latest committed credentials, including the refresh token.
func (s *ClientSession) Token() *ClientToken { return copyClientToken(s.current.Load()) }

// Subscribe returns an idempotent stop function. Delivery uses subscription
// order and a snapshot taken at commit. A listener may stop itself or call
// session methods. An event already queued may still reach a stopped listener.
func (s *ClientSession) Subscribe(receive func(ClientEvent)) (stop func()) {
	if receive == nil {
		panic("oauth2: nil session listener")
	}
	l := &clientListener{receive: receive}
	s.mu.Lock()
	s.listeners = append(s.listeners, l)
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.listeners = slices.DeleteFunc(s.listeners, func(v *clientListener) bool { return v == l })
		s.mu.Unlock()
	}
}

func (s *ClientSession) lock(ctx context.Context) error {
	select {
	case s.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-s.gate
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Queue the committed events before allowing the next operation in. Only one
// caller drains the queue, outside both locks, even for reentrant listeners.
func (s *ClientSession) finish(events ...ClientEvent) {
	s.mu.Lock()
	for _, e := range events {
		if len(s.listeners) > 0 {
			s.queue = append(s.queue, clientDelivery{e, slices.Clone(s.listeners)})
		}
	}
	drain := !s.delivering && len(s.queue) > 0
	if drain {
		s.delivering = true
	}
	s.mu.Unlock()
	<-s.gate
	if !drain {
		return
	}
	for {
		s.mu.Lock()
		if len(s.queue) == 0 {
			s.delivering = false
			s.queue = nil
			s.mu.Unlock()
			return
		}
		d := s.queue[0]
		s.queue[0] = clientDelivery{}
		s.queue = s.queue[1:]
		s.mu.Unlock()
		for _, l := range d.listeners {
			deliverClientEvent(l, d.event)
		}
	}
}

func deliverClientEvent(l *clientListener, e ClientEvent) {
	defer func() { recover() }()
	l.receive(e)
}

// Authorize begins a browser sign-in. A successful call replaces any previous pending login.
func (s *ClientSession) Authorize(ctx context.Context, redirect string, scope Scope, extra map[string]string) (string, error) {
	if err := s.lock(ctx); err != nil {
		return "", err
	}
	request, err := s.client.AuthorizeWithParams(ctx, redirect, scope, extra)
	if err != nil {
		s.finishFailure(ctx, err, false)
		return "", err
	}
	s.pending = request
	s.finish()
	return request.URL, nil
}

// Callback exchanges only this session's pending authorization.
func (s *ClientSession) Callback(ctx context.Context, raw string) (*ClientToken, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	t, err := s.pending.Callback(ctx, raw)
	if err != nil {
		s.finishFailure(ctx, err, false)
		return nil, err
	}
	s.pending = nil
	s.current.Store(t)
	s.finish(ClientEvent{Kind: ClientAuthenticated, token: t})
	return copyClientToken(t), nil
}

// Refresh commits the new credential before notifying listeners. An issuer's
// invalid_grant response clears the dead session. Transient errors retain it.
func (s *ClientSession) Refresh(ctx context.Context, scope Scope) (*ClientToken, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	old := s.current.Load()
	if old == nil || old.RefreshToken == "" {
		err := upstreamError("invalid_request", "session has no refresh token", nil)
		s.finishFailure(ctx, err, false)
		return nil, err
	}
	t, err := s.client.RefreshWithScope(ctx, old.RefreshToken, scope)
	if err != nil {
		s.finishFailure(ctx, err, true)
		return nil, err
	}
	s.current.Store(t)
	s.finish(ClientEvent{Kind: ClientTokenRefreshed, token: t})
	return copyClientToken(t), nil
}

func (s *ClientSession) finishFailure(ctx context.Context, err error, refresh bool, prior ...ClientEvent) {
	if e, ok := err.(*Error); refresh && ok && e.IsUpstream() && e.Code() == "invalid_grant" {
		s.current.Store(nil)
		s.finish(append(prior, ClientEvent{Kind: ClientLoggedOut, Reason: "invalid_grant"})...)
		return
	}
	if !errors.Is(err, context.Canceled) && (ctx.Err() == nil || !errors.Is(err, ctx.Err())) {
		prior = append(prior, ClientEvent{Kind: ClientFailed, Err: err})
	}
	s.finish(prior...)
}

// DoResource retries an invalid-token challenge with the session's refresh
// credential. A successful rotation is retained even if the retry fails.
func (s *ClientSession) DoResource(ctx context.Context, req *http.Request, origin string) (*http.Response, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	old := s.current.Load()
	res, next, err := s.client.DoResourceWithRefresh(ctx, req, origin, old)
	var events []ClientEvent
	if next != nil && next != old {
		s.current.Store(next)
		events = append(events, ClientEvent{Kind: ClientTokenRefreshed, token: next})
	}
	if err != nil {
		s.finishFailure(ctx, err, next == old, events...)
	} else {
		s.finish(events...)
	}
	return res, err
}

// Logout clears local credentials and pending login, then revokes the old
// refresh token if present. Local logout survives a revocation failure.
func (s *ClientSession) Logout(ctx context.Context) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	s.pending = nil
	old := s.current.Swap(nil)
	s.finish(ClientEvent{Kind: ClientLoggedOut, Reason: "user"})
	if old != nil && old.RefreshToken != "" {
		return s.client.Revoke(ctx, old.RefreshToken, "refresh_token")
	}
	return nil
}
