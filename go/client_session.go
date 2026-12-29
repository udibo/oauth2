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
	// ClientAuthenticated reports a completed sign-in.
	ClientAuthenticated ClientEventKind = "authenticated"
	// ClientTokenRefreshed reports a refreshed token.
	ClientTokenRefreshed ClientEventKind = "token_refreshed"
	// ClientLoggedOut reports that the session ended.
	ClientLoggedOut ClientEventKind = "logged_out"
	// ClientFailed reports a failed refresh or sign-in.
	ClientFailed ClientEventKind = "error"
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
		t.RefreshToken = Secret{}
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
	store   ClientCredentialStore
	key     ClientCredentialKey
	lease   ClientCredentialLease
	gate    chan struct{}
	pending *AuthorizationRequest
	current atomic.Pointer[ClientToken]

	events ClientEvents
}

// ClientEvents delivers committed client events to ordered subscribers.
// Its zero value is ready to use. Listeners may unsubscribe or reenter.
type ClientEvents struct {
	mu         sync.Mutex
	listeners  []*clientListener
	queue      []clientDelivery
	delivering bool
}

// NewSession returns a session that holds one user's tokens for this client.
func (c *DirectClient) NewSession() *ClientSession {
	return &ClientSession{client: c, gate: make(chan struct{}, 1)}
}

// Token returns the last bundle observed by this instance. ReadToken reloads shared state.
func (s *ClientSession) Token() *ClientToken { return copyClientToken(s.current.Load()) }

// Subscribe returns an idempotent stop function. Delivery uses subscription
// order and a snapshot taken at commit. A listener may stop itself or call
// session methods. An event already queued may still reach a stopped listener.
func (s *ClientSession) Subscribe(receive func(ClientEvent)) (stop func()) {
	return s.events.Subscribe(receive)
}

// Subscribe adds a listener and returns a function that removes it. See
// ClientSession.Subscribe for delivery order.
func (s *ClientEvents) Subscribe(receive func(ClientEvent)) func() {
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
		if s.store != nil {
			lease, err := s.store.Acquire(ctx, s.key)
			if err != nil {
				<-s.gate
				return err
			}
			if lease == nil {
				<-s.gate
				return errors.New("store returned an empty credential lease")
			}
			t, err := lease.Load(ctx)
			if err != nil {
				lease.Release()
				<-s.gate
				return err
			}
			s.lease = lease
			s.current.Store(copyClientToken(t))
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Queue the committed events before allowing the next operation in. Only one
// caller drains the queue, outside both locks, even for reentrant listeners.
func (s *ClientSession) finish(events ...ClientEvent) {
	drain := s.events.enqueue(events...)
	if s.lease != nil {
		s.lease.Release()
		s.lease = nil
	}
	<-s.gate
	if drain {
		s.events.drain()
	}
}

// Publish notifies listeners without holding an application lock.
func (s *ClientEvents) Publish(event ClientEvent) {
	if s.enqueue(event) {
		s.drain()
	}
}
func (s *ClientEvents) enqueue(events ...ClientEvent) bool {
	s.mu.Lock()
	for _, e := range events {
		if len(s.listeners) > 0 {
			e.token = copyClientToken(e.token)
			s.queue = append(s.queue, clientDelivery{e, slices.Clone(s.listeners)})
		}
	}
	drain := !s.delivering && len(s.queue) > 0
	if drain {
		s.delivering = true
	}
	s.mu.Unlock()
	return drain
}
func (s *ClientEvents) drain() {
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
	return s.authorize(ctx, LoginOptions{RedirectURI: redirect, Scope: scope, Extra: extra}, "")
}
func (s *ClientSession) authorize(ctx context.Context, o LoginOptions, returnTo string) (string, error) {
	if err := s.lock(ctx); err != nil {
		return "", err
	}
	request, err := s.client.AuthorizeWithOptions(ctx, o)
	if err != nil {
		s.finishFailure(ctx, err, false)
		return "", err
	}
	request.pending.returnTo = returnTo
	s.pending = request
	s.finish()
	return request.URL, nil
}

// Callback exchanges only this session's pending authorization.
func (s *ClientSession) Callback(ctx context.Context, raw string) (*ClientToken, error) {
	return tokenOnly(s.CallbackResult(ctx, raw))
}

// CallbackResult commits the session and returns its original application
// continuation together with the validated token response.
func (s *ClientSession) CallbackResult(ctx context.Context, raw string) (*ClientExchange, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	result, err := s.pending.CallbackResult(ctx, raw)
	if err != nil {
		return nil, s.finishFailure(ctx, err, false)
	}
	s.pending = nil
	if err := s.commitIssued(ctx, result.Token); err != nil {
		return nil, s.finishFailure(ctx, err, false)
	}
	s.finish(ClientEvent{Kind: ClientAuthenticated, token: result.Token})
	result.Token = copyClientToken(result.Token)
	return result, nil
}

// Refresh commits the new credential before notifying listeners. An issuer's
// invalid_grant response clears the dead session. A shared store spends the
// refresh credential before sending it. After an ambiguous failure its access
// token remains available until expiry and a new login can replace it.
func (s *ClientSession) Refresh(ctx context.Context, scope Scope) (*ClientToken, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	old := s.current.Load()
	if old == nil || old.RefreshToken.IsEmpty() {
		err := upstreamError("invalid_request", "session has no refresh token", nil)
		s.finishFailure(ctx, err, false)
		return nil, err
	}
	t, err := s.refreshToken(ctx, old, scope)
	if err != nil {
		return nil, s.finishFailure(ctx, err, true)
	}
	if err := s.commitIssued(ctx, t); err != nil {
		return nil, s.finishFailure(ctx, err, false)
	}
	s.finish(ClientEvent{Kind: ClientTokenRefreshed, token: t})
	return copyClientToken(t), nil
}

func (s *ClientSession) finishFailure(ctx context.Context, err error, refresh bool, prior ...ClientEvent) error {
	if e, ok := err.(*Error); refresh && ok && e.IsUpstream() && e.Code() == "invalid_grant" {
		if clearErr := s.commitIssued(ctx, nil); clearErr != nil {
			err = errors.Join(err, clearErr)
			s.finish(append(prior, ClientEvent{Kind: ClientFailed, Err: err})...)
			return err
		}
		s.finish(append(prior, ClientEvent{Kind: ClientLoggedOut, Reason: "invalid_grant"})...)
		return err
	}
	if !errors.Is(err, context.Canceled) && (ctx.Err() == nil || !errors.Is(err, ctx.Err())) {
		prior = append(prior, ClientEvent{Kind: ClientFailed, Err: err})
	}
	s.finish(prior...)
	return err
}

// DoResource retries an invalid-token challenge with the session's refresh
// credential. A successful rotation is retained even if the retry fails.
func (s *ClientSession) DoResource(ctx context.Context, req *http.Request, origin string) (*http.Response, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	old := s.current.Load()
	res, next, err := s.client.DoResourceWithRefreshFunc(ctx, req, origin, old, func(ctx context.Context, _ string) (*ClientToken, error) { return s.refreshToken(ctx, old, Scope{}) })
	var events []ClientEvent
	if next != nil && next != old {
		if persistErr := s.commitIssued(ctx, next); persistErr != nil {
			if res != nil {
				res.Body.Close()
			}
			return nil, s.finishFailure(ctx, errors.Join(err, persistErr), false)
		}
		events = append(events, ClientEvent{Kind: ClientTokenRefreshed, token: next})
	}
	if err != nil {
		err = s.finishFailure(ctx, err, next == old, events...)
	} else {
		s.finish(events...)
	}
	return res, err
}

// Logout clears local credentials and pending login, then revokes the old
// refresh token if present. Local logout survives a revocation failure.
func (s *ClientSession) Logout(ctx context.Context) error {
	_, err := s.end(ctx)
	return err
}
func (s *ClientSession) end(ctx context.Context) (*ClientToken, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	s.pending = nil
	old := s.current.Load()
	if err := s.replace(ctx, nil); err != nil {
		return nil, s.finishFailure(ctx, err, false)
	}
	s.finish(ClientEvent{Kind: ClientLoggedOut, Reason: "user"})
	if old != nil && !old.RefreshToken.IsEmpty() {
		return old, s.client.revoke(ctx, old.RefreshToken.Expose(), "refresh_token", true)
	}
	return old, nil
}
