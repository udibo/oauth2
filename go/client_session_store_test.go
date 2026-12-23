package oauth2_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type faultyCredentials struct {
	seededCredentials
	acquire, replace error
	nilLease         bool
}

func (s *faultyCredentials) Acquire(context.Context, oauth2.ClientCredentialKey) (oauth2.ClientCredentialLease, error) {
	if s.acquire != nil {
		return nil, s.acquire
	}
	if s.nilLease {
		return nil, nil
	}
	return s, nil
}
func (s *faultyCredentials) Replace(ctx context.Context, t *oauth2.ClientToken) error {
	if s.replace != nil {
		return s.replace
	}
	return s.seededCredentials.Replace(ctx, t)
}

func TestClientSessionSurfacesCredentialStoreFailures(t *testing.T) {
	srv := applicationIssuer(t)
	clock := func() time.Time { return time.Unix(1000, 0) }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", Clock: clock, HTTPClient: srv.Client(), AuthorizationEndpoint: srv.URL + "/authorize", TokenEndpoint: srv.URL + "/token", RevocationEndpoint: srv.URL + "/revoke", IDTokenKeys: &oauth2.IDTokenKeySet{URL: srv.URL + "/jwks"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenSession(t.Context(), nil, "x"); err == nil {
		t.Error("session without a store")
	}
	if _, err := c.OpenSession(t.Context(), &faultyCredentials{acquire: errors.New("down")}, "x"); err == nil {
		t.Error("store that cannot lease")
	}
	store := &faultyCredentials{seededCredentials: seededCredentials{token: &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), RefreshToken: oauth2.MustSecret("r"), TokenType: "Bearer"}}}
	s, err := c.OpenSession(t.Context(), store, "browser")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://api.example/x", nil)
	calls := map[string]func(context.Context) error{
		"read": func(ctx context.Context) error { _, err := s.ReadToken(ctx); return err },
		"authorize": func(ctx context.Context) error {
			_, err := s.Authorize(ctx, "https://app.example/cb", oauth2.Scope{}, nil)
			return err
		},
		"callback": func(ctx context.Context) error {
			_, err := s.CallbackResult(ctx, "https://app.example/cb?code=c")
			return err
		},
		"refresh":  func(ctx context.Context) error { _, err := s.Refresh(ctx, oauth2.Scope{}); return err },
		"resource": func(ctx context.Context) error { _, err := s.DoResource(ctx, req, "https://api.example"); return err },
		"logout":   func(ctx context.Context) error { return s.Logout(ctx) },
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, call := range calls {
		if err := call(cancelled); !errors.Is(err, context.Canceled) {
			t.Error("cancelled", name, err)
		}
	}
	store.acquire = errors.New("down")
	for name, call := range calls {
		if err := call(t.Context()); err == nil || err.Error() != "down" {
			t.Error("lease refused", name, err)
		}
	}
	store.acquire, store.nilLease = nil, true
	for name, call := range calls {
		if err := call(t.Context()); err == nil {
			t.Error("empty lease", name)
		}
	}
	store.nilLease, store.load = false, errors.New("unreadable")
	if err := calls["read"](t.Context()); err == nil {
		t.Error("unreadable credentials")
	}
	store.load, store.replace = nil, errors.New("read-only")
	var events []oauth2.ClientEvent
	defer s.Subscribe(func(e oauth2.ClientEvent) { events = append(events, e) })()
	if err := s.Logout(t.Context()); err == nil {
		t.Error("logout that could not clear the store")
	}
	if err := calls["refresh"](t.Context()); err == nil {
		t.Error("refusal that could not clear the store")
	}
	if len(events) == 0 || events[len(events)-1].Kind != oauth2.ClientFailed {
		t.Error("failures were not published", events)
	}
	if store.token == nil {
		t.Fatal("failed writes changed the store")
	}
}
