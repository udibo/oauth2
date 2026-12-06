package serverharness

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

type fault struct {
	Error   string
	Status  int
	Headers map[string]string
	Plain   bool
	After   uint64
	Times   *uint64
	calls   atomic.Uint64
}

func (f *fault) strike() error {
	if f == nil {
		return nil
	}
	call := f.calls.Add(1) - 1
	if call < f.After || (f.Times != nil && call-f.After >= *f.Times) {
		return nil
	}
	if f.Plain {
		return errors.New("harness service failure")
	}
	h := make(http.Header)
	for name, value := range f.Headers {
		h.Set(name, value)
	}
	result, err := oauth2.NewError(oauth2.ErrorOptions{Code: f.Error, Status: f.Status, Headers: h})
	if err != nil {
		return err
	}
	return result
}

func validateFaults(faults map[string]*fault) error {
	for point, f := range faults {
		switch point {
		case "client_lookup", "token_lookup", "can_introspect", "introspection_claims", "token_policy", "user_claims":
		default:
			return fmt.Errorf("unknown fault point %q", point)
		}
		if f == nil || f.Plain == (f.Error != "") {
			return fmt.Errorf("invalid fault at %q", point)
		}
	}
	return nil
}

type harnessClients struct {
	*oauthtest.Directory
	lookup *fault
}

func (c harnessClients) LookupClient(ctx context.Context, id string) (*oauth2.RegisteredClient, error) {
	if err := c.lookup.strike(); err != nil {
		return nil, err
	}
	return c.Directory.LookupClient(ctx, id)
}

type harnessTokens struct {
	*oauth2.MemoryTokenStore
	lookup    *fault
	dropActor string
}

func (s harnessTokens) GetToken(ctx context.Context, id string) (*oauth2.Token, error) {
	if err := s.lookup.strike(); err != nil {
		return nil, err
	}
	t, err := s.MemoryTokenStore.GetToken(ctx, id)
	if t != nil && s.dropActor == "token" {
		t.Actor = nil
	}
	return t, err
}
func (s harnessTokens) GetRefreshToken(ctx context.Context, id string) (*oauth2.Token, error) {
	if err := s.lookup.strike(); err != nil {
		return nil, err
	}
	return s.MemoryTokenStore.GetRefreshToken(ctx, id)
}
func (s harnessTokens) GetRevokedRefreshToken(ctx context.Context, id string) (*oauth2.Token, error) {
	if err := s.lookup.strike(); err != nil {
		return nil, err
	}
	return s.MemoryTokenStore.GetRevokedRefreshToken(ctx, id)
}
func (s harnessTokens) GetAuthorizationCode(ctx context.Context, id string) (*oauth2.AuthorizationCode, error) {
	c, err := s.MemoryTokenStore.GetAuthorizationCode(ctx, id)
	if c != nil && s.dropActor == "code" {
		c.Actor = nil
	}
	return c, err
}

type harnessPolicy struct {
	*oauth2.DefaultTokenPolicy
	failure *fault
}

func (p harnessPolicy) AcceptedScope(ctx context.Context, sub oauth2.GrantSubject) (oauth2.ScopeDecision, error) {
	if err := p.failure.strike(); err != nil {
		return oauth2.ScopeDecision{}, err
	}
	return p.DefaultTokenPolicy.AcceptedScope(ctx, sub)
}
