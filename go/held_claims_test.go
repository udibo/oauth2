package oauth2_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
)

// ClientID is read inside the store while snapshotting the candidate's
// application model. Pausing it leaves the store's own reservation in place.
type heldClient struct {
	oauth2.Client
	barrier *insertGate
}

func (c heldClient) ClientID() string {
	c.barrier.once.Do(func() { close(c.barrier.reached); <-c.barrier.release })
	return c.Client.ClientID()
}

type insertGate struct {
	once             sync.Once
	reached, release chan struct{}
	fail             bool
}
type heldInsertStore struct {
	*oauth2.MemoryTokenStore
	next atomic.Pointer[insertGate]
}

func (s *heldInsertStore) hold(fail bool) (<-chan struct{}, func()) {
	g := &insertGate{reached: make(chan struct{}), release: make(chan struct{}), fail: fail}
	s.next.Store(g)
	return g.reached, func() { close(g.release) }
}
func (s *heldInsertStore) candidate(ctx context.Context, v oauth2.Token, code string) (oauth2.Token, error) {
	g := s.next.Swap(nil)
	if g == nil {
		return v, nil
	}
	if g.fail {
		// Seed a different credential with a conflicting code/verifier binding.
		// The real insert constraint then fails after the holder is released.
		if code == "" {
			code = "pre-existing-code"
		}
		seed := oauth2.Token{AccessTokenRequest: v.AccessTokenRequest, Code: oauth2.MustSecret(code), AccessToken: oauth2.MustSecret("pre-existing"), CodeVerifierHash: v.CodeVerifierHash}
		if err := s.Save(ctx, seed); err != nil {
			return v, err
		}
		v.Code = oauth2.MustSecret(code)
		v.CodeVerifierHash = "conflicting-verifier"
	}
	v.Client = heldClient{v.Client, g}
	return v, nil
}
func (s *heldInsertStore) ExchangeCode(ctx context.Context, key string, c oauth2.AuthorizationCode, v oauth2.Token) (oauth2.CodeExchange, error) {
	v, err := s.candidate(ctx, v, key)
	if err != nil {
		return oauth2.CodeExchange{}, err
	}
	return s.MemoryTokenStore.ExchangeCode(ctx, key, c, v)
}
func (s *heldInsertStore) ExchangeDeviceCode(ctx context.Context, key string, d oauth2.DeviceAuthorization, v oauth2.Token) (oauth2.CodeExchange, error) {
	v, err := s.candidate(ctx, v, v.Code.Expose())
	if err != nil {
		return oauth2.CodeExchange{}, err
	}
	return s.MemoryTokenStore.ExchangeDeviceCode(ctx, key, d, v)
}
func (s *heldInsertStore) Rotate(ctx context.Context, parent string, v oauth2.Token) (bool, error) {
	v, err := s.candidate(ctx, v, v.Code.Expose())
	if err != nil {
		return false, err
	}
	return s.MemoryTokenStore.Rotate(ctx, parent, v)
}
func TestHeldStoreClaims(t *testing.T) {
	contracttest.HeldClaims(t, func(t *testing.T) contracttest.HeldClaimFixture {
		s, sub, clock := memoryFixture(t)
		held := &heldInsertStore{MemoryTokenStore: s}
		return contracttest.HeldClaimFixture{Store: held, Subject: sub, Clock: clock, HoldNextInsert: held.hold}
	})
}

// An identical byte string in the two grant namespaces is not the same claim.
func TestHeldCodeAllowsIndependentExchanges(t *testing.T) {
	mem, sub, clock := memoryFixture(t)
	s := &heldInsertStore{MemoryTokenStore: mem}
	ctx := t.Context()
	code := oauth2.AuthorizationCode{Code: oauth2.MustSecret("shared"), GrantSubject: sub, ExpiresAt: clock().Add(time.Minute)}
	other := code
	other.Code = oauth2.MustSecret("other")
	for _, c := range []oauth2.AuthorizationCode{code, other} {
		if err := s.SaveAuthorizationCode(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	device := oauth2.DeviceAuthorization{DeviceCode: code.Code, UserCode: oauth2.MustSecret("user-code"), Authorized: true, GrantSubject: sub, ExpiresAt: code.ExpiresAt}
	if err := s.SaveDeviceAuthorization(ctx, device); err != nil {
		t.Fatal(err)
	}
	token := func(access string) oauth2.Token {
		return oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret(access)}
	}
	reached, release := s.hold(false)
	release = sync.OnceFunc(release)
	defer release()
	first := make(chan error, 1)
	exchanged := func(out oauth2.CodeExchange, err error) error {
		if err == nil && out.Kind != oauth2.Exchanged {
			return fmt.Errorf("unexpected outcome %v", out.Kind)
		}
		return err
	}
	go func() { first <- exchanged(s.ExchangeCode(ctx, code.Code.Expose(), code, token("first"))) }()
	select {
	case <-reached:
	case err := <-first:
		t.Fatalf("barrier missed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("barrier timed out")
	}
	others := make(chan error, 1)
	go func() {
		if err := exchanged(s.ExchangeCode(ctx, other.Code.Expose(), other, token("other"))); err != nil {
			others <- err
			return
		}
		others <- exchanged(s.ExchangeDeviceCode(ctx, device.DeviceCode.Expose(), device, token("device")))
	}()
	select {
	case err := <-others:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held claim blocked unrelated credentials")
	}
	release()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}
