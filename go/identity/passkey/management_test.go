package passkey_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/identity/passkey"
)

type limitFixture struct {
	key    string
	deny   bool
	resets int
}

func (l *limitFixture) Check(_ context.Context, key string) (identity.RateLimitResult, error) {
	l.key = key
	if l.deny {
		return identity.RateLimitResult{}, errors.New("limiter unavailable")
	}
	return identity.RateLimitResult{Allowed: true}, nil
}
func (l *limitFixture) Reset(context.Context, string) error {
	l.resets++
	return errors.New("reset unavailable")
}
func TestAssertionPolicyAndManagement(t *testing.T) {
	a := setup(t)
	ctx := t.Context()
	l := new(limitFixture)
	var events []passkey.Event
	o := passkey.Options{RPID: rp, Name: "Example", Origins: []string{origin}, Store: a.store, Challenges: a.store, Clock: func() time.Time { return *a.now }, Limiter: l, OnEvent: func(_ context.Context, e passkey.Event) { events = append(events, e) }}
	var err error
	a.s, err = passkey.New(o)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := a.register(t, map[string]any{})
	if err != nil || events[len(events)-1].Type != "passkey.registered" {
		t.Fatal(err, events)
	}
	c, err := a.s.BeginAuthentication(ctx, "browser", "alice")
	if err != nil {
		t.Fatal(err)
	}
	reply := a.assertion(t, c, 0x09, 1, origin, true)
	l.deny = true
	_, err = a.s.FinishAuthenticationWithKey(ctx, c.ID, "browser", "alice", reply, "unused")
	var limited *identity.AccountError
	if !errors.As(err, &limited) || limited.Code != "rate_limited" || l.key != "passkey:verify:alice" || events[len(events)-1].Type != "passkey.verify.rate_limited" {
		t.Fatal("limiter failure", err, l.key)
	}
	l.deny = false
	if _, err = a.s.FinishAuthentication(ctx, c.ID, "browser", "alice", reply); !errors.Is(err, passkey.ErrExpired) || events[len(events)-1].Reason != "expired_challenge" {
		t.Fatal("limited challenge remained usable", err)
	}
	o.LogOnly = true
	a.s, err = passkey.New(o)
	if err != nil {
		t.Fatal(err)
	}
	c, err = a.s.BeginAuthentication(ctx, "browser", "")
	if err != nil {
		t.Fatal(err)
	}
	l.deny = true
	v, err := a.s.FinishAuthenticationWithKey(ctx, c.ID, "browser", "", a.assertion(t, c, 0x09, 2, origin, true), "network")
	if err != nil || v.UserID != "alice" || l.resets != 1 || l.key != "passkey:verify:anonymous:network" || events[len(events)-2].Type != "passkey.verify.rate_limited" || events[len(events)-1].Type != "passkey.verify.succeeded" {
		t.Fatal("log-only assertion", err)
	}
	before := len(events)
	if ok, err := a.s.Rename(ctx, "other", reg.CredentialID, "private"); err != nil || ok || len(events) != before {
		t.Fatal("renamed another user's passkey")
	}
	if ok, err := a.s.Rename(ctx, "alice", reg.CredentialID, "  "); err != nil || !ok {
		t.Fatal(err)
	}
	cs, err := a.s.List(ctx, "alice", rp)
	if err != nil || len(cs) != 1 || cs[0].Name != "Passkey" {
		t.Fatal("credential list", err)
	}
	if ok, err := a.s.Remove(ctx, "alice", reg.CredentialID); err != nil || !ok || events[len(events)-1].Type != "passkey.removed" {
		t.Fatal("removal", err)
	}
}
