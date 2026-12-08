package oauth2_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
)

func TestAuthRequests(t *testing.T) {
	contracttest.AuthRequests(t, func(t *testing.T, now oauth2.Clock) oauth2.AuthRequestStorage {
		s, err := oauth2.NewMemoryAuthRequestStorage(now, 20)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestAuthRequestIsolationAndExpiry(t *testing.T) {
	at := time.UnixMilli(12345)
	s, err := oauth2.NewMemoryAuthRequestStorage(func() time.Time { return at }, 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	row := oauth2.AuthRequestRecord{MaxAge: oauth2.MaxAgeSeconds(5), RequireIssuer: new(true), CreatedAt: at.UnixMilli()}
	if err = s.Set(ctx, "a", row); err != nil {
		t.Fatal(err)
	}
	row.MaxAge = oauth2.MaxAgeSeconds(1)
	*row.RequireIssuer = false
	got, err := s.Get(ctx, "a")
	if err != nil || got == nil || got.MaxAge != oauth2.MaxAgeSeconds(5) || !*got.RequireIssuer {
		t.Fatal("write aliases caller")
	}
	got.MaxAge = oauth2.MaxAgeSeconds(2)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.Take(cancelled, "a"); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
	got, err = s.Get(ctx, "a")
	if err != nil || got == nil || got.MaxAge != oauth2.MaxAgeSeconds(5) {
		t.Fatal("cancelled take or caller mutation changed record")
	}
	at = at.Add(10 * time.Minute)
	if got, err = s.Take(ctx, "a"); err != nil || got != nil {
		t.Fatal("accepted request at expiry")
	}
	row.CreatedAt = at.UnixMilli()
	if err = s.Set(ctx, "b", row); err != nil {
		t.Fatal(err)
	}
	if err = s.Set(ctx, "c", row); err != nil {
		t.Fatal("a full store refused a sign-in", err)
	}
	if got, err = s.Get(ctx, "b"); err != nil || got != nil {
		t.Fatal("kept the oldest record beyond capacity")
	}
}
