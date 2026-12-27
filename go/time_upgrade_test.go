package oauth2_test

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/identity/external"
)

func TestStoredTimesKeepEpochDistinctFromAbsent(t *testing.T) {
	epoch := time.UnixMilli(0)
	for _, ms := range []*int64{nil, new(int64(0)), new(int64(123456789))} {
		pending, err := (oauth2.StoredAuthRequestRecord{CodeVerifier: "test", ExpiresAt: ms}).Restore()
		if err != nil || !pending.CreatedAt.Equal(epoch) {
			t.Fatal("pending creation time", err)
		}
		session, err := (bff.StoredSession{Tokens: bff.StoredTokenBundle{AccessToken: "test", AccessTokenExpiresAt: ms}}).Restore()
		if err != nil || !session.CreatedAt.Equal(epoch) || !session.UpdatedAt.Equal(epoch) {
			t.Fatal("session creation time", err)
		}
		for _, got := range []*int64{pending.Stored().ExpiresAt, session.Stored().Tokens.AccessTokenExpiresAt} {
			if (got == nil) != (ms == nil) || got != nil && *got != *ms {
				t.Fatal("expiry changed during round trip")
			}
		}
	}
	transient, err := (external.StoredTransient{CodeVerifier: "test", CreatedAt: 1}).Restore()
	if err != nil || transient.Stored().CreatedAt != 1 || !transient.CreatedAt.Equal(epoch.Add(time.Millisecond)) {
		t.Fatal("external creation time", err)
	}
}

func TestPendingExpiryDoesNotGainSubmillisecondTime(t *testing.T) {
	now := time.UnixMilli(1000)
	for _, explicit := range []bool{false, true} {
		deadline := now.Add(900 * time.Microsecond)
		row := oauth2.AuthRequestRecord{CreatedAt: deadline.Add(-10 * time.Minute), CodeVerifier: oauth2.MustSecret("test")}
		if explicit {
			row.ExpiresAt = &deadline
		}
		stored, err := row.Stored().Restore()
		if err != nil || !row.Expiry().Equal(stored.Expiry()) {
			t.Fatal("expiry changed", err)
		}
		s, err := oauth2.NewMemoryAuthRequestStorage(func() time.Time { return now }, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Set(t.Context(), "pending", row); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Take(t.Context(), "pending"); err != nil || got != nil {
			t.Fatal("expired request was available", err)
		}
	}
}
