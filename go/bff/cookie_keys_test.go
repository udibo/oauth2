package bff_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func TestNewCookieKeysRefusesWeakConfiguration(t *testing.T) {
	secret := make([]byte, 32)
	for name, tc := range map[string]struct {
		secrets [][]byte
		context string
		clock   func() time.Time
	}{
		"no secrets":       {nil, "", time.Now},
		"no clock":         {[][]byte{secret}, "", nil},
		"invalid context":  {[][]byte{secret}, "\xff", time.Now},
		"short secret":     {[][]byte{make([]byte, 31)}, "", time.Now},
		"long context":     {[][]byte{secret}, strings.Repeat("c", 1024), time.Now},
		"short old secret": {[][]byte{secret, []byte("old")}, "", time.Now},
	} {
		if _, err := bff.NewCookieKeys(tc.secrets, tc.context, tc.clock); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestSealedSessionsOpenOnlyUnderTheirKeysAndLifetime(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	newer, oldKey := make([]byte, 32), make([]byte, 32)
	newer[0], oldKey[0] = 1, 2
	old, _ := bff.NewCookieKeys([][]byte{oldKey}, "app", clock)
	rotated, _ := bff.NewCookieKeys([][]byte{newer, oldKey}, "app", clock)
	other, _ := bff.NewCookieKeys([][]byte{oldKey}, "other", clock)
	if _, err := old.SealSession(bff.Session{Tokens: bff.TokenBundle{AccessToken: oauth2.MustSecret("a")}}); !errors.Is(err, bff.ErrCookie) {
		t.Error("sealed a session without a token type", err)
	}
	sealed, err := old.SealSession(memorySession("a", now))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := rotated.OpenSession(sealed, time.Hour); err != nil || s.Tokens.AccessToken.Expose() != "access" {
		t.Fatal("rotation lost the old key", err)
	}
	for name, open := range map[string]func() (*bff.Session, error){
		"other context": func() (*bff.Session, error) { return other.OpenSession(sealed, time.Hour) },
		"zero lifetime": func() (*bff.Session, error) { return old.OpenSession(sealed, 0) },
		"empty":         func() (*bff.Session, error) { return old.OpenSession("", time.Hour) },
		"oversized":     func() (*bff.Session, error) { return old.OpenSession(strings.Repeat("a", 4097), time.Hour) },
		"pending cookie": func() (*bff.Session, error) {
			p, _ := old.SealPending(map[string]bff.Pending{})
			return old.OpenSession(p, time.Hour)
		},
	} {
		if _, err := open(); !errors.Is(err, bff.ErrCookie) {
			t.Error(name, err)
		}
	}
	now = now.Add(time.Hour)
	if _, err := old.OpenSession(sealed, time.Hour); !errors.Is(err, bff.ErrCookie) {
		t.Error("expired cookie opened", err)
	}
	now = time.Unix(0, 0)
	if _, err := old.OpenSession(sealed, time.Hour); !errors.Is(err, bff.ErrCookie) {
		t.Error("cookie from the future opened", err)
	}
}

func TestStoredSessionsRefuseThePlaceholder(t *testing.T) {
	stored := memorySession("a", time.Unix(1, 0)).Stored()
	for name, change := range map[string]func(*bff.StoredSession){
		"access token":  func(s *bff.StoredSession) { s.Tokens.AccessToken = oauth2.SecretPlaceholder },
		"ID token":      func(s *bff.StoredSession) { s.Tokens.IDToken = oauth2.SecretPlaceholder },
		"refresh token": func(s *bff.StoredSession) { s.RefreshToken = oauth2.SecretPlaceholder },
	} {
		s := stored
		change(&s)
		if _, err := s.Restore(); err == nil {
			t.Error(name, "restored")
		}
	}
	if s, err := stored.Restore(); err != nil || s.Tokens.AccessToken.Expose() != "access" {
		t.Fatal(err)
	}
}

func TestSealedSessionsKeepAnIDTokenOnlyWhileItFits(t *testing.T) {
	now := time.Unix(1000, 0)
	keys, _ := bff.NewCookieKeys([][]byte{make([]byte, 32)}, "app", func() time.Time { return now })
	seal := func(length int) (string, *bff.Session) {
		s := memorySession("a", now)
		s.Tokens.IDToken = oauth2.MustSecret(strings.Repeat("i", length))
		s.Issuer, s.Subject = "https://issuer.example", "u1"
		sealed, err := keys.SealSession(s)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := keys.OpenSession(sealed, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return sealed, opened
	}
	if _, s := seal(900); s.Tokens.IDToken.Expose() != strings.Repeat("i", 900) {
		t.Error("dropped an ID token that fits")
	}
	sealed, s := seal(4000)
	if !s.Tokens.IDToken.IsEmpty() || len(sealed) >= 1000 || s.Issuer != "https://issuer.example" || s.Subject != "u1" {
		t.Errorf("kept %d chars, id token %q, iss %q, sub %q", len(sealed), s.Tokens.IDToken.Expose(), s.Issuer, s.Subject)
	}
	kept := ""
	for length := 2400; length < 3000; length++ {
		sealed, s := seal(length)
		if s.Tokens.IDToken.IsEmpty() {
			if len(kept) < 3791 || len(kept) > 3800 {
				t.Errorf("largest kept cookie is %d chars", len(kept))
			}
			return
		}
		kept = sealed
	}
	t.Error("never dropped the ID token")
}
