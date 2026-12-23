package passkey

import (
	"strconv"
	"testing"
	"time"
)

// Expectations are WHATWG URL origin serialisation, as TypeScript checks them.
func TestSerializedTopOriginIPLiterals(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://127.0.0.1":          true,
		"https://[::1]":              true,
		"https://[::ffff:102:304]":   true,
		"https://[::ffff:1.2.3.4]":   false,
		"https://[::FFFF:102:304]":   false,
		"https://[0:0::1]":           false,
		"https://[fe80::1%25eth0]":   false,
		"https://[2001:db8::1]:8443": true,
		"https://[2001:db8::1]:443":  false,
		"http://127.0.0.1:80":        false,
		"https://app.example.net.":   true,
	} {
		if got := serializedTopOrigin(raw); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}

func TestUserHandleRefusesCaseAliases(t *testing.T) {
	for _, raw := range []string{
		`{"response":{"userHandle":"dQ"},"Response":{"userHandle":"dg"}}`,
		`{"response":{"userHandle":"dQ","UserHandle":"dg"}}`,
	} {
		if _, err := readUserHandle([]byte(raw)); err != ErrInvalid {
			t.Error(raw, err)
		}
	}
}

func TestMemoryChallengeStorePrunesExpiredCeremoniesAtCapacity(t *testing.T) {
	now := time.Unix(1000, 0)
	s, err := NewMemoryStore(func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for i := range memoryChallengeCap {
		if err := s.Put(ctx, strconv.Itoa(i), Challenge{Value: "c", ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(ctx, "full", Challenge{Value: "c", ExpiresAt: now.Add(time.Minute)}); err == nil {
		t.Fatal("stored past capacity")
	}
	now = now.Add(2 * time.Minute)
	if err := s.Put(ctx, "after", Challenge{Value: "c", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal("expired ceremonies not pruned", err)
	}
	if err := s.Put(ctx, "after", Challenge{Value: "c", ExpiresAt: now.Add(time.Minute)}); err == nil {
		t.Error("duplicate ceremony ID")
	}
	if err := s.Put(ctx, "", Challenge{Value: "c"}); err == nil {
		t.Error("empty ceremony ID")
	}
	if _, err := NewMemoryStore(nil); err == nil {
		t.Error("nil clock")
	}
	if _, err := s.Add(ctx, Credential{ID: "id", UserID: "u", RPID: "rp", PublicKey: []byte{1}}, 0); err == nil {
		t.Error("zero passkey limit")
	}
}
