package identity

import (
	"context"
	"errors"
	"testing"
)

// TraceMixedWork records derivations for the external service tests.
func TraceMixedWork(h *MixedPasswordHasher, record func(string, int)) {
	pb, argon := h.pbKey, h.argonKey
	h.pbKey = func(ctx context.Context, pw, salt string, n int) ([]byte, error) {
		record("pb", n)
		return pb(ctx, pw, salt, n)
	}
	h.argonKey = func(ctx context.Context, pw string, salt []byte, m uint32) ([]byte, error) {
		record("argon", int(m))
		return argon(ctx, pw, salt, m)
	}
}

func TestMixedWorkFailsClosedOnProviderError(t *testing.T) {
	for _, failAt := range []int{1, 2, 3, 4, 5} {
		h, err := NewMixedPasswordHasher(MixedPasswordOptions{})
		if err != nil {
			t.Fatal(err)
		}
		offline := errors.New("provider offline")
		calls := 0
		key := func() ([]byte, error) {
			calls++
			if calls == failAt {
				return nil, offline
			}
			return make([]byte, 32), nil
		}
		h.pbKey = func(context.Context, string, string, int) ([]byte, error) { return key() }
		h.argonKey = func(context.Context, string, []byte, uint32) ([]byte, error) { return key() }
		c, err := h.Hash(t.Context(), "example")
		if !errors.Is(err, offline) || c.Hash != "" || calls != failAt {
			t.Fatalf("returned partial result at derivation %d", failAt)
		}
	}
}
