package identity

import "context"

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
