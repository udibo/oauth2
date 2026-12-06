package contracttest

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/udibo/oauth2/go"
)

// DiscoveryCache checks the coalescing in-memory cache profile. The factory
// must use the supplied clock, a positive TTL and capacity of at least one.
func DiscoveryCache(t *testing.T, fresh func(oauth2.Clock) oauth2.DiscoveryCache) {
	t.Run("[contract:discovery-cache/loads-not-coalesced-overlapping-callers]", func(t *testing.T) { t.Skip("this fixture requires coalesced loads") })
	t.Helper()
	document := json.RawMessage(`{"issuer":"https://example.test"}`)
	bad := errors.New("issuer unavailable")
	const issuer = "https://example.test"
	for _, tc := range []struct {
		name                  string
		fail, cancel, overlap bool
	}{
		{"[contract:discovery-cache/serves-fresh-entry-without-loading]", false, false, false},
		{"[contract:discovery-cache/does-not-keep-failed-load]", true, false, false},
		{"[contract:discovery-cache/gives-overlapping-caller-loads-metadata]", false, false, true},
		{"[contract:discovery-cache/gives-overlapping-caller-failed-loads]", true, false, true},
		{"[contract:discovery-cache/cancelling-follower-preserves-load]", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := fresh(time.Now)
				var loads atomic.Int32
				gate := make(chan struct{})
				load := func(ctx context.Context) (json.RawMessage, error) {
					first := loads.Add(1) == 1
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-gate:
					}
					if first && tc.fail {
						return nil, bad
					}
					return document, nil
				}
				type outcome struct {
					e   oauth2.DiscoveryEntry
					err error
				}
				call := func(ctx context.Context, key string) <-chan outcome {
					ch := make(chan outcome, 1)
					go func() { e, err := c.Resolve(ctx, key, load); ch <- outcome{e, err} }()
					return ch
				}
				check := func(r outcome, want error) {
					t.Helper()
					if !errors.Is(r.err, want) || (want == nil && string(r.e.Metadata) != string(document)) {
						t.Fatalf("Resolve = %s, %v; want error %v", r.e.Metadata, r.err, want)
					}
				}
				first := call(t.Context(), issuer)
				synctest.Wait()
				var second <-chan outcome
				if tc.overlap {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					second = call(ctx, issuer+"/")
					synctest.Wait()
					if tc.cancel {
						cancel()
						check(<-second, context.Canceled)
					}
				}
				close(gate)
				var want error
				if tc.fail {
					want = bad
				}
				check(<-first, want)
				if second != nil && !tc.cancel {
					check(<-second, want)
				}
				if loads.Load() != 1 {
					t.Fatalf("overlapping calls loaded %d times", loads.Load())
				}
				check(<-call(t.Context(), issuer), nil)
				wantLoads := int32(1)
				if tc.fail {
					wantLoads++
				}
				if loads.Load() != wantLoads {
					t.Fatalf("loaded %d times, want %d", loads.Load(), wantLoads)
				}
			})
		})
	}
}
