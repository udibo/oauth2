package oauth2_test

import (
	"context"
	"encoding/json"
	"github.com/udibo/oauth2/go"
	"testing"
	"time"
)

type cacheFunc func(context.Context, string, oauth2.DiscoveryLoader) (oauth2.DiscoveryEntry, error)

func (f cacheFunc) Resolve(ctx context.Context, id string, load oauth2.DiscoveryLoader) (oauth2.DiscoveryEntry, error) {
	return f(ctx, id, load)
}
func TestDiscoveryEntryLifetime(t *testing.T) {
	now := time.Unix(1, 0)
	clock := func() time.Time { return now }
	count := 0
	cache := cacheFunc(func(context.Context, string, oauth2.DiscoveryLoader) (oauth2.DiscoveryEntry, error) {
		count++
		return oauth2.DiscoveryEntry{Metadata: json.RawMessage(`{"issuer":"https://issuer.example"}`), ExpiresAt: now.Add(time.Minute)}, nil
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: clock, DiscoveryCache: cache})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 1, 2} {
		got, err := c.Discover(t.Context())
		if err != nil || string(got["issuer"]) != `"https://issuer.example"` || count != want {
			t.Fatal(got, count, err)
		}
		got["issuer"][1] = 'x'
		now = now.Add(30 * time.Second)
	}
	forever := oauth2.NewMemoryDiscoveryCache(clock, oauth2.DiscoveryNeverExpires, 1)
	count = 0
	load := func(context.Context) (json.RawMessage, error) { count++; return json.RawMessage(`{}`), nil }
	for pass, want := range []int{1, 1, 2} {
		e, err := forever.Resolve(t.Context(), "issuer", load)
		if err != nil || !e.NeverExpires || count != want {
			t.Fatal(e, count, err)
		}
		now = now.AddDate(1000, 0, 0)
		if pass == 1 {
			forever.Clear()
		}
	}
}
