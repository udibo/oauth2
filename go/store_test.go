package oauth2_test

import (
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
	"testing"
	"time"
)

func TestReplay(t *testing.T) {
	contracttest.DPoPReplayStore(t, func(_ *testing.T, clock oauth2.Clock) oauth2.DPoPReplayStore {
		return oauth2.NewMemoryDPoPReplayStore(clock)
	})
}
func TestDiscovery(t *testing.T) {
	contracttest.DiscoveryCache(t, func(clock oauth2.Clock) oauth2.DiscoveryCache {
		return oauth2.NewMemoryDiscoveryCache(clock, time.Hour, 100)
	})
}

func TestAuthorizationCodeStore(t *testing.T) {
	factory := func(t *testing.T) (oauth2.AuthorizationCodeStore, oauth2.GrantSubject, oauth2.Clock) {
		store, sub, now := memoryFixture(t)
		return store, sub, now
	}
	contracttest.AuthorizationCodes(t, factory)
	contracttest.DPoPAuthorizationCodes(t, factory)
}
