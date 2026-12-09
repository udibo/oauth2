package oauth2

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

type staleKeyFixture struct {
	down           atomic.Bool
	hits           atomic.Int32
	known, unknown string
	now, start     time.Time
	reader         JWKSTokenReader
}

func newStaleKeyFixture(t *testing.T, ttl time.Duration) *staleKeyFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &staleKeyFixture{now: time.Unix(1_800_000_000, 0)}
	f.start = f.now
	public := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "known", Algorithm: "RS256", Use: "sig"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if f.down.Load() {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}})
	}))
	t.Cleanup(srv.Close)
	claims := json.RawMessage(`{"iss":"https://issuer.example","sub":"u","iat":1800000000,"exp":1900000000}`)
	if f.known, err = oauthcrypto.SignRS256(key, "jwt", "known", claims); err != nil {
		t.Fatal(err)
	}
	if f.unknown, err = oauthcrypto.SignRS256(key, "jwt", "rotated-in", claims); err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return f.now }
	f.reader = JWKSTokenReader{
		options:           JWKSOptions{Issuer: "https://issuer.example", Algorithms: []string{"RS256"}, JWKSURL: srv.URL, Clock: clock},
		http:              &DirectClient{http: protocolHTTPClient(nil)},
		keys:              NewMemoryDiscoveryCache(clock, ttl, 1),
		requireKeyID:      true,
		refreshUnknownKey: true,
	}
	if payload, err := f.reader.verifyJWT(t.Context(), f.known, "jwt"); err != nil || payload == nil {
		t.Fatalf("initial verification failed: %v", err)
	}
	return f
}

func TestUnknownKidRefetchKeepsKeysNoLongerThanMaxStale(t *testing.T) {
	f := newStaleKeyFixture(t, time.Hour)
	r, start := &f.reader, f.start
	now := &f.now
	down := &f.down
	known, unknown := f.known, f.unknown
	down.Store(true)
	for now.Sub(start) < jwksMaxStale-time.Hour {
		*now = now.Add(59 * time.Minute)
		if _, err := r.verifyJWT(t.Context(), unknown, "jwt"); err != nil {
			t.Fatalf("a failed refetch within the max stale age dropped the keys at %v: %v", now.Sub(start), err)
		}
	}
	if payload, err := r.verifyJWT(t.Context(), known, "jwt"); err != nil || payload == nil {
		t.Fatalf("kept keys refused within the max stale age at %v: %v", now.Sub(start), err)
	}
	*now = start.Add(jwksMaxStale + time.Second)
	if payload, err := r.verifyJWT(t.Context(), known, "jwt"); err == nil || payload != nil {
		t.Fatalf("keys fetched %v ago still verify while the key set is unreachable", now.Sub(start))
	}
	if payload, err := r.verifyJWT(t.Context(), unknown, "jwt"); err == nil || payload != nil {
		t.Fatalf("a failed refetch kept keys %v after their fetch", now.Sub(start))
	}
	down.Store(false)
	if payload, err := r.verifyJWT(t.Context(), known, "jwt"); err != nil || payload == nil {
		t.Fatalf("a successful fetch did not restore verification: %v", err)
	}
}

func TestUnknownKidRefetchStaysThrottledWhileKeysAreKept(t *testing.T) {
	f := newStaleKeyFixture(t, time.Hour)
	f.down.Store(true)
	for f.now.Sub(f.start) < jwksMaxStale-time.Hour {
		f.now = f.now.Add(59 * time.Minute)
		_, _ = f.reader.verifyJWT(t.Context(), f.unknown, "jwt")
	}
	before := f.hits.Load()
	for range 600 {
		f.now = f.now.Add(time.Second)
		_, _ = f.reader.verifyJWT(t.Context(), f.unknown, "jwt")
	}
	if fetches := f.hits.Load() - before; fetches > 21 {
		t.Fatalf("%d key set fetches in ten minutes of unknown-kid tokens, want at most one per 30 seconds", fetches)
	}
}

func TestUnknownKidRefetchDropsKeysPastMaxStaleWithALongCacheLifetime(t *testing.T) {
	f := newStaleKeyFixture(t, 48*time.Hour)
	f.down.Store(true)
	f.now = f.start.Add(jwksMaxStale + time.Hour)
	if payload, err := f.reader.verifyJWT(t.Context(), f.unknown, "jwt"); err == nil || payload != nil {
		t.Fatalf("a failed refetch kept keys %v after their fetch", f.now.Sub(f.start))
	}
	if payload, err := f.reader.verifyJWT(t.Context(), f.known, "jwt"); err == nil || payload != nil {
		t.Fatal("dropped keys still verify while the key set is unreachable")
	}
}

func TestIDTokenKeyCacheLifetimeIsCappedAtMaxStale(t *testing.T) {
	c, err := NewDirectClient(DirectClientOptions{Issuer: "https://issuer.example", ClientID: "c", Clock: time.Now, IDTokenKeys: &IDTokenKeySet{URL: "https://issuer.example/keys", TTL: 48 * time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	if c.idKeys.ttl != jwksMaxStale {
		t.Fatalf("ID token key cache lifetime %v, want %v", c.idKeys.ttl, jwksMaxStale)
	}
}

func TestUnknownKidRefetchKeepsANeverExpiringKeySetPastMaxStale(t *testing.T) {
	f := newStaleKeyFixture(t, DiscoveryNeverExpires)
	f.down.Store(true)
	f.now = f.start.Add(2 * jwksMaxStale)
	if payload, err := f.reader.verifyJWT(t.Context(), f.unknown, "jwt"); err != nil || payload != nil {
		t.Fatalf("a failed refetch of a never-expiring key set returned %v, %v", payload, err)
	}
	if payload, err := f.reader.verifyJWT(t.Context(), f.known, "jwt"); err != nil || payload == nil {
		t.Fatalf("a never-expiring key set stopped verifying after a failed refetch: %v", err)
	}
}
