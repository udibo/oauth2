package oauth2_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDPoPProofBoundary(t *testing.T) {
	key, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	target := "https://api.example/items"
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	verifier := oauth2.DPoPVerifier{Clock: clock, Replay: oauth2.NewMemoryDPoPReplayStore(clock)}
	for _, tc := range []struct {
		name, method, url, token, thumb string
		offset                          time.Duration
	}{
		{"wrong method", "POST", target, "token", key.Thumbprint(), 0}, {"wrong path", "GET", target + "/other", "token", key.Thumbprint(), 0},
		{"wrong origin", "GET", "https://example.com/items", "token", key.Thumbprint(), 0}, {"missing ath", "GET", target, "", key.Thumbprint(), 0},
		{"wrong ath", "GET", target, "other", key.Thumbprint(), 0}, {"wrong key", "GET", target, "token", other.Thumbprint(), 0},
		{"stale", "GET", target, "token", key.Thumbprint(), -61 * time.Second}, {"future", "GET", target, "token", key.Thumbprint(), 6 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof, err := key.Proof(func() time.Time { return now.Add(tc.offset) }, tc.method, tc.url, tc.token, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = verifier.Verify(t.Context(), proof, "GET", target, "token", tc.thumb); err == nil {
				t.Fatal("accepted invalid proof")
			}
		})
	}
	proof, err := key.Proof(clock, "GET", target+"?filter=a", "token", "")
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := verifier.Verify(t.Context(), proof, "GET", target+"?filter=b", "token", key.Thumbprint()); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d replay winners", wins.Load())
	}
	for _, field := range []string{"crit", "b64", "alg", "typ", "jwk"} {
		parts := strings.Split(proof, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
		var hdr map[string]any
		_ = json.Unmarshal(raw, &hdr)
		if field == "jwk" {
			hdr["jwk"].(map[string]any)["d"] = "private"
		} else {
			hdr[field] = false
		}
		raw, _ = json.Marshal(hdr)
		parts[0] = base64.RawURLEncoding.EncodeToString(raw)
		if _, err = verifier.Verify(t.Context(), strings.Join(parts, "."), "GET", target, "token", key.Thumbprint()); err == nil {
			t.Errorf("accepted invalid header %s", field)
		}
	}
	out := oauth2.DPoPVerifier{Clock: clock, Replay: offlineReplay{}}
	if _, err = out.Verify(t.Context(), proof, "GET", target, "token", key.Thumbprint()); !errors.Is(err, errOffline) {
		t.Fatalf("lost replay store failure: %v", err)
	}
}

type offlineReplay struct{}

var errOffline = errors.New("offline")

func (offlineReplay) Spend(context.Context, string, time.Time) (bool, error) {
	return false, errOffline
}
