package oauth2_test

import (
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDPoPProofRefusesANonCanonicalSpellingOfAValidProof(t *testing.T) {
	key, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	const target = "https://api.example/items"
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for name, respell := range map[string]func(string) string{
		"trailing bits": func(p string) string {
			return p[:len(p)-1] + string(alphabet[strings.IndexByte(alphabet, p[len(p)-1])|1])
		},
		"padding": func(p string) string { return p + "==" },
	} {
		t.Run(name, func(t *testing.T) {
			proof, err := key.Proof(clock, "GET", target, "token", "")
			if err != nil {
				t.Fatal(err)
			}
			verifier := oauth2.DPoPVerifier{Clock: clock, Replay: oauth2.NewMemoryDPoPReplayStore(clock)}
			respelled := respell(proof)
			if respelled == proof {
				t.Fatal("respelling did not change the proof")
			}
			if _, err := verifier.Verify(t.Context(), respelled, "GET", target, "token", ""); err == nil {
				t.Fatal("accepted a respelled proof")
			}
			if _, err := verifier.Verify(t.Context(), proof, "GET", target, "token", ""); err != nil {
				t.Fatal("refused the canonical proof", err)
			}
		})
	}
}
