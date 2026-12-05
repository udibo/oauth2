//go:build interop

package interop_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go/oauthcrypto"
)

// Check randomized encryption in both directions with the reference functions.
func TestSealAgainstTypeScript(t *testing.T) {
	b, err := os.ReadFile("../../conformance/vectors/seal.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Secret, Info string }
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	key, err := oauthcrypto.DeriveSealKey([]byte(v.Secret), v.Info)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "seal.mjs")
	cmd.Stdin = strings.NewReader(key.Seal([]byte("from Go 🔐")))
	cmd.Stderr = os.Stderr
	reply, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got, err := key.Open(string(reply))
	if err != nil || string(got) != "from TypeScript 🔐" {
		t.Fatalf("TypeScript sealed value did not open correctly: %v", err)
	}
}
