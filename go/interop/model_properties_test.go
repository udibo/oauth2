//go:build interop

package interop_test

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"os/exec"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

// Run a reproducible generated corpus through both implementations, comparing
// only public wire semantics. Credentials here are synthetic test inputs.
func TestModelPropertiesAcrossLanguages(t *testing.T) {
	rng := rand.New(rand.NewPCG(1234, 5678))
	inputs := [][2]string{{"", ""}, {"read write read", ":"}, {strings.Repeat("a", 43), "+"}, {strings.Repeat("_", 128), "😀"}, {"a:b", "c d"}, {"x%20", "~*"}}
	symbols := []rune("abXYZ9+-._~ '*!/?=&%:|ä😀\t")
	for range 250 {
		var row [2]string
		for i := range row {
			var b strings.Builder
			for range rng.IntN(132) {
				b.WriteRune(symbols[rng.IntN(len(symbols))])
			}
			row[i] = b.String()
		}
		inputs = append(inputs, row)
	}
	raw, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "model-properties.mjs")
	cmd.Stdin = bytes.NewReader(raw)
	got, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TypeScript model helpers: %v: %s", err, got)
	}
	var rows []struct {
		Scope            *string
		Verifier         bool
		Challenge, Basic string
	}
	if err := json.Unmarshal(got, &rows); err != nil || len(rows) != len(inputs) {
		t.Fatal("invalid reference output", err)
	}
	for i, v := range inputs {
		row := rows[i]
		scope, err := oauth2.ParseScope(v[0])
		if (err == nil) != (row.Scope != nil) || row.Scope != nil && scope.String() != *row.Scope || oauth2.ValidVerifier(v[0]) != row.Verifier || oauth2.S256Challenge(v[0]) != row.Challenge || oauth2.BasicAuth(v[0], v[1]) != row.Basic {
			t.Fatalf("wire disagreement at generated row %d", i)
		}
	}
}
