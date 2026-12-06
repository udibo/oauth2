package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConditionalProfileRequiresPassingSibling(t *testing.T) {
	dir := t.TempDir()
	for path, body := range map[string]string{
		"contracts/store.yaml": "cases:\n  - id: store/atomic\n  - id: store/non-atomic\n",
		"vectors/example.json": "[]",
		"untested/go.yaml":     "ids: []\ninapplicable:\n  - id: store/non-atomic\n    requires: [store/atomic]\n    reason: This adapter requires atomic take.\n",
	} {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		profileAction, passingFixture string
		want                          bool
	}{{"skip", "TestAdapter", true}, {"skip", "TestDifferentAdapter", false}, {"pass", "TestAdapter", false}, {"", "TestAdapter", false}} {
		var events strings.Builder
		enc := json.NewEncoder(&events)
		for _, e := range []map[string]string{{"Action": tc.profileAction, "Test": "TestAdapter/[contract:store/non-atomic]"}, {"Action": "pass", "Test": tc.passingFixture + "/[contract:store/atomic]"}, {"Action": "output", "Test": "TestVectors", "Output": "[vector:example.json]"}} {
			if err := enc.Encode(e); err != nil {
				t.Fatal(err)
			}
		}
		if err := check(dir, strings.NewReader(events.String())); (err == nil) != tc.want {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}
