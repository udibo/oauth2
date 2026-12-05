// Package testvectors loads language-independent fixtures for conformance tests.
package testvectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Load records the fixture in the Go test event stream after it decodes.
func Load(t *testing.T, dir, name string, dst any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, dst); err != nil {
		t.Fatal(err)
	}
	t.Logf("[vector:%s.json]", name)
}
