// Package testvectors loads language-independent fixtures for conformance tests.
package testvectors

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Load decodes a fixture, refusing members dst does not declare, so a test
// cannot silently skip a section or field, and records it in the Go test event
// stream for the coverage check.
func Load(t *testing.T, dir, name string, dst any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err = json.Unmarshal(data, &top); err == nil {
		delete(top, "description")
		data, _ = json.Marshal(top)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(dst); err != nil {
		t.Fatalf("%s.json: %v (declare every member; name one another test replays as json.RawMessage)", name, err)
	}
	t.Logf("[vector:%s.json]", name)
}

// LoadSpec decodes a spec/ YAML file and records it in the Go test event
// stream, so the coverage check can require every spec file to be read.
func LoadSpec(t *testing.T, dir, name string, dst any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err = yaml.Unmarshal(data, dst); err != nil {
		t.Fatal(err)
	}
	t.Logf("[spec:%s]", name)
}
