package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReportsUndocumentedExportsInPublicPackagesOnly(t *testing.T) {
	root := t.TempDir()
	write := func(path, src string) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("lib/lib.go", `// Package lib is documented.
package lib

// Documented is documented.
func Documented() {}

func Bare() {}

// T is documented.
type T struct{}

func (T) Method() {}

func (t *T) unexported() {}

const (
	// A is documented.
	A = 1
	B = 2
)

type hidden struct{}

func (hidden) Exported() {}
`)
	write("lib/lib_test.go", "package lib\n\nfunc TestHelper() {}\n")
	write("internal/x/x.go", "package x\n\nfunc Skipped() {}\n")
	write("bare/bare.go", "package bare\n")
	got, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range got {
		names = append(names, m[len(root)+1:])
	}
	want := []string{"bare/bare.go:1: package bare", "lib/lib.go:19: B", "lib/lib.go:7: Bare", "lib/lib.go:12: T.Method"}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("got %q, want %q", names, want)
	}
}
