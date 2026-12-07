package docs_test

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	exampleMarker = regexp.MustCompile("(?m)^<!-- example: ([A-Za-z0-9_./]+) -->\n```go\n((?s:.*?))```")
	markdownLink  = regexp.MustCompile(`\]\(([^)#\s]+)(#[^)]*)?\)`)
)

// Every code block marked with an example comment must be the formatted
// source of that declaration, so a guide never shows code the tests do not run.
// The marker names a file relative to go/ and a declaration: bff/example_test.go/ExampleHandler_Protect.
func TestGuideCodeIsTheTestedSource(t *testing.T) {
	pages := guidePages(t)
	marked := 0
	for _, page := range pages {
		text, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range exampleMarker.FindAllStringSubmatch(string(text), -1) {
			marked++
			file, name := filepath.Split(m[1])
			want := declaration(t, filepath.Join("..", file), name)
			if strings.TrimSpace(m[2]) != strings.TrimSpace(want) {
				t.Errorf("%s: block for %s differs from the tested source:\n%s", page, m[1], want)
			}
		}
	}
	if marked < 6 {
		t.Fatalf("expected at least 6 tested code blocks in the guides, found %d", marked)
	}
}

func TestGuideLinksResolve(t *testing.T) {
	for _, page := range append(guidePages(t), "../llms.txt") {
		text, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range markdownLink.FindAllStringSubmatch(string(text), -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(page), target)); err != nil {
				t.Errorf("%s links to missing %s", page, target)
			}
		}
	}
}

func guidePages(t *testing.T) []string {
	t.Helper()
	var pages []string
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".md") {
			pages = append(pages, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(pages, "../README.md")
}

func declaration(t *testing.T, file, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range parsed.Decls {
		var node ast.Node
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name.Name == name {
				node = d
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name.Name == name {
					node = d
				}
			}
		}
		if node == nil {
			continue
		}
		var out bytes.Buffer
		if err := format.Node(&out, fset, &printer.CommentedNode{Node: node, Comments: parsed.Comments}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	t.Fatalf("%s has no declaration %s", file, name)
	return ""
}
