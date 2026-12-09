// Command doccheck fails when an exported identifier in a public package has
// no doc comment.
//
// Usage, from the go directory:
//
//	go run ./internal/doccheck
package main

import (
	"fmt"
	"go/ast"
	"go/doc"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	missing, err := check(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	for _, m := range missing {
		fmt.Println(m)
	}
	if len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "doccheck: %d exported identifiers have no doc comment\n", len(missing))
		os.Exit(1)
	}
}

// check returns "file:line: name" for each undocumented exported identifier in
// the public packages under root.
func check(root string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		switch d.Name() {
		case "internal", "examples", "cmd", "interop", "testdata", "docs", "scripts", "skills", "bin":
			if path != root {
				return filepath.SkipDir
			}
		}
		dirs = append(dirs, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, dir := range dirs {
		found, err := checkDir(dir)
		if err != nil {
			return nil, err
		}
		missing = append(missing, found...)
	}
	sort.Strings(missing)
	return missing, nil
}

func checkDir(dir string) ([]string, error) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	pkgs := map[string][]*ast.File{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		pkgs[f.Name.Name] = append(pkgs[f.Name.Name], f)
	}
	var missing []string
	for name, files := range pkgs {
		if name == "main" {
			continue
		}
		p, err := doc.NewFromFiles(fset, files, "example.com/"+name)
		if err != nil {
			return nil, err
		}
		report := func(pos token.Pos, what string) {
			position := fset.Position(pos)
			missing = append(missing, fmt.Sprintf("%s:%d: %s", position.Filename, position.Line, what))
		}
		if strings.TrimSpace(p.Doc) == "" {
			report(files[0].Package, "package "+name)
		}
		values := func(vs []*doc.Value) {
			for _, v := range vs {
				if strings.TrimSpace(v.Doc) != "" {
					continue
				}
				for _, spec := range v.Decl.Specs {
					vs := spec.(*ast.ValueSpec)
					if vs.Doc != nil || vs.Comment != nil {
						continue
					}
					for _, n := range vs.Names {
						if n.IsExported() {
							report(n.Pos(), n.Name)
						}
					}
				}
			}
		}
		funcs := func(prefix string, fs []*doc.Func) {
			for _, f := range fs {
				if strings.TrimSpace(f.Doc) == "" {
					report(f.Decl.Pos(), prefix+f.Name)
				}
			}
		}
		values(p.Consts)
		values(p.Vars)
		funcs("", p.Funcs)
		for _, t := range p.Types {
			if strings.TrimSpace(t.Doc) == "" {
				report(t.Decl.Pos(), t.Name)
			}
			values(t.Consts)
			values(t.Vars)
			funcs("", t.Funcs)
			funcs(t.Name+".", t.Methods)
		}
	}
	return missing, nil
}
