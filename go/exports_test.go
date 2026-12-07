package oauth2_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// goDeclarations lists every exported name the module declares, keyed as an
// importer writes it: Name, Type.Member and pkg.Name or pkg.Type.Member,
// where pkg is the last element of a non-root package path.
func goDeclarations(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "internal" || d.Name() == "interop" || d.Name() == "cmd" || d.Name() == "scripts") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		prefix := ""
		if dir := filepath.Dir(path); dir != "." {
			prefix = filepath.Base(dir) + "."
		}
		add := func(name string) {
			if ast.IsExported(strings.Split(name, ".")[0]) {
				names[prefix+name] = true
			}
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Recv == nil {
					add(decl.Name.Name)
					continue
				}
				recv := decl.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				if index, ok := recv.(*ast.IndexExpr); ok {
					recv = index.X
				}
				if index, ok := recv.(*ast.IndexListExpr); ok {
					recv = index.X
				}
				if ident, ok := recv.(*ast.Ident); ok && decl.Name.IsExported() {
					add(ident.Name + "." + decl.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.ValueSpec:
						for _, n := range spec.Names {
							add(n.Name)
						}
					case *ast.TypeSpec:
						add(spec.Name.Name)
						var fields *ast.FieldList
						switch typ := spec.Type.(type) {
						case *ast.StructType:
							fields = typ.Fields
						case *ast.InterfaceType:
							fields = typ.Methods
						}
						if fields == nil {
							continue
						}
						for _, f := range fields.List {
							for _, n := range f.Names {
								if n.IsExported() {
									add(spec.Name.Name + "." + n.Name)
								}
							}
							if len(f.Names) == 0 {
								embedded := f.Type
								if star, ok := embedded.(*ast.StarExpr); ok {
									embedded = star.X
								}
								switch e := embedded.(type) {
								case *ast.Ident:
									add(spec.Name.Name + "." + e.Name)
								case *ast.SelectorExpr:
									add(spec.Name.Name + "." + e.Sel.Name)
								}
							}
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

var goNameInMap = regexp.MustCompile(`\b(?:[a-z][a-z0-9]*\.)?[A-Z][A-Za-z0-9]*(?:\.[A-Z][A-Za-z0-9]*)*\*?`)

// Words and standard-library names the Go column uses in prose.
var exportMapProse = map[string]bool{"Go": true, "HTTP": true, "OAuth": true, "JSON": true, "JOSE": true, "PKCE": true, "URL": true, "ID": true, "S256": true}

var exportMapStdlib = regexp.MustCompile(`^(errors|http|json|time|url|hex|subtle|jose|base64|sha256|next)\.`)

// resolves reports whether name, as the Go column writes it, is declared:
// in the root package or any package, or as a member of a type the cell
// names. A trailing * names every declaration with that prefix.
func resolves(names map[string]bool, packages map[string]bool, name string, types []string) bool {
	name = strings.TrimPrefix(name, "oauth2.")
	candidates := []string{name}
	for pkg := range packages {
		candidates = append(candidates, pkg+"."+name)
	}
	for _, typ := range types {
		candidates = append(candidates, typ+"."+name)
	}
	for _, c := range candidates {
		if prefix, ok := strings.CutSuffix(c, "*"); ok {
			for n := range names {
				if strings.HasPrefix(n, prefix) && len(n) > len(prefix) {
					return true
				}
			}
		} else if names[c] {
			return true
		}
	}
	if !strings.Contains(name, ".") {
		for n := range names {
			if strings.HasSuffix(n, "Options."+name) {
				return true
			}
		}
	}
	return false
}

func TestExportMapNamesGoDeclarations(t *testing.T) {
	body, err := os.ReadFile("EXPORTS.md")
	if err != nil {
		t.Fatal(err)
	}
	names := goDeclarations(t)
	packages := map[string]bool{}
	for n := range names {
		if parts := strings.SplitN(n, ".", 2); !ast.IsExported(parts[0]) {
			packages[parts[0]] = true
		}
	}
	checked := 0
	for _, line := range strings.Split(string(body), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 4 || strings.TrimSpace(cells[len(cells)-2]) != "Available" {
			continue
		}
		found := goNameInMap.FindAllString(cells[2], -1)
		var types []string
		for _, name := range found {
			parts := strings.Split(strings.TrimSuffix(name, "*"), ".")
			for i := range parts {
				types = append(types, strings.Join(parts[:i+1], "."))
			}
		}
		for _, name := range found {
			if exportMapProse[name] || exportMapStdlib.MatchString(name) {
				continue
			}
			checked++
			if !resolves(names, packages, name, types) {
				t.Errorf("%s: Go name %s is not declared", strings.TrimSpace(cells[1]), name)
			}
		}
	}
	if checked < 700 {
		t.Fatalf("checked only %d Go names", checked)
	}
}
