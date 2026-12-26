// Command migrate-identity migrates the six OAuth identity types in the current Go
// module. Build the command separately. Run on a clean tree before updating
// the dependency, first without -w. Run once only. Inspect embeds, cgo, build
// tags, generated code and downstream references before committing.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const identity = "github.com/udibo/oauth2/go/identity"

var names = map[string]string{
	"AttemptLimiter": "RateLimiter", "RateLimiter": "DefaultRateLimiter",
	"CredentialHasher": "PasswordHasher", "PasswordHasher": "PBKDF2PasswordHasher",
	"AccountLockoutPolicy": "AccountLockout", "AccountLockout": "DefaultAccountLockout",
}

type listed struct {
	ImportPath, Dir, Export            string
	GoFiles, TestGoFiles, XTestGoFiles []string
	Module                             *struct {
		Main  bool
		GoMod string
	}
}

type edit struct {
	offset   int
	old, new string
}

func main() {
	write := flag.Bool("w", false, "update files")
	flag.Parse()
	if err := run(*write); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(write bool) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	mod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil || filepath.Dir(strings.TrimSpace(string(mod))) != cwd {
		return fmt.Errorf("run in the target module root")
	}
	cmd := exec.Command("go", "list", "-deps", "-export", "-json", "-test", "./...")
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	exports := map[string]string{}
	var packages []listed
	for dec.More() {
		var p listed
		if err := dec.Decode(&p); err != nil {
			return err
		}
		if name, _, ok := strings.Cut(p.ImportPath, " ["); ok && p.ImportPath == name+" ["+name+".test]" {
			exports[name] = p.Export
		}
		if strings.Contains(p.ImportPath, " [") || strings.HasSuffix(p.ImportPath, ".test") {
			continue
		}
		exports[p.ImportPath] = p.Export
		if (p.Dir == cwd || strings.HasPrefix(p.Dir, cwd+string(filepath.Separator))) && p.Module != nil && p.Module.Main && p.Module.GoMod == strings.TrimSpace(string(mod)) {
			packages = append(packages, p)
		}
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	original, err := imp.Import(identity)
	if err != nil {
		return fmt.Errorf("load pre-upgrade identity types: %w", err)
	}
	if original.Scope().Lookup("AttemptLimiter") == nil {
		return fmt.Errorf("run before upgrading OAuth")
	}
	changes := map[string][]edit{}
	for _, p := range packages {
		for i, files := range [][]string{append(p.GoFiles, p.TestGoFiles...), p.XTestGoFiles} {
			var src []*ast.File
			for _, file := range files {
				f, err := parser.ParseFile(fset, filepath.Join(p.Dir, file), nil, 0)
				if err != nil {
					return err
				}
				src = append(src, f)
			}
			if len(src) == 0 {
				continue
			}
			path := p.ImportPath
			if i == 1 {
				path += "_test"
			}
			info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
			if _, err := (&types.Config{Importer: imp}).Check(path, fset, src, info); err != nil {
				return err
			}
			for index, objects := range []map[*ast.Ident]types.Object{info.Uses, info.Defs} {
				for id, obj := range objects {
					t, ok := obj.(*types.TypeName)
					if field, isField := obj.(*types.Var); index == 0 && isField && field.Embedded() {
						typ := field.Type()
						if ptr, yes := typ.(*types.Pointer); yes {
							typ = ptr.Elem()
						}
						if named, yes := typ.(*types.Named); yes && named.Obj().Name() == id.Name {
							t, ok = named.Obj(), true
						}
					}
					if !ok || t.Pkg() == nil || t.Pkg().Path() != identity || names[id.Name] == "" {
						continue
					}
					pos := fset.PositionFor(id.Pos(), false)
					changes[pos.Filename] = append(changes[pos.Filename], edit{pos.Offset, id.Name, names[id.Name]})
				}
			}
		}
	}
	for path, edits := range changes {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sort.Slice(edits, func(i, j int) bool { return edits[i].offset > edits[j].offset })
		for _, e := range edits {
			end := e.offset + len(e.old)
			if string(data[e.offset:end]) != e.old {
				return fmt.Errorf("file changed: %s", path)
			}
			data = append(data[:e.offset], append([]byte(e.new), data[end:]...)...)
		}
		fmt.Printf("%s (%d)\n", path, len(edits))
		if write {
			if err := os.WriteFile(path, data, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
