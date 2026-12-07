// Package secretflow checks that shipped code never hands an oauth2.Secret to
// an interface value, where encoders, drivers and maps would see only the
// placeholder or an error instead of the value the protocol needs.
package secretflow

import (
	"encoding/json"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type listed struct {
	ImportPath, Dir, Export string
	GoFiles                 []string
	Module                  *struct{ Path string }
}

// allowedSinks are calls whose interface parameters print or log a Secret on
// purpose: their output is the placeholder.
var allowedSinks = map[string]bool{"fmt": true, "log": true, "log/slog": true, "errors": true, "testing": true}

func TestSharedCodeNeverConvertsASecretToAnInterface(t *testing.T) {
	cmd := exec.Command("go", "list", "-export", "-deps", "-json", "github.com/udibo/oauth2/go/...")
	cmd.Dir = "../.."
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	exports := map[string]string{}
	var ours []listed
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for {
		var p listed
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		exports[p.ImportPath] = p.Export
		if p.Module != nil && p.Module.Path == "github.com/udibo/oauth2/go" {
			ours = append(ours, p)
		}
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	checked := 0
	for _, p := range ours {
		var files []*ast.File
		for _, name := range p.GoFiles {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}}
		if _, err := (&types.Config{Importer: imp}).Check(p.ImportPath, fset, files, info); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				checkNode(t, fset, info, n)
				return true
			})
		}
		checked++
	}
	if checked < 5 {
		t.Fatalf("checked only %d packages", checked)
	}
}

func isSecret(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Name() == "Secret" && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "github.com/udibo/oauth2/go"
}

func flag(t *testing.T, fset *token.FileSet, info *types.Info, e ast.Expr, target types.Type) {
	if target == nil || !types.IsInterface(target) {
		return
	}
	tv, ok := info.Types[e]
	if _, pointer := tv.Type.(*types.Pointer); !ok || tv.Type == nil || pointer || types.IsInterface(tv.Type) || !isSecret(tv.Type) {
		return
	}
	t.Errorf("%s: a Secret is converted to %s; call Expose for a wire or store value", fset.Position(e.Pos()), target)
}

func checkNode(t *testing.T, fset *token.FileSet, info *types.Info, n ast.Node) {
	switch n := n.(type) {
	case *ast.CallExpr:
		sig, ok := info.Types[n.Fun].Type.(*types.Signature)
		if !ok {
			return
		}
		if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
			if obj := info.Uses[sel.Sel]; obj != nil && obj.Pkg() != nil && allowedSinks[obj.Pkg().Path()] {
				return
			}
		}
		params := sig.Params()
		for i, arg := range n.Args {
			var target types.Type
			switch {
			case sig.Variadic() && i >= params.Len()-1:
				if last, ok := params.At(params.Len() - 1).Type().(*types.Slice); ok && !n.Ellipsis.IsValid() {
					target = last.Elem()
				}
			case i < params.Len():
				target = params.At(i).Type()
			}
			flag(t, fset, info, arg, target)
		}
	case *ast.CompositeLit:
		typ := info.Types[n].Type
		if typ == nil {
			return
		}
		switch u := typ.Underlying().(type) {
		case *types.Map:
			for _, el := range n.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					flag(t, fset, info, kv.Value, u.Elem())
				}
			}
		case *types.Slice:
			for _, el := range n.Elts {
				flag(t, fset, info, el, u.Elem())
			}
		case *types.Struct:
			for i, el := range n.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok {
						for j := range u.NumFields() {
							if u.Field(j).Name() == id.Name {
								flag(t, fset, info, kv.Value, u.Field(j).Type())
							}
						}
					}
				} else if i < u.NumFields() {
					flag(t, fset, info, el, u.Field(i).Type())
				}
			}
		}
	case *ast.AssignStmt:
		if len(n.Lhs) == len(n.Rhs) {
			for i := range n.Lhs {
				flag(t, fset, info, n.Rhs[i], info.Types[n.Lhs[i]].Type)
			}
		}
	}
}
