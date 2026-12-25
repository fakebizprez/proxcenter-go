package netguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// writers may call the software defined network of a cluster by a path of their
// own. Only the page "Networks" writes there, for a person who applies later.
var writers = map[string]bool{"netguard": true, "sdn": true}

// A package that applies by itself, or that changes the network without a note,
// would finish the work of others or pause everybody with its own.
func TestOnlyTheGuardApplies(t *testing.T) {
	const apply = "/cluster/sdn"
	seen, sends := 0, 0
	err := filepath.WalkDir("..", func(path string, f fs.DirEntry, err error) error {
		if err != nil || f.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		seen++
		area := strings.Split(filepath.ToSlash(path), "/")[1]
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				text, _ := strconv.Unquote(n.Value)
				if n.Kind == token.STRING && (text == apply || text == apply+"/") {
					if area != "netguard" {
						t.Errorf("%s applies the network of a cluster: use netguard.Guard.Apply", path)
					}
					sends++
				}
			case *ast.CompositeLit:
				if !writers[area] && writes(n) {
					t.Errorf("%s changes the network of a cluster: use netguard.Guard.Send", path)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 || sends != 1 {
		t.Errorf("%d files were read, and %d apply", seen, sends)
	}
}

// writes reports whether a literal is a request to Proxmox that changes something
// below /cluster/sdn.
func writes(n *ast.CompositeLit) bool {
	var method, below bool
	for _, e := range n.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		switch key, _ := kv.Key.(*ast.Ident); {
		case key == nil:
		case key.Name == "Method":
			method = true
		case key.Name == "Path":
			ast.Inspect(kv.Value, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && strings.Contains(lit.Value, "/cluster/sdn") {
					below = true
				}
				return true
			})
		}
	}
	return method && below
}

func TestWrites(t *testing.T) {
	for source, want := range map[string]bool{
		`proxmox.Request{Method: "POST", Path: "/cluster/sdn/zones"}`:            true,
		`proxmox.Request{Method: m, Path: "/cluster/sdn/zones/" + escape(name)}`: true,
		`proxmox.Request{Path: "/cluster/sdn/zones"}`:                            false,
		`proxmox.Request{Method: "POST", Path: "/pools"}`:                        false,
	} {
		e, err := parser.ParseExpr(source)
		if err != nil {
			t.Fatal(err)
		}
		if got := writes(e.(*ast.CompositeLit)); got != want {
			t.Errorf("%s: %v", source, got)
		}
	}
}
