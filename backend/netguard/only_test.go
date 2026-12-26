package netguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Only the page "Networks" writes below /cluster/sdn without a note, for a person who
// applies later. backend/vdcnet writes with cluster.send, which calls the guard.
var writers = map[string]bool{"netguard": true, "sdn": true}

// readers are the other files that name a path below /cluster/sdn. They only read,
// so before you add one, see that it does. A write there without a note would pause
// everybody: use netguard.Guard.Send, or a function of backend/vdcnet.
var readers = []string{"balancers/prepare.go", "clusters/choices.go", "clusters/networks.go", "clusters/placement.go", "guests/segments.go", "k8s/k8stest/pve.go", "providerconns/cluster.go", "publicips/wiring.go"}

// A package that applies by itself, or that changes the network without a note,
// would finish the work of others or pause everybody with its own.
func TestOnlyTheGuardApplies(t *testing.T) {
	seen, applies := 0, 0
	named := map[string]bool{}
	err := filepath.WalkDir("..", func(path string, f fs.DirEntry, err error) error {
		if err != nil || f.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		seen++
		found := judge(filepath.ToSlash(path)[len("../"):], file)
		for _, problem := range found.problems {
			t.Errorf("%s %s", path, problem)
		}
		applies += found.applies
		if found.reads {
			named[filepath.ToSlash(path)[len("../"):]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 || applies != 1 {
		t.Errorf("%d files were read, and %d apply", seen, applies)
	}
	for _, path := range readers {
		if !named[path] {
			t.Errorf("%s names no path below /cluster/sdn any more, so take it off the list", path)
		}
	}
}

type verdict struct {
	problems []string
	applies  int
	reads    bool // it is on the list of readers, and names a path
}

func judge(path string, file *ast.File) (out verdict) {
	const apply = "/cluster/sdn"
	area, _, _ := strings.Cut(path, "/")
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BasicLit:
			text, _ := strconv.Unquote(n.Value)
			if n.Kind != token.STRING || !strings.Contains(text, apply[1:]) {
				break
			}
			if text == apply || text == apply+"/" {
				if area != "netguard" {
					out.problems = append(out.problems, "applies the network of a cluster: use netguard.Guard.Apply")
				}
				out.applies++
			}
			switch {
			case writers[area], area == "vdcnet":
			case slices.Contains(readers, path):
				out.reads = true
			default:
				out.problems = append(out.problems, "names "+text+", see readers in backend/netguard/only_test.go")
			}
		case *ast.CompositeLit:
			if !writers[area] && writes(n) {
				out.problems = append(out.problems, "changes the network of a cluster: use netguard.Guard.Send")
			}
		case *ast.KeyValueExpr:
			// No request of vdcnet has a method of its own: they would pass by the guard.
			if key, ok := n.Key.(*ast.Ident); ok && area == "vdcnet" && key.Name == "Method" {
				out.problems = append(out.problems, "sends a request by itself: use cluster.send")
			}
		}
		return true
	})
	return out
}

// The test above finds what it is for.
func TestJudge(t *testing.T) {
	const helper = `package x
		func send(method, path string) { pve(proxmox.Request{Method: method, Path: path}) }
		func f() { send("DELETE", %q) }`
	for _, tt := range []struct {
		path, source string
		problems     int
	}{
		{"loadlog/x.go", fmt.Sprintf(helper, "/cluster/sdn/vnets/web"), 1}, // through a helper
		{"loadlog/x.go", fmt.Sprintf(helper, "/cluster/resources"), 0},
		{"loadlog/x.go", `package x; var p = "/cluster/sdn"`, 2},
		{"loadlog/x.go", `package x; var p = base + "/cluster/sdn/zones/" + name`, 1},
		{"clusters/choices.go", `package x; func f() { rows("/cluster/sdn/vnets") }`, 0},
		{"clusters/choices.go", `package x; var r = proxmox.Request{Method: "POST", Path: "/cluster/sdn/vnets"}`, 1},
		{"loadlog/x.go", `package x; var p = "cluster/sdn/zones"`, 1},
		{"clusters/other.go", `package x; func f() { rows("/cluster/sdn/vnets") }`, 1},
		{"vdcnet/x.go", `package x; func f() { p.send("POST", "/cluster/sdn/vnets", form) }`, 0},
		{"vdcnet/x.go", fmt.Sprintf(helper, "/cluster/sdn/vnets/web"), 1},
		{"sdn/x.go", fmt.Sprintf(helper, "/cluster/sdn/vnets/web"), 0},
		{"sdn/x.go", `package x; var p = "/cluster/sdn"`, 1},
		{"netguard/x.go", `package x; var r = proxmox.Request{Method: "PUT", Path: "/cluster/sdn"}`, 0},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), tt.path, tt.source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := judge(tt.path, file).problems; len(got) != tt.problems {
			t.Errorf("%s: %s: %q", tt.path, tt.source, got)
		}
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
