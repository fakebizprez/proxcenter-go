package static

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// inside lists the files in a folder of the program.
func inside(t *testing.T, folder string) (names []string) {
	t.Helper()
	err := fs.WalkDir(files, folder, func(name string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, name)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// get asks for an address as the portal does.
func get(t *testing.T, address string) *http.Response {
	t.Helper()
	version, name, _ := strings.Cut(strings.TrimPrefix(address, Folder), "/")
	w := httptest.NewRecorder()
	Serve(w, httptest.NewRequest("GET", address, nil), version, name)
	return w.Result()
}

func TestServe(t *testing.T) {
	names := inside(t, ".")
	if len(names) < 60 {
		t.Fatal(names)
	}
	types := map[string]string{".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".js": "text/javascript; charset=utf-8"}
	for _, name := range names {
		address := Address(name)
		if !regexp.MustCompile(`^/portal/static/[0-9a-f]{16}/[a-zA-Z0-9./-]+$`).MatchString(address) {
			t.Errorf("the address of %s is %s", name, address)
		}
		r := get(t, address)
		want := types[path.Ext(name)]
		if want == "" { // the licenses, which anybody may read
			want = "text/plain; charset=utf-8"
		}
		if r.StatusCode != 200 || r.Header.Get("Content-Type") != want {
			t.Errorf("%s: %d %q", name, r.StatusCode, r.Header.Get("Content-Type"))
		}
		if got := r.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("%s may be kept: %q", name, got)
		}
	}
	there := Address("portal.css")
	for _, address := range []string{
		Folder + "0000000000000000/portal.css", // of another version, or a guess
		path.Dir(there) + "/other.css",
		path.Dir(there) + "/static.go",
		path.Dir(there) + "/",
		path.Dir(there) + "/../static/portal.css",
	} {
		// What is no file must not be kept, or a file of a newer server stays unreachable.
		if r := get(t, address); r.StatusCode != 404 || r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q", address, r.StatusCode, r.Header.Get("Cache-Control"))
		}
	}
}

// TestFilesFindEachOther follows each address in the stylesheet from where the
// stylesheet is served.
func TestFilesFindEachOther(t *testing.T) {
	sheet, err := fs.ReadFile(files, "portal.css")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`url\("?([^")]*)"?\)`).FindAllStringSubmatch(string(sheet), -1)
	if len(found) != 2 {
		t.Errorf("the stylesheet names %d files, not the two typefaces", len(found))
	}
	for _, f := range found {
		if r := get(t, path.Join(path.Dir(Address("portal.css")), f[1])); r.StatusCode != 200 {
			t.Errorf("%s: %d", f[1], r.StatusCode)
		}
	}
}

// TestVendored compares noVNC with what the authors published: the folders core and
// vendor/pako of the tag v1.7.0, with the licenses, from the archive
// https://github.com/novnc/noVNC/archive/refs/tags/v1.7.0.tar.gz with the SHA-256
// b1003a11b6e6e8d8f7f5e5586daae7f8ca651d8aee0aa155ff9ac841c48f52c6.
func TestVendored(t *testing.T) {
	list, err := os.ReadFile("testdata/novnc.sha256")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for line := range strings.Lines(string(list)) {
		sum, name, _ := strings.Cut(strings.TrimSpace(line), "  ")
		want["novnc/"+name] = sum
	}
	for _, name := range inside(t, "novnc") {
		data, err := files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if sum := fmt.Sprintf("%x", sha256.Sum256(data)); want[name] != sum {
			t.Errorf("%s is another file than the published one, or not from there: %s", name, sum)
		}
		delete(want, name)
	}
	if len(want) > 0 {
		t.Errorf("missing: %v", want)
	}
	// Each module finds the ones it names.
	for _, name := range append(inside(t, "novnc"), "screen.js") {
		if path.Ext(name) != ".js" {
			continue
		}
		data, _ := files.ReadFile(name)
		for _, m := range regexp.MustCompile(`(?m)^(?:import|export|\} from)\b[^;]*?["']([^"']+\.js)["'];`).FindAllStringSubmatch(string(data), -1) {
			if r := get(t, path.Join(path.Dir(Address(name)), m[1])); r.StatusCode != 200 {
				t.Errorf("%s asks for %s, which is not there", name, m[1])
			}
		}
	}
}

func TestVersion(t *testing.T) {
	of := func(name, text string) string { return hash(fstest.MapFS{name: {Data: []byte(text)}}) }
	if of("a", "b") != of("a", "b") || of("a", "b") == of("a", "c") || of("a", "bc") == of("ab", "c") {
		t.Error("the version does not follow the names and contents of the files")
	}
	defer func() {
		if recover() == nil {
			t.Error("the address of a file that is not there")
		}
	}()
	Address("other.css")
}
