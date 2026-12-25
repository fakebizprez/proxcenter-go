package static

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// get asks for an address as the portal does.
func get(t *testing.T, address string) *http.Response {
	t.Helper()
	version, name, _ := strings.Cut(strings.TrimPrefix(address, Folder), "/")
	w := httptest.NewRecorder()
	Serve(w, httptest.NewRequest("GET", address, nil), version, name)
	return w.Result()
}

func TestServe(t *testing.T) {
	names, err := fs.Glob(files, "*")
	if err != nil || len(names) < 4 {
		t.Fatal(names, err)
	}
	types := map[string]string{".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8"}
	for _, name := range names {
		address := Address(name)
		if !regexp.MustCompile(`^/portal/static/[0-9a-f]{16}/[a-zA-Z0-9.]+$`).MatchString(address) {
			t.Errorf("the address of %s is %s", name, address)
		}
		r := get(t, address)
		if want := types[path.Ext(name)]; r.StatusCode != 200 || want == "" || r.Header.Get("Content-Type") != want {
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
