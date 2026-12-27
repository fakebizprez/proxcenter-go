// Package static holds the files that the pages of the portal need: the
// stylesheet, the two typefaces, our scripts, and noVNC for the screens of
// machines. Their addresses have a hash of all of them, so a browser may keep
// them for a year and never mixes two versions. It is a folder in the path and
// not a part of each name, because files that name each other, as the stylesheet
// does with the typefaces and noVNC with its modules, then stay as they are.
//
// The folder novnc is a copy of core and vendor/pako of noVNC v1.7.0, with its
// licenses. Nothing in it is changed. TestVendored compares it with a list.
package static

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// Folder is where the files are served, each version in a folder of its own.
const Folder = "/portal/static/"

//go:embed *.css *.js *.woff2 *.txt novnc
var files embed.FS

var version = hash(files)

// types are written down here, because the server may run where no list of them is.
var types = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".txt":   text,
	".md":    text,
	".woff2": "font/woff2",
}

const text = "text/plain; charset=utf-8"

// kind is the type of a file. The licenses have no ending that says it.
func kind(name string) string {
	if base := path.Base(name); base == "AUTHORS" || strings.HasPrefix(base, "LICENSE") {
		return text
	}
	return types[path.Ext(name)]
}

func hash(files fs.FS) string {
	all := sha256.New()
	err := fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(files, name)
		fmt.Fprintf(all, "%s\x00%d\x00%s", name, len(data), data)
		return err
	})
	if err != nil {
		panic(err) // a file inside the program can be read
	}
	return hex.EncodeToString(all.Sum(nil))[:16]
}

// Address returns where a file is served. It panics when there is no such file,
// so keep the address in a variable of the package: then a mistake shows at the
// start of the server.
func Address(name string) string {
	if _, err := fs.Stat(files, name); err != nil {
		panic(err)
	}
	return Folder + version + "/" + name
}

// Serve answers with a file of this version, and with 404 for any other.
func Serve(w http.ResponseWriter, r *http.Request, of, name string) {
	data, err := files.ReadFile(name)
	if of != version || err != nil || kind(name) == "" {
		missing(w)
		return
	}
	w.Header().Set("Content-Type", kind(name))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}

// missing must not be kept: after an update the same address may have a file.
func missing(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "There is no such file.", http.StatusNotFound)
}
