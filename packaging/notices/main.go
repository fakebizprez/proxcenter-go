// Command notices prints the licenses of everything that a program is made of.
//
//	go run ./packaging/notices ./backend/cmd/proxcenter
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type module struct {
	Path, Version, Dir string
	Main               bool
}

var license = regexp.MustCompile(`(?i)^(licen[sc]e|copying|notice|patents|ofl)([-.].*)?$|\.license$`)

func main() {
	log.SetFlags(0)
	if err := write(os.Stdout, os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func write(w io.Writer, programs []string) error {
	list := exec.Command("go", append([]string{"list", "-deps", "-json=Dir,EmbedFiles,Module"}, programs...)...)
	list.Stderr = os.Stderr
	out, err := list.Output()
	if err != nil {
		return err
	}
	folders := map[string]string{} // of a license, to what it is about
	for d := json.NewDecoder(strings.NewReader(string(out))); ; {
		var p struct {
			Dir        string
			EmbedFiles []string
			Module     *module
		}
		if err := d.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		switch m := p.Module; {
		case m == nil: // the standard library, whose license is the one of Go
		case m.Main:
			folders[p.Dir] = "Part of ProxCenter" // files taken from others lie beside their license
			for _, f := range p.EmbedFiles {
				folders[filepath.Dir(filepath.Join(p.Dir, f))] = "Part of ProxCenter"
			}
		default:
			folders[m.Dir] = m.Path + " " + m.Version
			if p.Dir != m.Dir { // a folder may have a license of its own
				folders[p.Dir] = m.Path + strings.TrimPrefix(p.Dir, m.Dir) + " " + m.Version
			}
		}
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return err
	}
	golang := strings.TrimSpace(string(root))
	if _, err := os.Stat(filepath.Join(golang, "LICENSE")); err != nil {
		golang = filepath.Dir(golang) // where Homebrew has it
	}
	folders[golang] = "Go"
	var all []string
	for dir, name := range folders {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.IsDir() || !license.MatchString(e.Name()) || strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			text, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return err
			}
			all = append(all, fmt.Sprintf("%s\n%s, %s\n%[1]s\n\n%[4]s\n", strings.Repeat("=", 78), name, e.Name(), strings.TrimSpace(string(text))))
		}
	}
	slices.Sort(all)
	_, err = io.WriteString(w, "ProxCenter is free software under the GNU Affero General Public License,\nversion 3 or later. It contains these works of others.\n\n"+strings.Join(all, "\n"))
	return err
}
