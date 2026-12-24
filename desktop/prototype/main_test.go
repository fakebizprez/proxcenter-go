package main

import (
	"image/png"
	"os"
	"testing"

	"github.com/egoist/mygo/ui"
)

func TestTable(t *testing.T) {
	v := newInventory(5000)
	tt := ui.NewTester(v.view, 1100, 700)
	before := tt.Stats()
	v.change()
	tt.Frame()
	if made := tt.Stats().Made - before.Made; made > 2000 {
		t.Errorf("a change of all rows made %d elements: the table builds more than it shows", made)
	}
	if err := tt.Click("Name"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("machine-0000") {
		t.Errorf("sorted by name, it shows %q", tt.Texts()[:20])
	}
	if u := tt.Untracked(); len(u) > 0 {
		t.Errorf("untracked reads: %v", u)
	}
	if path := os.Getenv("PROTOTYPE_PICTURE"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := png.Encode(f, tt.Image()); err != nil {
			t.Fatal(err)
		}
	}
}
