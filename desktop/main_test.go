package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteWhole(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "notes.txt")
	write := func(text string, err error) error {
		return writeWhole(path, func(to io.Writer) error {
			_, _ = io.WriteString(to, text)
			return err
		})
	}
	if err := write("first", nil); err != nil {
		t.Fatal(err)
	}
	broken := errors.New("broken off")
	if err := write("half", broken); !errors.Is(err, broken) {
		t.Error(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "first" {
		t.Errorf("a file that broke off replaced the old one with %q", raw)
	}
	if left, _ := os.ReadDir(folder); len(left) != 1 {
		t.Errorf("it left %v", left)
	}
}

func TestWeb(t *testing.T) {
	for address, want := range map[string]bool{"https://a.example/x": true, "http://a.example": true, "file:///etc/passwd": false, "javascript:alert(1)": false, "ssh://a": false} {
		if web(address) != want {
			t.Errorf("%s opens as a page: %v", address, !want)
		}
	}
}
