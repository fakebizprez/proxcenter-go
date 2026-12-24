package k8s

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func vectors[T any](t *testing.T, name string) []T {
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if err := d.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The vectors were made with the yaml package of Node, version 2.9.1.
func TestWriteYAMLAsNode(t *testing.T) {
	bad := 0
	for _, v := range vectors[struct {
		Value any
		Width int
		Text  string
	}](t, "yaml-write.json") {
		if got := YAML(v.Value, v.Width); got != v.Text {
			if bad++; bad < 8 {
				t.Errorf("%#v at %d\n--- got\n%s\n--- want\n%s", v.Value, v.Width, got, v.Text)
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d differ", bad)
	}
}

func TestWriteHelmYAMLAsNode(t *testing.T) {
	for _, v := range vectors[struct {
		Value any
		Text  string
	}](t, "yaml-helm.json") {
		if got := HelmYAML(v.Value); got != v.Text {
			t.Errorf("%#v: got %q, want %q", v.Value, got, v.Text)
		}
	}
}

func TestReadYAMLAsNode(t *testing.T) {
	for _, v := range vectors[struct {
		Text  string
		Bad   bool
		Value []any
	}](t, "yaml-read.json") {
		got, err := ParseYAML(v.Text)
		if v.Bad != (err != nil) {
			t.Errorf("%q: %v, %v", v.Text, got, err)
			continue
		}
		if err == nil && len(got)+len(v.Value) > 0 && !reflect.DeepEqual(got, v.Value) {
			t.Errorf("%q: got %#v, want %#v", v.Text, got, v.Value)
		}
	}
}

func TestYAMLNotApplied(t *testing.T) {
	for _, text := range []string{"a: !!set {b}", "a: !!omap [{b: 1}]", "a: !!binary aGk=", "a: !!timestamp 2026-01-02", "a: .inf", "? [a]\n: b"} {
		if v, err := ParseYAML(text); err == nil {
			t.Errorf("%q gives %v", text, v)
		}
	}
}

func TestYAMLThatGrows(t *testing.T) {
	text := "a: &a [x,x,x,x,x,x,x,x,x,x]\n"
	for _, c := range "bcdefgh" {
		last := string(c - 1)
		text += string(c) + ": &" + string(c) + " [" + strings.Repeat("*"+last+",", 10) + "]\n"
	}
	if _, err := ParseYAML(text); err == nil {
		t.Error("aliases may grow without end")
	}
	if _, err := ParseYAML(strings.Repeat("[", 5000)); err == nil {
		t.Error("lists may nest without end")
	}
}
