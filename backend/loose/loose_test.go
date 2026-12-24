package loose

import (
	"errors"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	for body, want := range map[string]error{`{"a":1}`: nil, `[1]`: nil, `5`: nil, `null`: ErrNull, `{`: ErrSyntax, ``: ErrSyntax, `{} x`: ErrSyntax} {
		if o, err := Read(strings.NewReader(body)); !errors.Is(err, want) || err == nil && o == nil {
			t.Errorf("%s: %v, %v", body, o, err)
		}
	}
	if o, err := ReadOr(strings.NewReader(`{`)); err != nil || len(o) != 0 {
		t.Errorf("broken body: %v, %v", o, err)
	}
	if _, err := ReadOr(strings.NewReader(`null`)); !errors.Is(err, ErrNull) {
		t.Errorf("null body: %v", err)
	}
}

func TestValues(t *testing.T) {
	o := Object{"s": "x", "n": 1.5, "null": nil}
	if s, ok := o.Text("s"); !ok || *s != "x" {
		t.Error("text")
	}
	if s, ok := o.Text("null"); !ok || s != nil {
		t.Error("null as text")
	}
	if _, ok := o.Text("n"); ok {
		t.Error("a number passed as text")
	}
	if _, ok := o.Number("s"); ok {
		t.Error("a text passed as number")
	}
	for v, want := range map[any]bool{nil: false, "": false, "0": true, 0.0: false, 2.0: true, false: false, true: true} {
		if Truthy(v) != want {
			t.Errorf("Truthy(%v)", v)
		}
	}
	if n, ok := Integer(3.0); !ok || n != 3 {
		t.Error("whole number")
	}
	for _, v := range []any{3.5, "3", nil, 1e300} {
		if _, ok := Integer(v); ok {
			t.Errorf("Integer(%v)", v)
		}
	}
	if Round(2.345, 2) != 2.35 || Round(-0.5, 0) != 0 || Round(1.05, 0) != 1 {
		t.Error("Round")
	}
}
