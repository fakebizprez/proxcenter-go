package pveform

import (
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func TestText(t *testing.T) {
	for _, tt := range []struct {
		in   any
		want string
	}{
		{nil, "null"}, {"a", "a"}, {true, "true"}, {1.5, "1.5"}, {map[string]any{}, "[object Object]"},
		{[]any{"a", nil, 2.0, []any{"b", "c"}}, "a,,2,b,c"}, {[]any{}, ""},
	} {
		if got := Text(tt.in); got != tt.want {
			t.Errorf("Text(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
	if got := Field(loose.Object{"a": nil}, "a") + Field(nil, "a"); got != "nullundefined" {
		t.Error(got)
	}
}

func TestSet(t *testing.T) {
	var f proxmox.Form
	Set(&f, "a", "1")
	Set(&f, "b", "2")
	Set(&f, "a", "3")
	if !slices.Equal(f, proxmox.Form{{"a", "3"}, {"b", "2"}}) {
		t.Error(f)
	}
}
