package ui

import (
	"strings"
	"testing"

	"github.com/a-h/templ"
)

func render(t *testing.T, c templ.Component) string {
	t.Helper()
	var b strings.Builder
	if err := c.Render(t.Context(), &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestState(t *testing.T) {
	shapes := map[string]Kind{}
	for _, kind := range []Kind{On, Off, Busy, Care, Wrong} {
		html := render(t, State(kind, "<b>word</b>"))
		if !strings.HasPrefix(html, `<span class="state is-`+string(kind)+`"><svg `) || !strings.HasSuffix(html, `</svg> &lt;b&gt;word&lt;/b&gt;</span>`) {
			t.Errorf("%s: %s", kind, html)
		}
		shape := strings.TrimPrefix(html, `<span class="state is-`+string(kind))
		if other, ok := shapes[shape]; ok {
			t.Errorf("%s and %s differ only in color", kind, other)
		}
		shapes[shape] = kind
	}
}
