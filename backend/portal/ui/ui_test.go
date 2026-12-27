package ui

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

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

func has(t *testing.T, name, html string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if !strings.Contains(html, text) {
			t.Errorf("%s: %q is missing in %s", name, text, html)
		}
	}
}

func lacks(t *testing.T, name, html string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(html, text) {
			t.Errorf("%s: %q is in %s", name, text, html)
		}
	}
}

func TestLimit(t *testing.T) {
	var zero float64
	for _, tt := range []struct {
		share        float64
		class, width string
	}{
		{0, "ruler", "0%"}, {.849, "ruler", "84.9%"}, {.85, "ruler near", "85%"}, {.99999, "ruler near", "100%"}, {1, "ruler full", "100%"},
		{7, "ruler full", "100%"}, {-1, "ruler", "0%"}, {1 / zero, "ruler full", "100%"}, {zero / zero, "ruler full", "100%"},
	} {
		html := render(t, Limits{{Name: "Memory", Used: "1", Of: "2", Share: tt.share}})
		has(t, fmt.Sprint(tt.share), html, `<svg class="`+tt.class+`"`, `<rect class="used" y="3" width="`+tt.width+`"`)
	}
	// What nobody could read, or nobody limits, has no ruler that could be taken for a figure.
	has(t, "not read", render(t, Limits{{Name: "Memory", Of: "2"}}), "not known")
	lacks(t, "not read", render(t, Limits{{Name: "Memory", Of: "2"}}), "<svg", "0")
	lacks(t, "no limit", render(t, Limits{{Name: "Memory", Used: "1"}}), "<svg")
}

func TestGraph(t *testing.T) {
	html := render(t, Graph{Days: []Day{{Value: 4}, {Unknown: true}, {Value: 0}, {Value: -3}, {Value: 2, Expected: true}}})
	if n := strings.Count(html, "<rect"); n != 4 {
		t.Errorf("%d bars, not one for each day that was read: %s", n, html)
	}
	has(t, "heights", html, `height="100%"`, `height="1%"`, `<rect class="late" x="82.5%" y="50%" width="15%" height="50%">`)
	lacks(t, "nothing at all", render(t, Graph{})+render(t, Graph{Days: []Day{{}}}), "NaN", "Inf")
}

func TestTable(t *testing.T) {
	two := []Column{{Name: "Name"}, {Name: "Address", Mono: true}}
	for name, table := range map[string]Table{
		"a row that is too short":       {Columns: two, Rows: []Row{{Cells: []templ.Component{Text("a")}}}},
		"a sum that is too long":        {Columns: two, Sum: []templ.Component{nil, nil, nil}},
		"buttons of a row without name": {Columns: two, Rows: []Row{{Cells: []templ.Component{nil, nil}, Acts: []Button{{Word: "Start"}}}}},
	} {
		if err := table.Render(t.Context(), io.Discard); err == nil {
			t.Errorf("%s was shown", name)
		}
	}
	long := "ssh-ed25519-AAAAC3NzaC1lZDI1NTE5"
	html := render(t, Table{Columns: two, Rows: []Row{
		{Of: "web-01", Cells: []templ.Component{Text("web-01"), Text("10.20.0.11")}, Acts: []Button{{Word: "Start", Look: Main, Post: Post{To: "/portal/start"}}}},
		{Cells: []templ.Component{Text("web-02"), Text(long)}},
	}})
	has(t, "rows", html, `<td class="mono whole" data-name="Address">10.20.0.11</td>`, `<td class="mono" data-name="Address">`+long+`</td>`,
		`<form method="post" action="/portal/start"><button class="plain">Start`, `<span class="hidden"> of web-01</span>`)
	lacks(t, "a table without buttons", render(t, Table{Columns: two}), "Actions")
}

func TestFrame(t *testing.T) {
	f := Frame{Title: "Machines", Here: "/portal/a", Menu: []Group{{Links: []Link{{"A", "/portal/a"}, {"B", "/portal/ab"}}}}, Places: Places{List: []Option{{"a", "Only one"}}}}
	html := render(t, f.With())
	has(t, "our name", html, "<!doctype html>", `<html lang="en">`, "<title>Machines · ProxCenter</title>", `<a href="/portal/a" aria-current="page">A</a>`, `<a href="/portal/ab">B</a>`)
	lacks(t, "nothing to choose", html, "<select", "/portal/look/", `rel="icon"`, "data-look")

	f.Look, f.Brand = Dark, Brand{Name: "Nordlicht", Logo: "/api/logo.png", Icon: "/api/icon.png", Color: "#FFCC00"}
	f.Places = Places{Here: "b", Post: Post{To: "/portal/vdc", Hidden: []Value{{"tenant", "acme"}}}, List: []Option{{"a", "One"}, {"b", "Two"}}}
	html = render(t, f.With())
	has(t, "a provider", html, `<html lang="en" data-look="dark">`, "Machines · Nordlicht", `<img src="/api/logo.png" alt="Nordlicht">`, `<link rel="icon" href="/api/icon.png">`,
		`<link rel="stylesheet" href="/portal/look/ffcc00.css">`, `<option value="b" selected>Two</option>`, `<input type="hidden" name="tenant" value="acme">`)
	if strings.Index(html, "/portal/look/") < strings.Index(html, "portal.css") {
		t.Error("the color comes before the stylesheet, which overrules it")
	}

	f.Look, f.Brand = `"><script>`, Brand{Logo: "javascript:go()", Icon: "https://a.example/a.png", Color: "red;}"}
	lacks(t, "nonsense", render(t, f.With()), "javascript:", "data-look", "/portal/look/", "<script>")
}

func TestLinksStayHere(t *testing.T) {
	for _, to := range []string{"javascript:go()", "JavaScript:go()", " javascript:go()", "java\tscript:go()", "data:text/html,a"} {
		html := render(t, Button{Word: "a", To: to}) + render(t, Name(to, "a", "")) + render(t, Button{Word: "a", Post: Post{To: to}}) + render(t, Head{Back: Link{"a", to}})
		if n := strings.Count(html, "about:invalid"); n != 4 {
			t.Errorf("%q: %s", to, html)
		}
	}
}

func TestSecretsStayAway(t *testing.T) {
	for _, f := range []Field{{Secret: true}, {Type: "password"}, {Secret: true, Lines: 3}, {Secret: true, Error: "Too short."}} {
		f.Name, f.Label, f.Value = "key", "Key", "hunter2"
		lacks(t, "a secret", render(t, f), "hunter2")
	}
	has(t, "a key", render(t, Field{Name: "key", Secret: true, Lines: 3}), `autocomplete="off"`)
}

func TestFocus(t *testing.T) {
	wrong := templ.Join(Field{Name: "a"}, Field{Name: "b", Error: "No."}, Pick{Name: "c", Error: "No.", Choices: []Choice{{Value: "1"}, {Value: "2"}}})
	page := func(inside templ.Component) string {
		var b strings.Builder
		if err := (Alone{Title: "A"}).With().Render(templ.WithChildren(t.Context(), inside), &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	html := page(wrong)
	if at := strings.Index(html, " autofocus"); strings.Count(html, " autofocus") != 1 || at < strings.Index(html, `name="b"`) || at > strings.Index(html, `name="c"`) {
		t.Errorf("the first wrong field has no focus: %s", html)
	}
	has(t, "a pick", page(Pick{Name: "c", Error: "No.", Choices: []Choice{{Value: "1"}, {Value: "2"}}}), `value="1" aria-describedby="c-e" autofocus>`)
	lacks(t, "nothing is wrong", page(Field{Name: "a"}), "autofocus")
}

func TestPart(t *testing.T) {
	has(t, "a part", render(t, Part{Title: "Size"}.With()), `<section class="part"><header><h2>Size</h2>`)
	has(t, "one with a wide table", render(t, Part{Title: "What ran", Wide: true}.With()), `<section class="part wide">`)
}

func TestQuestion(t *testing.T) {
	q := Question{Title: "Delete web-01?", Do: Button{Word: "Delete web-01", Look: Danger}, Name: "web-01"}
	html := render(t, q.With())
	has(t, "a deletion", html, `<h2>Your answer</h2>`, `<button class="danger">Delete web-01</button>`, `<input id="name" name="name"`, "Type web-01 to go on.", " required")
	lacks(t, "a deletion", html, "What changes", "Nothing was changed")
	q.Mistyped = true
	has(t, "another name", render(t, q.With()), "This is another name. Nothing was changed.", `aria-invalid="true"`)
	html = render(t, Question{Name: "ann@example.com", Mistyped: true}.With())
	has(t, "an account", html, `<label for="name">Address</label>`, "This is another address. Nothing was changed.")
	has(t, "the usual button", render(t, Question{Do: Button{Word: "Block it"}}.With()), `<button class="main">Block it</button>`)
}

func TestLive(t *testing.T) {
	has(t, "nothing goes on", render(t, Live{ID: "work"}.With()), `<div id="work" data-live="15">`)
	has(t, "something goes on", render(t, Live{ID: "work", Busy: true}.With()), `<div id="work" data-live="3">`)
	has(t, "it is over", render(t, Live{ID: "work", Over: true}.With()), `<div id="work">`)
	has(t, "a question", render(t, Button{Word: "Delete", To: "/portal/a", Asks: true}), `href="/portal/a" data-ask>`)
	lacks(t, "a page", render(t, Button{Word: "Open", To: "/portal/a"}), "data-ask")
}

func TestTime(t *testing.T) {
	at := time.Date(2026, 12, 24, 23, 5, 0, 0, time.FixedZone("CET", 3600))
	if html := render(t, Time(at)); html != `<time datetime="2026-12-24T22:05:00Z">24 December 2026, 22:05 UTC</time>` {
		t.Error(html)
	}
	has(t, "no time", render(t, Time{}), "not known")
}

func TestPages(t *testing.T) {
	if html := render(t, Pages{From: 1, To: 7, Of: 7}); html != "" {
		t.Errorf("everything is on one page: %s", html)
	}
	first := render(t, Pages{From: 1, To: 50, After: "/portal/a?page=2&q=b"})
	has(t, "the first page", first, "1 to 50<", `href="/portal/a?page=2&amp;q=b">Next</a>`)
	lacks(t, "the first page", first, "Previous")
}

// A long choice shows its first entries. The rest opens, and is open when what was
// chosen is in there.
func TestPick(t *testing.T) {
	four := func(chosen int) Pick {
		p := Pick{Name: "image", Label: "Image", Few: 2, Rest: "More images"}
		for i, word := range []string{"One", "Two", "Three", "Four"} {
			p.Choices = append(p.Choices, Choice{Value: fmt.Sprint(i), Word: word, Chosen: i == chosen})
		}
		return p
	}
	html := render(t, four(1))
	has(t, "a long choice", html, `<details class="more"><summary>More images (2)</summary>`, `id="image-3"`)
	if at := strings.Index(html, "<details"); at < strings.Index(html, "Two") || at > strings.Index(html, "Three") {
		t.Errorf("the rest begins at the wrong place: %s", html)
	}
	has(t, "chosen among the rest", render(t, four(3)), `<details class="more" open>`)
	p := four(0)
	p.Few = 3 // one more entry needs no fold
	lacks(t, "one more", render(t, p), "<details")
	p.Few, p.Choices[1].With = 0, Field{Name: "cores", Label: "Cores"}
	html = render(t, p)
	lacks(t, "a short choice", html, "<details")
	if at := strings.Index(html, `<div class="with">`); at < strings.Index(html, "Two</span>") || at > strings.Index(html, "Three") {
		t.Errorf("what belongs to a choice does not follow it: %s", html)
	}
}

// The parts of a page can be inside of one form.
func TestLongForm(t *testing.T) {
	html := render(t, Form{Long: true, Do: Button{Word: "Go on"}}.With())
	has(t, "a long form", html, `<form class="form long"`)
	lacks(t, "a usual form", render(t, Form{}.With()), "long")
}
