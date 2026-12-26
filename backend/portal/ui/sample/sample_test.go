package sample

import (
	"flag"
	"fmt"
	"math"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui/uitest"
)

var write = flag.String("write", "", "a folder to write the pages into, with the files they need")

// TestWrite puts the pages where a browser can show them.
func TestWrite(t *testing.T) {
	if *write == "" {
		t.Skip("only with -write")
	}
	put := func(path, text string) {
		path = filepath.Join(*write, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name := range Pages {
		put(name+".html", page(t, name))
	}
	for _, name := range []string{"portal.css", "portal.js", "next.woff2", "mono.woff2"} {
		w := httptest.NewRecorder()
		static.Serve(w, httptest.NewRequest("GET", "/", nil), path.Base(path.Dir(static.Address(name))), name)
		put(static.Address(name), w.Body.String())
	}
	color := static.ColorAddress(yellow.Color)
	w := httptest.NewRecorder()
	static.ServeColor(w, httptest.NewRequest("GET", "/", nil), path.Base(color))
	put(color, w.Body.String())
}

func page(t *testing.T, name string) string {
	t.Helper()
	var b strings.Builder
	if err := Pages[name].Render(t.Context(), &b); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b.String()
}

// TestLikeTheReference compares the pages with those that settled the look, in
// testdata. Ours may say more, for instance where a form goes, but nothing less.
func TestLikeTheReference(t *testing.T) {
	names, err := filepath.Glob("testdata/*.html")
	if err != nil || len(names) != 5 {
		t.Fatal(names, err)
	}
	for _, file := range names {
		reference, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSuffix(filepath.Base(file), ".html")
		for _, d := range differences(t, string(reference), page(t, name)) {
			t.Errorf("%s: %s", name, d)
		}
	}
}

// TestDifferences plants mistakes, so that the comparison is known to see them.
func TestDifferences(t *testing.T) {
	ours := page(t, "machines")
	reference, err := os.ReadFile("testdata/machines.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{`class="num"`, `class="number"`},
		{`>Running<`, `>Off<`},
		{`data-name="State"`, ``},
		{`<h1>`, `<h2>`},
		{`<span class="quiet">Shop front</span>`, ``},
		{`width="10"`, `width="8"`},
		{` aria-current="page"`, ``},
		{`<main id="main"`, `<main class="wrong" id="main"`},
		{`<table`, `<table title="more"`},
		{`href="#main"`, `href="/main"`},
	} {
		changed := strings.Replace(ours, change[0], change[1], 1)
		if changed == ours || len(differences(t, string(reference), changed)) == 0 {
			t.Errorf("%q instead of %q was not noticed", change[1], change[0])
		}
	}
}

func TestParts(t *testing.T) {
	for name := range Pages {
		for _, wrong := range uitest.Check(page(t, name)) {
			t.Errorf("%s: %s", name, wrong)
		}
	}
	parts := page(t, "parts")
	for what, text := range map[string]string{
		"escaped":              `&lt;script&gt;alert(&#34;no&#34;)&lt;/script&gt;`,
		"the hint and error":   `aria-describedby="name-h name-e"`,
		"what was typed":       "ssh-ed25519 AAAA\nssh-ed25519 BBBB</textarea>",
		"what was chosen":      `<option value="b" selected>`,
		"the tenant of a form": `<input type="hidden" name="tenant" value="acme">`,
	} {
		if !strings.Contains(parts, text) {
			t.Errorf("%s: %q is missing", what, text)
		}
	}
	for what, text := range map[string]string{"a secret came back": "never shown", "a figure is no number": "NaN", "markup": "<script>"} {
		if strings.Contains(parts, text) {
			t.Error(what)
		}
	}
	if n := strings.Count(parts, " autofocus"); n != 1 || !strings.Contains(parts[strings.Index(parts, `id="name"`):][:300], " autofocus") {
		t.Errorf("the first wrong field has no focus, or %d have it", n)
	}
}

// differences compares two pages element by element.
func differences(t *testing.T, reference, ours string) (found []string) {
	t.Helper()
	parse := func(page string) *html.Node {
		root, err := html.Parse(strings.NewReader(page))
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	var compare func(where string, a, b *html.Node)
	compare = func(where string, a, b *html.Node) {
		if len(found) > 20 {
			return
		}
		if a.Data == "button" && b.Data == "a" && strings.HasPrefix(attr(b, "class"), "button ") {
			// It leads to a page, which only shows in what it does.
			b = &html.Node{Type: b.Type, Data: a.Data, FirstChild: b.FirstChild, LastChild: b.LastChild, Attr: []html.Attribute{{Key: "class", Val: strings.TrimPrefix(attr(b, "class"), "button ")}}}
		}
		if a.Type != b.Type || a.Type != html.DocumentNode && a.Type != html.TextNode && a.Data != b.Data {
			found = append(found, fmt.Sprintf("%s: %q is %q", where, a.Data, b.Data))
			return
		}
		if a.Type == html.TextNode {
			if clean(a.Data) != clean(b.Data) {
				found = append(found, fmt.Sprintf("%s: %q is %q", where, clean(a.Data), clean(b.Data)))
			}
			return
		}
		if a.Type == html.ElementNode {
			where += " " + a.Data
			if class := attr(a, "class"); class != "" {
				where += "." + strings.Join(strings.Fields(class), ".")
			}
			for _, d := range attributes(a, b) {
				found = append(found, where+": "+d)
			}
		}
		as, bs := children(a), children(b)
		if a.Data == "p" && clean(text(a)) != clean(text(b)) {
			found = append(found, fmt.Sprintf("%s: %q is %q", where, clean(text(a)), clean(text(b))))
		}
		if len(as) != len(bs) {
			found = append(found, fmt.Sprintf("%s: has %q, not %q", where, list(bs), list(as)))
			return
		}
		for i := range as {
			compare(where, as[i], bs[i])
		}
	}
	compare("", parse(reference), parse(ours))
	return found
}

// more is what ours may have besides: what the reference had no need for, because
// it leads nowhere and sends nothing, and no script reads it again.
var more = []string{"data-in", "action", "method", "name", "value", "type", "id", "aria-describedby", "selected", "autocomplete"}

func attributes(a, b *html.Node) (found []string) {
	for _, want := range a.Attr {
		got := attr(b, want.Key)
		same := got == want.Val
		switch want.Key {
		case "class":
			x, y := strings.Fields(want.Val), strings.Fields(strings.ReplaceAll(got, "mono whole", "mono"))
			slices.Sort(x)
			slices.Sort(y)
			same = slices.Equal(x, y)
		case "href": // the pages of the reference are files
			same = got != "" && strings.HasPrefix(want.Val, "#m") == strings.HasPrefix(got, "#m")
		case "id", "for", "aria-describedby": // it has shorter names
			same = got != ""
		case "x", "y", "width", "height":
			same = same || near(want.Val, got)
		}
		if !same {
			found = append(found, fmt.Sprintf("%s is %q, not %q", want.Key, got, want.Val))
		}
	}
	for _, got := range b.Attr {
		if attr(a, got.Key) == "" && got.Val != "" && !slices.Contains(more, got.Key) {
			found = append(found, fmt.Sprintf("has %s=%q", got.Key, got.Val))
		}
	}
	return found
}

// near lets a drawing differ by less than anybody sees.
func near(a, b string) bool {
	x, err1 := strconv.ParseFloat(strings.TrimSuffix(a, "%"), 64)
	y, err2 := strconv.ParseFloat(strings.TrimSuffix(b, "%"), 64)
	return err1 == nil && err2 == nil && strings.HasSuffix(a, "%") == strings.HasSuffix(b, "%") && math.Abs(x-y) < .3
}

// children are those that show, so not the script. A span without a class only
// holds things together, and a form with nothing but a button is that button.
func children(n *html.Node) (out []*html.Node) {
	for c := range n.ChildNodes() {
		switch {
		case c.Type == html.CommentNode, c.Type == html.TextNode && clean(c.Data) == "", c.Data == "input" && attr(c, "type") == "hidden", c.Data == "script":
		case c.Data == "span" && c.FirstChild == nil:
		case c.Data == "span" && len(c.Attr) == 0:
			out = append(out, children(c)...)
		case c.Data == "form" && attr(c, "class") == "":
			if inside := children(c); len(inside) == 1 && inside[0].Data == "button" {
				out = append(out, inside[0])
				continue
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func text(n *html.Node) string {
	var b strings.Builder
	for c := range n.Descendants() {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
	}
	return b.String()
}

func clean(s string) string { return strings.Join(strings.Fields(s), " ") }

func list(nodes []*html.Node) (out []string) {
	for _, n := range nodes {
		out = append(out, clean(n.Data))
	}
	return out
}
