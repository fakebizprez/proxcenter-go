// Package templates checks the templates of the portal. It imports none of
// them, so it can also write their generated code while that does not compile:
//
//	go test ./backend/portal/templates -update
package templates

import (
	"bytes"
	"flag"
	"go/format"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/a-h/templ"
	"github.com/a-h/templ/generator"
	"github.com/a-h/templ/parser/v2"
	"github.com/a-h/templ/parser/v2/visitor"
)

var update = flag.Bool("update", false, "write the generated code")

const root = ".." // the folder of the portal

func files(t *testing.T, end string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, end) {
			found = append(found, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestGenerated(t *testing.T) {
	templates := files(t, ".templ")
	if len(templates) == 0 {
		t.Fatal("no template found")
	}
	for _, path := range templates {
		code, err := generate(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		target := strings.TrimSuffix(path, ".templ") + "_templ.go"
		if *update {
			if err := os.WriteFile(target, code, 0o644); err != nil {
				t.Error(err)
			}
			continue
		}
		if there, err := os.ReadFile(target); err != nil || !bytes.Equal(there, code) {
			t.Errorf("%s is not what %s gives. Run: go test ./backend/portal/templates -update", target, filepath.Base(path))
		}
	}
	for _, path := range files(t, "_templ.go") {
		if !slices.Contains(templates, strings.TrimSuffix(path, "_templ.go")+".templ") {
			t.Errorf("%s has no template any more. Delete it.", path)
		}
	}
}

func generate(path string) ([]byte, error) {
	template, err := parser.Parse(path)
	if err != nil {
		return nil, err
	}
	name, err := filepath.Rel(root, path)
	if err != nil {
		return nil, err
	}
	var code bytes.Buffer
	if _, err := generator.Generate(template, &code, generator.WithVersion(templ.Version()), generator.WithFileName(filepath.ToSlash(name))); err != nil {
		return nil, err
	}
	return format.Source(code.Bytes())
}

// TestNothingUnescaped looks for every way around the escaping of templ, and
// for what the policy of the pages would stop in the browser.
func TestNothingUnescaped(t *testing.T) {
	for _, path := range slices.Concat(files(t, ".templ"), files(t, ".go")) {
		if strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, "_templ.go") {
			continue
		}
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range unescaped(t, path, string(source)) {
			t.Errorf("%s: %s", path, found)
		}
	}
	for source, want := range map[string]string{
		`<p>{ word }</p>`: "",
		`<p class={ "one", word }>on = style = 1</p>`:     "",
		`<script src={ word } defer></script>`:            "",
		`@templ.Raw(word)`:                                "templ.Raw",
		`<a href={ templ.SafeURL(word) }>a</a>`:           "templ.SafeURL",
		`<p style="color: red">a</p>`:                     "the attribute style",
		`<p if word != "" { style={ word } }>a</p>`:       "the attribute style",
		`<p onclick="go()">a</p>`:                         "the attribute onclick",
		`<iframe srcdoc={ word }></iframe>`:               "the attribute srcdoc",
		`<p { templ.Attributes{"title": word}... }>a</p>`: "attributes that nobody can see here",
		`<p { word }="a">a</p>`:                           "attributes that nobody can see here",
		`<style>p { color: red }</style>`:                 "an inline style",
		`<script>go()</script>`:                           "an inline script",
		`<!-- a -->`:                                      "a comment that everybody can read",
	} {
		got := strings.Join(unescaped(t, "planted.templ", "package a\n\ntempl a(word string) {\n\t"+source+"\n}\n"), ", ")
		if got != want {
			t.Errorf("%s: found %q, not %q", source, got, want)
		}
	}
	for source, want := range map[string]string{
		"css a() {\n\tcolor: red;\n}\n":                 "a css block",
		"script a() {\n\tgo()\n}\n":                     "a script block",
		"var a = templ.ComponentFunc(nil)\n":            "templ.ComponentFunc",
		"var a = template.HTML(\"<p>\")\n":              "template.HTML",
		"var a = templ.KV(\"templ.Raw is no\", true)\n": "templ.Raw",
	} {
		if got := strings.Join(unescaped(t, "planted.templ", "package a\n\n"+source), ", "); got != want {
			t.Errorf("%s: found %q, not %q", source, got, want)
		}
	}
}

// around are the functions and types that write text as it is.
var around = regexp.MustCompile(`\btempl\.(Raw|SafeURL|SafeCSS\w*|SafeClass|ComponentFunc|ComponentScript|ComponentCSSClass|FromGoHTML|JS\w+|WithNonce)\b|\btemplate\.\w+`)

func unescaped(t *testing.T, path, source string) []string {
	found := around.FindAllString(source, -1)
	if !strings.HasSuffix(path, ".templ") {
		return found
	}
	template, err := parser.ParseString(source)
	if err != nil {
		t.Fatalf("%s: %v\n%s", path, err, source)
	}
	add := func(what string) error {
		found = append(found, what)
		return nil
	}
	name := func(key parser.AttributeKey) error {
		switch name := strings.ToLower(key.String()); {
		case name == "style" || name == "srcdoc" || strings.HasPrefix(name, "on"):
			return add("the attribute " + name)
		}
		if _, ok := key.(parser.ConstantAttributeKey); !ok {
			return add("attributes that nobody can see here")
		}
		return nil
	}
	look := visitor.New()
	look.CSSTemplate = func(*parser.CSSTemplate) error { return add("a css block") }
	look.ScriptTemplate = func(*parser.ScriptTemplate) error { return add("a script block") }
	look.HTMLComment = func(*parser.HTMLComment) error { return add("a comment that everybody can read") }
	look.SpreadAttributes = func(*parser.SpreadAttributes) error { return add("attributes that nobody can see here") }
	look.BoolConstantAttribute = func(a *parser.BoolConstantAttribute) error { return name(a.Key) }
	look.ConstantAttribute = func(a *parser.ConstantAttribute) error { return name(a.Key) }
	look.BoolExpressionAttribute = func(a *parser.BoolExpressionAttribute) error { return name(a.Key) }
	look.ExpressionAttribute = func(a *parser.ExpressionAttribute) error { return name(a.Key) }
	inline := look.RawElement
	look.RawElement = func(e *parser.RawElement) error {
		_ = add("an inline " + e.Name)
		return inline(e)
	}
	script := look.ScriptElement
	look.ScriptElement = func(e *parser.ScriptElement) error {
		if len(e.Contents) > 0 {
			_ = add("an inline script")
		}
		return script(e)
	}
	if err := template.Visit(look); err != nil {
		t.Fatal(err)
	}
	return found
}
