// Package uitest checks the pages of the portal for tests: that somebody who
// only hears a page can use it, that nothing in it is stopped by the policy of
// the browser, and that the rules of the look are kept.
package uitest

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

// Check returns what is wrong with a whole page. Call it for every page and
// every state of it that a test makes:
//
//	for _, wrong := range uitest.Check(page) {
//		t.Error(wrong)
//	}
func Check(page string) []string {
	root, err := html.Parse(strings.NewReader(page))
	if err != nil {
		return []string{err.Error()}
	}
	c := &check{ids: map[string]bool{}, labels: map[string]bool{}, described: map[string]bool{}}
	for n := range root.Descendants() {
		if n.Type == html.ElementNode {
			c.collect(n)
		}
	}
	for n := range root.Descendants() {
		if n.Type == html.ElementNode {
			c.element(n)
		}
	}
	c.nesting(page)
	if !c.language {
		c.say("the page has no language")
	}
	if !c.title {
		c.say("the page has no title")
	}
	if c.headings != 1 {
		c.say("there are %d headings of the page", c.headings)
	}
	if c.focus > 1 {
		c.say("%d elements want the focus", c.focus)
	}
	return c.found
}

type check struct {
	ids, labels, described map[string]bool // what is there, what has a label, and what explains a field
	language, title        bool
	headings, focus        int
	found                  []string
}

func (c *check) say(format string, about ...any) {
	c.found = append(c.found, fmt.Sprintf(format, about...))
}

// block has what ends a paragraph, though the page has not closed it.
var block = []string{"div", "dl", "fieldset", "form", "h2", "h3", "nav", "ol", "p", "section", "table", "ul"}

// nesting looks at the text of the page, because a browser repairs these
// mistakes in silence: the button of a form inside of another one would send the
// outer one.
func (c *check) nesting(page string) {
	var form, paragraph bool
	for tokens := html.NewTokenizer(strings.NewReader(page)); ; {
		switch tokens.Next() {
		case html.ErrorToken:
			return
		case html.StartTagToken:
			tag, _ := tokens.TagName()
			name := string(tag)
			if paragraph && slices.Contains(block, name) {
				c.say("<%s> is inside of a paragraph, which ends there", name)
				paragraph = false
			}
			if name == "form" && form {
				c.say("a form is inside of another one")
			}
			form, paragraph = form || name == "form", paragraph || name == "p"
		case html.EndTagToken:
			tag, _ := tokens.TagName()
			form, paragraph = form && string(tag) != "form", paragraph && string(tag) != "p"
		}
	}
}

func (c *check) collect(n *html.Node) {
	if id := attr(n, "id"); id != "" {
		if c.ids[id] {
			c.say("the id %q is there twice", id)
		}
		c.ids[id] = true
	}
	if n.Data == "label" && words(n) != "" {
		c.labels[attr(n, "for")] = true
	}
	for _, id := range strings.Fields(attr(n, "aria-describedby")) {
		c.described[id] = true
	}
	c.language = c.language || n.Data == "html" && attr(n, "lang") != ""
	c.title = c.title || n.Data == "title" && words(n) != ""
	if n.Data == "h1" {
		c.headings++
	}
	if has(n, "autofocus") {
		c.focus++
	}
}

func (c *check) element(n *html.Node) {
	for _, a := range n.Attr {
		switch {
		case a.Key == "style":
			c.say("%s has a style of its own", name(n, "style"))
		case strings.HasPrefix(a.Key, "on"):
			c.say("%s has a script of its own", name(n, a.Key))
		case a.Key == "else": // templ knows none among attributes, and writes the word
			c.say("%s has a mistake of its template", name(n, ""))
		case a.Key == "src" && n.Data != "a" || a.Key == "href" && n.Data == "link":
			if foreign(a.Val) {
				c.say("%s loads from another host", name(n, a.Key))
			}
		case a.Key == "action" || a.Key == "formaction":
			if foreign(a.Val) {
				c.say("%s sends to another host", name(n, ""))
			}
		}
	}
	for _, key := range []string{"for", "aria-describedby", "aria-labelledby", "aria-controls"} {
		if slices.ContainsFunc(strings.Fields(attr(n, key)), func(id string) bool { return !c.ids[id] }) {
			c.say("%s points to nothing", name(n, map[bool]string{true: "for", false: "id"}[key == "for"]))
		}
	}
	switch n.Data {
	case "style":
		c.say("%s is a style inside of the page", name(n, ""))
	case "script":
		if attr(n, "src") == "" {
			c.say("%s is a script inside of the page", name(n, ""))
		}
	case "img":
		if !has(n, "alt") {
			c.say("%s has no alt", name(n, "src"))
		}
		if strings.HasPrefix(attr(n, "src"), "about:") { // what templ makes of an address it does not trust
			c.say("%s shows nothing", name(n, "src"))
		}
	case "a":
		c.link(n)
	case "button":
		c.words(n, "id")
	case "input", "select", "textarea":
		c.field(n)
	case "td":
		c.cell(n)
	}
	if class(n, "error") && !c.described[attr(n, "id")] {
		c.say("%s is an error that belongs to no field", name(n, "id"))
	}
	if class(n, "state") {
		if !slices.ContainsFunc(slices.Collect(n.ChildNodes()), func(n *html.Node) bool { return n.Data == "svg" }) {
			c.say("%s is a state without a shape", name(n, ""))
		}
		if words(n) == "" {
			c.say("%s is a state without a word", name(n, ""))
		}
	}
}

func (c *check) link(n *html.Node) {
	to := attr(n, "href")
	scheme, _, _ := strings.Cut(to, ":")
	if id, here := strings.CutPrefix(to, "#"); here {
		if !c.ids[id] {
			c.say("%s points to nothing", name(n, "href"))
		}
	} else if to == "" || slices.Contains([]string{"javascript", "about", "data"}, strings.ToLower(scheme)) {
		c.say("%s leads nowhere", name(n, "href"))
	}
	c.words(n, "href")
}

// words looks at what a link or a button is called.
func (c *check) words(n *html.Node, key string) {
	if words(n) == "" && attr(n, "aria-label") == "" {
		c.say("%s has no words", name(n, key))
	}
	if above(n, func(n *html.Node) bool { return class(n, "row-acts") }) &&
		!slices.ContainsFunc(slices.Collect(n.ChildNodes()), func(n *html.Node) bool { return class(n, "hidden") && words(n) != "" }) {
		c.say("%s does not say of which row it is", name(n, key))
	}
}

func (c *check) field(n *html.Node) {
	kind := attr(n, "type")
	if n.Data == "input" && kind == "hidden" {
		return
	}
	inside := above(n, func(n *html.Node) bool { return n.Data == "label" && words(n) != "" })
	if !inside && !c.labels[attr(n, "id")] {
		c.say("%s has no label", name(n, "id"))
	}
	if kind == "password" && attr(n, "value") != "" {
		c.say("%s shows a password", name(n, "id"))
	}
	if attr(n, "aria-invalid") == "true" && attr(n, "aria-describedby") == "" {
		c.say("%s does not say what is wrong", name(n, "id"))
	}
}

// cell looks at what a phone shows: there the name of the column stands beside
// each cell but the first one.
func (c *check) cell(n *html.Node) {
	first := true
	for before := n.PrevSibling; before != nil; before = before.PrevSibling {
		first = first && before.Type != html.ElementNode
	}
	acts := slices.ContainsFunc(slices.Collect(n.ChildNodes()), func(n *html.Node) bool { return class(n, "row-acts") })
	if !first && !acts && n.FirstChild != nil && attr(n, "data-name") == "" && above(n, func(n *html.Node) bool { return class(n, "ledger") }) {
		c.say("%s has no name of its column", name(n, "id"))
	}
}

func foreign(address string) bool {
	return strings.HasPrefix(address, "//") || strings.Contains(address, "://")
}

func above(n *html.Node, is func(*html.Node) bool) bool {
	return slices.ContainsFunc(slices.Collect(n.Ancestors()), is)
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func has(n *html.Node, key string) bool {
	return slices.ContainsFunc(n.Attr, func(a html.Attribute) bool { return a.Key == key })
}

func class(n *html.Node, name string) bool {
	return n.Type == html.ElementNode && slices.Contains(strings.Fields(attr(n, "class")), name)
}

// words is the text of an element, and of the pictures in it.
func words(n *html.Node) string {
	var b strings.Builder
	for n := range n.Descendants() {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		} else if n.Data == "img" {
			b.WriteString(attr(n, "alt"))
		}
	}
	return strings.TrimSpace(b.String())
}

// name shows an element with one of its attributes.
func name(n *html.Node, key string) string {
	if has(n, key) {
		return fmt.Sprintf("<%s %s=%q>", n.Data, key, attr(n, key))
	}
	return "<" + n.Data + ">"
}
