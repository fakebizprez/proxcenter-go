package portaltest

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui/uitest"
)

// Browser is where somebody opens pages. It keeps cookies, runs no script, and
// does nothing that a page has no link or button for.
type Browser struct {
	s      *Stage
	client *http.Client
	// From is the address the server sees, through a proxy on the same computer.
	From string

	header http.Header // of the next request
	stay   bool        // it does not go where an answer leads
	sent   string      // what led to the next address, as Sec-Fetch-Site says it. Empty is somebody who typed it.
}

// Nobody returns a browser without a sign-in.
func (s *Stage) Nobody() *Browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		s.Fatal(err)
	}
	return &Browser{s: s, From: "192.0.2.7", client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// SetCookie puts a cookie into the browser.
func (b *Browser) SetCookie(c *http.Cookie) { b.client.Jar.SetCookies(b.site(), []*http.Cookie{c}) }

// Cookie returns the value of a cookie, or "".
func (b *Browser) Cookie(name string) string {
	for _, c := range b.client.Jar.Cookies(b.site()) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *Browser) site() *url.URL {
	u, err := url.Parse(b.s.URL + "/portal")
	if err != nil {
		b.s.Fatal(err)
	}
	return u
}

// Open goes to an address and from there wherever it leads.
func (b *Browser) Open(address string) *Page {
	b.s.Helper()
	return b.follow("GET", address, nil)
}

// Lured goes to an address as a link on a page of another site does.
func (b *Browser) Lured(address string) *Page {
	b.s.Helper()
	b.sent, b.header = "cross-site", http.Header{"Referer": {"https://evil.example/"}}
	defer func() { b.header = nil }()
	return b.follow("GET", address, nil)
}

// Refresh reads a page again as the script does to keep a part of it fresh.
func (b *Browser) Refresh(address string) *Page {
	b.s.Helper()
	b.sent, b.header = "same-origin", http.Header{"X-Portal-Live": {"1"}}
	defer func() { b.header = nil }()
	return b.follow("GET", address, nil)
}

// Refresh is that for a page that is open. The script also says which virtual
// datacenter the page is about.
func (p *Page) Refresh() *Page {
	p.b.s.Helper()
	p.b.sent, p.b.header = "same-origin", http.Header{"X-Portal-Live": {"1"}}
	for n := range p.root.Descendants() {
		if in := attr(n, "data-in"); n.Data == "main" && in != "" {
			p.b.header.Set("X-Portal-In", url.PathEscape(in))
		}
	}
	defer func() { p.b.header = nil }()
	return p.b.follow("GET", p.Address, nil)
}

// Page is what somebody sees.
type Page struct {
	b       *Browser
	root    *html.Node
	Status  int
	Address string   // where it ended. One of another site is not opened.
	Trail   []string // the addresses on the way there
	Header  http.Header
	HTML    string
	Text    string // the words of it
}

func (b *Browser) follow(method, address string, form url.Values) *Page {
	b.s.Helper()
	sent, site := method == "POST", cmp.Or(b.sent, "none")
	if b.sent = ""; sent {
		site = "same-origin"
	}
	var trail []string
	for range 10 {
		body := io.Reader(nil)
		if method == "POST" {
			body = strings.NewReader(form.Encode())
		}
		r, err := http.NewRequestWithContext(b.s.Context(), method, b.s.URL+address, body)
		if err != nil {
			b.s.Fatal(err)
		}
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
		r.Header.Set("X-Forwarded-For", b.From)
		r.Header.Set("Sec-Fetch-Site", site)
		maps.Copy(r.Header, b.header)
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", b.s.URL)
		}
		res, err := b.client.Do(r)
		if err != nil {
			b.s.Fatal(err)
		}
		raw, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			b.s.Fatal(err)
		}
		p := &Page{b: b, Status: res.StatusCode, Address: address, Trail: trail, Header: res.Header, HTML: string(raw)}
		to := res.Header.Get("Location")
		if b.stay {
			return p
		}
		if to == "" {
			b.look(p)
			return p
		}
		if strings.HasPrefix(to, b.s.URL+"/") {
			to = strings.TrimPrefix(to, b.s.URL)
		}
		if !strings.HasPrefix(to, "/") {
			if sent {
				b.s.Errorf("the form at %s leads to %s, which a browser stops because of form-action", trail, to)
			}
			p.Address, p.Trail = to, append(trail, address)
			return p
		}
		trail, method, address = append(trail, address), "GET", to
	}
	b.s.Fatalf("the pages lead in a circle: %q", trail)
	return nil
}

// look checks what every page has to be.
func (b *Browser) look(p *Page) {
	b.s.Helper()
	root, err := html.Parse(strings.NewReader(p.HTML))
	if err != nil {
		b.s.Fatal(err)
	}
	p.root, p.Text = root, words(root)
	if p.Header.Get("Content-Disposition") != "" || !strings.HasPrefix(p.Address, "/portal") || strings.HasPrefix(p.Address, "/portal/static/") || strings.HasPrefix(p.Address, "/portal/look/") {
		return
	}
	for name, want := range map[string]string{"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY"} {
		if got := p.Header.Get(name); got != want {
			b.s.Errorf("%s: %s is %q, want %q", p.Address, name, got, want)
		}
	}
	if !strings.HasPrefix(p.Header.Get("Content-Security-Policy"), "default-src 'none'; script-src 'self'; style-src 'self';") {
		b.s.Errorf("%s: the policy is %q", p.Address, p.Header.Get("Content-Security-Policy"))
	}
	for _, wrong := range uitest.Check(p.HTML) {
		b.s.Errorf("%s: %s", p.Address, wrong)
	}
}

// Is checks the status of a page.
func (p *Page) Is(status int) *Page {
	p.b.s.Helper()
	if p.Status != status {
		p.b.s.Errorf("%s: %d, want %d: %s", p.Address, p.Status, status, p.Text)
	}
	return p
}

// At checks where the page is.
func (p *Page) At(address string) *Page {
	p.b.s.Helper()
	if p.Address != address {
		p.b.s.Errorf("the browser is at %s, want %s: %s", p.Address, address, p.Text)
	}
	return p
}

// Has checks that the page says something.
func (p *Page) Has(texts ...string) *Page {
	p.b.s.Helper()
	for _, text := range texts {
		if !strings.Contains(p.Text, text) {
			p.b.s.Errorf("%s does not say %q: %s", p.Address, text, p.Text)
		}
	}
	return p
}

// Lacks checks that the page does not say something, not even where nobody sees
// chance are ids, keys and numbers of errors that are made at random.
var chance = regexp.MustCompile(`\b([0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[A-Z2-7]{26}|[A-Z2-7]{8})\b`)

// Says reports whether a page has a text. A short one, such as 9000, can be a part of a
// random id by chance, and does not count there.
func Says(page, text string) bool {
	if len(text) < 6 {
		page = chance.ReplaceAllString(page, "")
	}
	return strings.Contains(page, text)
}

// it.
func (p *Page) Lacks(texts ...string) *Page {
	p.b.s.Helper()
	for _, text := range texts {
		if Says(p.Text, text) || Says(p.HTML, html.EscapeString(text)) {
			p.b.s.Errorf("%s says %q: %s", p.Address, text, p.Text)
		}
	}
	return p
}

// Title returns the heading.
func (p *Page) Title() string {
	for n := range p.root.Descendants() {
		if n.Data == "h1" {
			return words(n)
		}
	}
	return ""
}

// Menu returns the entries of the menu.
func (p *Page) Menu() (out []string) {
	for n := range p.root.Descendants() {
		if n.Data != "nav" {
			continue
		}
		for a := range n.Descendants() {
			if a.Data == "a" {
				out = append(out, words(a))
			}
		}
	}
	return out
}

// Follow opens a link by its words.
func (p *Page) Follow(link string) *Page {
	p.b.s.Helper()
	for n := range p.root.Descendants() {
		if n.Data == "a" && words(n) == link {
			p.b.sent = "same-origin"
			return p.b.follow("GET", p.b.at(p, attr(n, "href")), nil)
		}
	}
	p.b.s.Fatalf("%s has no link %q: %s", p.Address, link, p.Text)
	return nil
}

// at is where a link leads.
func (b *Browser) at(p *Page, href string) string {
	if href == "" {
		return p.Address
	}
	return strings.TrimPrefix(href, b.s.URL)
}

// Form returns what a form would send, by the words of its button: its hidden
// values and what stands in its fields. It is nil when there is no such button.
func (p *Page) Form(button string) url.Values {
	_, values := p.form(button)
	return values
}

func (p *Page) form(button string) (*html.Node, url.Values) {
	for n := range p.root.Descendants() {
		if n.Data != "form" {
			continue
		}
		var pressed *html.Node
		for b := range n.Descendants() {
			if b.Data == "button" && words(b) == button {
				pressed = b
			}
		}
		if pressed == nil {
			continue
		}
		values := url.Values{}
		if name := attr(pressed, "name"); name != "" {
			values.Add(name, attr(pressed, "value"))
		}
		for f := range n.Descendants() {
			name := attr(f, "name")
			switch {
			case name == "":
			case f.Data == "textarea":
				values.Add(name, raw(f)) // its lines matter
			case f.Data == "select":
				var first, chosen *html.Node
				for o := range f.Descendants() {
					if o.Data == "option" {
						if first == nil {
							first = o
						}
						if has(o, "selected") {
							chosen = o
						}
					}
				}
				if chosen == nil {
					chosen = first
				}
				if chosen != nil {
					values.Add(name, attr(chosen, "value"))
				}
			case f.Data == "input" && slices.Contains([]string{"checkbox", "radio"}, attr(f, "type")) && !has(f, "checked"):
			case f.Data == "input":
				values.Add(name, attr(f, "value"))
			}
		}
		return n, values
	}
	return nil, nil
}

// Press fills in a form and presses its button. typed are names of fields and what
// is typed into them, in turns.
func (p *Page) Press(button string, typed ...string) *Page {
	p.b.s.Helper()
	form, values := p.form(button)
	if form == nil {
		p.b.s.Fatalf("%s has no button %q: %s", p.Address, button, p.Text)
	}
	for i := 0; i+1 < len(typed); i += 2 {
		if !p.hasField(form, typed[i]) {
			p.b.s.Fatalf("the form of %q at %s has no field %q", button, p.Address, typed[i])
		}
		values.Set(typed[i], typed[i+1])
	}
	if attr(form, "method") != "post" {
		p.b.sent = "same-origin"
		return p.b.follow("GET", attr(form, "action")+"?"+values.Encode(), nil)
	}
	return p.b.follow("POST", p.b.at(p, attr(form, "action")), values)
}

// Offers checks that the page has these links or buttons, by their words.
func (p *Page) Offers(words ...string) *Page {
	p.b.s.Helper()
	for _, word := range words {
		if !p.offers(word) {
			p.b.s.Errorf("%s does not offer %q: %s", p.Address, word, p.Text)
		}
	}
	return p
}

// Withholds checks that the page has none of these links and buttons.
func (p *Page) Withholds(words ...string) *Page {
	p.b.s.Helper()
	for _, word := range words {
		if p.offers(word) {
			p.b.s.Errorf("%s offers %q: %s", p.Address, word, p.Text)
		}
	}
	return p
}

func (p *Page) offers(word string) bool {
	for n := range p.root.Descendants() {
		if (n.Data == "a" || n.Data == "button") && words(n) == word {
			return true
		}
	}
	return false
}

func (p *Page) hasField(form *html.Node, name string) bool {
	for n := range form.Descendants() {
		if attr(n, "name") == name && attr(n, "type") != "hidden" {
			return true
		}
	}
	return false
}

// Post sends a form that no page showed, as somebody does who tries what a page
// does not offer.
func (b *Browser) Post(address string, values ...string) *Page {
	b.s.Helper()
	form := url.Values{}
	for i := 0; i+1 < len(values); i += 2 {
		form.Add(values[i], values[i+1])
	}
	return b.follow("POST", address, form)
}

// PostOnly sends a form and does not go where the answer leads.
func (b *Browser) PostOnly(address string, form url.Values) {
	b.s.Helper()
	b.stay = true
	defer func() { b.stay = false }()
	b.follow("POST", address, form)
}

// String shows a page in an error.
func (p *Page) String() string { return fmt.Sprintf("%d %s: %s", p.Status, p.Address, p.Text) }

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

// inline are the elements that do not end a word.
var inline = []string{"a", "b", "code", "small", "span", "strong", "time"}

// words is the text of an element as it reads, with one space where there is any.
func words(n *html.Node) string {
	var all strings.Builder
	var add func(*html.Node)
	add = func(n *html.Node) {
		switch {
		case n.Type == html.TextNode:
			all.WriteString(n.Data)
		case n.Data == "title":
		default:
			apart := n.Type == html.ElementNode && !slices.Contains(inline, n.Data)
			if apart {
				all.WriteByte(' ')
			}
			for c := range n.ChildNodes() {
				add(c)
			}
			if apart {
				all.WriteByte(' ')
			}
		}
	}
	add(n)
	return strings.Join(strings.Fields(all.String()), " ")
}

// raw is the text of an element as it stands.
func raw(n *html.Node) string {
	var all strings.Builder
	for c := range n.Descendants() {
		if c.Type == html.TextNode {
			all.WriteString(c.Data)
		}
	}
	return all.String()
}

// Code is what an authenticator app shows for a secret now, or some steps of 30
// seconds later. The server takes each one only once.
func Code(secret string, steps int64) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		panic(err)
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, time.Now().Unix()/30+steps) // never fails
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}
