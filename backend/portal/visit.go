package portal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	tenancy "github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// visit is one request to a page. It knows who is there and what was typed, and
// it is the way to the routes, see ask. An area gets nothing else of the server.
type visit struct {
	*journey
	area *area    // whose page or part this is
	asks []string // the routes it may ask
}

// journey is what the parts of one page share.
type journey struct {
	p    *portal
	w    http.ResponseWriter
	r    *http.Request
	page *page
	who

	// title is what the tab says, and the heading of a page without a menu. It is
	// that of the area unless a page sets another.
	title string
	// no is why the last change was refused, while its form is shown again.
	no *problem

	form   url.Values // what was sent
	status int        // of the answer, when it is not 200
	to     string     // where to go instead of a page
	alone  bool       // the page has no menu

	file    []byte // to send instead of a page, see gives
	kind    string // of the file
	name    string // under which the browser stores it, when it should
	sockets bool   // the page opens a socket to this server

	ips sharedIPs // see publicips.go

	mu      sync.Mutex
	cookies []kept
	changed bool     // a route has changed something
	stop    *problem // nobody can go on without a sign-in, or a second factor
	told    bool     // the form says why it was refused
	fields  []string // those the form has
}

// maxForm is the most that a form may send. There are no uploads.
const maxForm = 1 << 20

// serve answers a request to a page.
func (p *portal) serve(w http.ResponseWriter, r *http.Request, a *area, g *page) error {
	v := &visit{&journey{p: p, w: w, r: r, page: g, title: a.title, alone: a.open}, a, g.asks}
	return v.answer(v.make())
}

func (v *visit) make() templ.Component {
	sent := v.r.Method == http.MethodPost
	if sent {
		if no := v.read(); no != nil {
			return v.failed(no)
		}
	}
	if !v.area.open {
		if instead, stop := v.enter(); stop {
			return instead
		}
	}
	if no := v.unpack(); no != nil {
		return v.failed(no)
	}
	switch {
	case sent:
		return v.page.send(v)
	case v.page.show == nil:
		return v.goTo(v.area.above(v.page, v.r.URL.EscapedPath()))
	}
	return v.page.show(v)
}

// read takes in the form.
func (v *visit) read() *problem {
	kind, _, _ := mime.ParseMediaType(v.r.Header.Get("Content-Type"))
	if kind != "application/x-www-form-urlencoded" {
		return &problem{status: http.StatusUnsupportedMediaType, say: "This was not sent by a form of the portal."}
	}
	var sent bytes.Buffer
	_, err := sent.ReadFrom(http.MaxBytesReader(v.w, v.r.Body, maxForm))
	if errors.As(err, new(*http.MaxBytesError)) {
		return &problem{status: http.StatusRequestEntityTooLarge, say: "This is too much for one form.", do: "Together, the fields of a form may have 1 MiB."}
	}
	if err != nil { // the server waits for a slow browser only so long, see backend/edge
		return &problem{status: http.StatusRequestTimeout, say: "The form did not arrive completely.", do: "Nothing was changed. Send it once more."}
	}
	values, err := url.ParseQuery(sent.String())
	if err != nil || strings.Contains(values.Encode(), "%00") { // the database takes no text with a zero byte
		return &problem{status: http.StatusBadRequest, say: "This form cannot be read."}
	}
	v.form = values
	return nil
}

// answer sends what came of a visit: a page, or where to go. A page is made
// completely before anything is sent, so nobody gets half of one.
func (v *visit) answer(contents templ.Component) error {
	if v.stop != nil {
		v.leaveFor(v.stop)
	}
	h := v.w.Header()
	guard(h)
	if v.sockets {
		h.Set("Content-Security-Policy", v.openTo())
	}
	if v.to != "" {
		v.sendCookies()
		h.Set("Location", v.to)
		v.w.WriteHeader(http.StatusSeeOther)
		return nil
	}
	if v.file != nil {
		v.sendCookies()
		h.Set("Content-Type", v.kind)
		if v.name != "" {
			h.Set("Content-Disposition", `attachment; filename="`+v.name+`"`)
		}
		_, _ = v.w.Write(v.file)
		return nil
	}
	said := v.noted()
	if v.alone {
		v.lookUp()
	}
	html, err := v.render(contents, said)
	if err == nil && v.no != nil && !v.saysAll() {
		// The first try showed what the form says of the refusal. The rest stands
		// above it now.
		html, err = v.render(contents, append(said, v.unsaid()...))
	}
	if v.r.Context().Err() != nil {
		return nil // nobody waits for it any more
	}
	if err != nil {
		return fmt.Errorf("make a page: %w", err)
	}
	v.sendCookies()
	h.Set("Content-Type", "text/html; charset=utf-8")
	if v.status == 0 {
		v.status = http.StatusOK
	}
	v.w.WriteHeader(v.status)
	_, _ = html.WriteTo(v.w)
	return nil
}

func (v *visit) render(contents templ.Component, said []ui.Note) (*bytes.Buffer, error) {
	html := &bytes.Buffer{}
	if v.alone {
		return html, v.outside(contents, said).Render(v.r.Context(), html)
	}
	return html, v.inside(contents, said).Render(v.r.Context(), html)
}

// param returns a parameter of the address.
func (v *visit) param(name string) string { return v.r.PathValue(name) }

// query returns a value of the address, such as that of a ui.Search.
func (v *visit) query(name string) string { return v.r.URL.Query().Get(name) }

// here is the address of this page, as it was opened.
func (v *visit) here() string {
	if v.r.Method == http.MethodPost {
		if v.page.show == nil {
			return v.area.above(v.page, v.r.URL.EscapedPath())
		}
		return v.r.URL.EscapedPath()
	}
	return v.r.URL.RequestURI()
}

// typed returns a value of the form.
func (v *visit) typed(name string) string { return v.form.Get(name) }

// lines is typed for a box with several lines. A browser ends them as Windows does.
func (v *visit) lines(name string) string {
	return strings.ReplaceAll(v.typed(name), "\r\n", "\n")
}

// chosen returns the values of a pick with many.
func (v *visit) chosen(name string) []string { return v.form[name] }

// number returns a value of the form as a number, for a route that wants one. Any
// other text goes there as it is, so that the route says what is wrong with it.
func (v *visit) number(name string) any {
	text := strings.TrimSpace(v.typed(name))
	if n, err := strconv.ParseFloat(text, 64); err == nil && !math.IsInf(n, 0) && !math.IsNaN(n) {
		return n
	}
	if text == "" {
		return nil
	}
	return text
}

// sends is what a form or a button carries, besides what a person types. to is the
// address of a page with send, and empty for this one. Each form names the tenant
// and, as "in", the virtual datacenter it was made for, because another tab can
// change where a person works. It also names the person, because somebody else can
// sign in there meanwhile. The names tenant, person, in, vdc, key, seen and again are
// taken.
func (v *visit) sends(to string, hidden ...ui.Value) ui.Post {
	if to == "" {
		to = v.r.URL.EscapedPath()
	}
	from := []ui.Value{{Name: "tenant", Value: v.tenant.ID}, {Name: "person", Value: v.person.ID}}
	if v.vdc.ID != "" {
		from = append(from, ui.Value{Name: "in", Value: v.vdc.ID})
	}
	return ui.Post{To: to, Hidden: append(from, hidden...)}
}

// saw is a value that a form carries of the thing it changes, so that nobody undoes what
// somebody else has done meanwhile. now is the one of now. After a refusal, and back from a
// second page, the form keeps the one that the person saw, until a page has shown them what
// is there now.
func (v *visit) saw(name, now string) ui.Value {
	if v.no != nil && v.no.kind != asChanged || v.no == nil && v.form.Has(name) {
		now = v.typed(name)
	}
	return ui.Value{Name: name, Value: now}
}

// makes is sends for what makes something. It has a key, so that a form that is
// sent twice makes one thing, see question.once.
func (v *visit) makes(to string, hidden ...ui.Value) ui.Post {
	return v.sends(to, append([]ui.Value{v.key()}, hidden...)...)
}

// key is that of the form, as long as it is of use, and otherwise a new one.
func (v *visit) key() ui.Value {
	if key := v.typed("key"); key != "" && (v.no == nil || !v.no.used) {
		return ui.Value{Name: "key", Value: key}
	}
	return newKey()
}

// field is a field of a form. Give it the value that holds now. After a refusal
// it has what was typed and what was wrong with it, and when somebody changed the
// thing meanwhile, also the value of now. It is called as the route calls it.
func (v *visit) field(f ui.Field) ui.Field {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.form == nil {
		return f
	}
	typed := v.form.Get(f.Name)
	if v.no != nil {
		v.fields = append(v.fields, f.Name)
		if f.Error == "" {
			f.Error = v.no.fields[f.Name]
		}
		if v.no.kind == asChanged && typed != f.Value && !f.Secret {
			f.Hint = strings.TrimSpace("Now it is " + word(f) + ". " + f.Hint)
		}
	}
	f.Value = typed
	return f
}

// word is a value as a person knows it.
func word(f ui.Field) string {
	for _, o := range f.Options {
		if o.Value == f.Value {
			return "“" + o.Word + "”"
		}
	}
	if f.Value == "" {
		return "empty"
	}
	return "“" + f.Value + "”"
}

// pick is field for a choice with explanations.
func (v *visit) pick(p ui.Pick) ui.Pick {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.form == nil {
		return p
	}
	p.Choices = slices.Clone(p.Choices)
	for i, c := range p.Choices {
		p.Choices[i].Chosen = slices.Contains(v.form[p.Name], c.Value)
	}
	if v.no != nil {
		v.fields = append(v.fields, p.Name)
		if p.Error == "" {
			p.Error = v.no.fields[p.Name]
		}
	}
	return p
}

// wrong is what the route said about all of a form. Give it to ui.Form.
func (v *visit) wrong() string {
	if v.no == nil {
		return ""
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.told = true
	return v.no.whole()
}

// named reports whether the name was typed that a ui.Question asks for. If not,
// the page is shown again, with v.mistyped.
func (v *visit) named(name string) bool {
	if name != "" && strings.TrimSpace(v.typed("name")) == name {
		return true
	}
	v.status = http.StatusUnprocessableEntity
	return false
}

// mistyped is for the field of the same name in ui.Question.
func (v *visit) mistyped() bool { return v.r.Method == http.MethodPost && v.no == nil }

// fingerprint tells one content of a thing from another in a form.
func fingerprint(of []byte) string {
	sum := sha256.Sum256(of)
	return hex.EncodeToString(sum[:8])
}

// question is a ui.Question with what was wrong with the last answer to it.
func (v *visit) question(q ui.Question) ui.Question {
	q.Wrong, q.Mistyped = v.wrong(), v.mistyped()
	return q
}

// goTo leads to another page of the portal.
func (v *visit) goTo(to string) templ.Component {
	v.to = within(to)
	return nil
}

// gives answers with a file instead of a page.
func (v *visit) gives(kind string, file []byte) templ.Component {
	v.kind, v.file = kind, file
	return nil
}

// saves is gives for a file that a browser stores. The name has letters, digits, dots
// and dashes.
func (v *visit) saves(name, kind string, file []byte) templ.Component {
	v.name = name
	return v.gives(kind, file)
}

// live reports whether the script reads the page again to keep it fresh, see
// ui.Live, or to show a question on top of another page. Then what takes long can be
// left out, unless it is in such a part.
func (v *visit) live() bool { return v.r.Header.Get("X-Portal-Live") != "" }

// done leads to a page after a change, and says there what was started and how it
// goes on.
func (v *visit) done(to, said, more string) templ.Component {
	v.note(ui.Note{Kind: ui.On, Title: said, Text: more})
	return v.goTo(to)
}

// within returns an address of the portal, and that of the first page for any
// other. It is for addresses that come from outside.
func within(to string) string {
	path, _, _ := strings.Cut(to, "?")
	u, err := url.Parse(to)
	if err != nil || u.IsAbs() || u.Host != "" || u.Fragment != "" ||
		path != home && !strings.HasPrefix(path, home+"/") || strings.Contains(path, "//") ||
		strings.ContainsFunc(to, func(r rune) bool { return r <= ' ' || r == '\\' || r == 0x7f }) ||
		slices.ContainsFunc(strings.Split(u.Path, "/"), func(part string) bool { return part == "." || part == ".." }) {
		return home
	}
	return to
}

// changes says that something was changed, so that nothing on this page claims
// the contrary.
func (v *visit) changes() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.changed = true
}

// kept is a cookie on its way to the browser.
type kept struct {
	*http.Cookie
	line string
}

// keep takes over the cookies of an answer. Of several with one name, the last
// one counts.
func (v *visit) keep(lines ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, line := range lines {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			continue
		}
		if i := slices.IndexFunc(v.cookies, func(k kept) bool { return k.Name == c.Name }); i >= 0 {
			v.cookies[i] = kept{c, line}
		} else {
			v.cookies = append(v.cookies, kept{c, line})
		}
	}
}

// withCookies is the request with the cookies as they are now, so that a route
// sees what the one before it has set.
func (v *visit) withCookies() *http.Request {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cookies) == 0 {
		return v.r
	}
	var all []string
	for _, c := range v.r.Cookies() {
		if !slices.ContainsFunc(v.cookies, func(k kept) bool { return k.Name == c.Name }) {
			all = append(all, c.Name+"="+c.Value)
		}
	}
	for _, k := range v.cookies {
		if k.MaxAge >= 0 {
			all = append(all, k.Name+"="+k.Value)
		}
	}
	r := v.r.WithContext(v.r.Context())
	r.Header = v.r.Header.Clone()
	r.Header.Set("Cookie", strings.Join(all, "; "))
	return r
}

func (v *visit) sendCookies() {
	for _, k := range v.cookies {
		if k.Name == tenancy.ContextCookie && v.live() {
			continue // it was for the routes of this page. Nobody opened anything.
		}
		v.w.Header().Add("Set-Cookie", k.line)
	}
}

// cookie returns one that the portal set, or "".
func (v *visit) cookie(name string) string {
	c, err := v.r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// setCookie keeps a value in the browser, where no script reads it. Without a
// value it goes away.
func (v *visit) setCookie(name, value, path string, life time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: v.secure(), MaxAge: int(life.Seconds())}
	if value == "" {
		c.MaxAge = -1
	}
	v.keep(c.String())
}

// secure reports whether the browser uses https.
func (v *visit) secure() bool {
	proto, _, _ := strings.Cut(v.r.Header.Get("X-Forwarded-Proto"), ",")
	return v.r.TLS != nil || strings.EqualFold(strings.TrimSpace(proto), "https") || strings.HasPrefix(v.p.public, "https://")
}

const (
	noteCookie = "pc_portal_note"
	noteLife   = time.Minute
)

// note leaves a line for the next page. It can repeat what somebody typed, and a browser
// takes only so much in a cookie.
func (v *visit) note(n ui.Note) {
	sealed, err := v.p.seal(noteCookie, map[string]any{"kind": string(n.Kind), "title": cut(n.Title, 200), "text": cut(n.Text, 500)}, noteLife)
	if err != nil {
		v.p.log.Error("cannot keep a line for the next page", "error", err)
		return
	}
	v.setCookie(noteCookie, sealed, home, noteLife)
}

// cut shortens a text to a number of characters.
func cut(text string, most int) string {
	if all := []rune(text); len(all) > most {
		return string(all[:most-1]) + "…"
	}
	return text
}

// noted returns the line that the page before left, and forgets it.
func (v *visit) noted() []ui.Note {
	sealed := v.cookie(noteCookie)
	if sealed == "" || v.live() { // it is for the page that somebody opens next
		return nil
	}
	if !slices.ContainsFunc(v.cookies, func(k kept) bool { return k.Name == noteCookie }) {
		v.setCookie(noteCookie, "", home, 0)
	}
	claims, err := v.p.unseal(noteCookie, sealed)
	if err != nil {
		return nil
	}
	text := func(name string) string { s, _ := claims[name].(string); return s }
	return []ui.Note{{Kind: ui.Kind(text("kind")), Title: text("title"), Text: text("text"), New: true}}
}

// origin is the address of the server, as somebody types it into the app.
func (v *visit) origin() string {
	if all := v.publicly(""); all != "" {
		return all
	}
	if v.secure() {
		return "https://" + v.r.Host
	}
	return "http://" + v.r.Host
}
