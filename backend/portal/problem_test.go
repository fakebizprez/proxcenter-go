package portal

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"github.com/a-h/templ"
	"golang.org/x/net/html"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// around puts parts into one that holds something, as a template does.
func around(outer templ.Component, inner ...templ.Component) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		return outer.Render(templ.WithChildren(ctx, templ.Join(inner...)), w)
	})
}

// hidden returns what the first form of a page carries besides its fields.
func hidden(t *testing.T, page string) url.Values {
	t.Helper()
	root, err := html.Parse(strings.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	attr := func(n *html.Node, key string) string {
		for _, a := range n.Attr {
			if a.Key == key {
				return a.Val
			}
		}
		return ""
	}
	for n := range root.Descendants() {
		if n.Data != "form" {
			continue
		}
		out := url.Values{}
		for in := range n.Descendants() {
			if in.Data == "input" && attr(in, "type") == "hidden" {
				out.Add(attr(in, "name"), attr(in, "value"))
			}
		}
		return out
	}
	return nil
}

// TestProblem has a case for each line of the table in docs/portal.md. The page
// asks for one value to show and has a form that changes something.
func TestProblem(t *testing.T) {
	const secret = "typed-secret"
	var (
		status int
		body   string
		header = http.Header{}
		bodies []string // that the change got
		keys   []string
		now    = "4"
	)
	answer := func(c *api.Call) error {
		for name, values := range header {
			c.W.Header()[name] = values
		}
		c.W.Header().Set("Content-Type", "application/json")
		c.W.WriteHeader(status)
		_, _ = io.WriteString(c.W, body)
		return nil
	}
	form := func(v *visit) templ.Component {
		made, no := ask[struct{ Cores string }](v, get("/api/v1/now"))
		if no != nil {
			return no
		}
		v.title = "Change the size"
		return around(ui.Form{Post: v.makes(""), Wrong: v.wrong(), Do: ui.Button{Word: "Change"}}.With(),
			v.field(ui.Field{Name: "cores", Label: "Cores", Value: made.Cores}),
			v.field(ui.Field{Name: "password", Label: "Password", Secret: true}),
			v.pick(ui.Pick{Name: "disk", Label: "Disk", Choices: []ui.Choice{{Value: "fast", Word: "Fast", Chosen: true}, {Value: "large", Word: "Large"}}}))
	}
	send := func(v *visit) templ.Component {
		if _, no := ask[none](v, post("/api/v1/change").with(map[string]any{"cores": v.number("cores"), "password": v.typed("password"), "seen": v.typed("seen")}).once()); no != nil {
			return v.again(no)
		}
		return v.done("/portal/size", "The size is being changed.", "")
	}
	asks := []string{"GET /api/v1/now", "POST /api/v1/change"}
	s := newStage(t,
		area{path: "size", title: "Sizes", open: true, pages: []page{{show: form, send: send, asks: asks}, {at: "press", send: send, asks: asks}},
			words: map[string]words{"PUBLIC_ADDRESS": {say: "This machine has a public address.", do: "Take it off first."}, "ONLY_DO": {do: "Do this."},
				"too few": {field: "cores", say: "Take more.", do: "Two at least."}, "NO_SUCH_FIELD": {field: "network", say: "Choose one."}, "TOO_MANY_LETTERS": {say: "Too many letters."}}},
		area{path: "reads", title: "Reading", open: true, pages: []page{
			{show: func(v *visit) templ.Component {
				_, no := ask[none](v, get("/api/v1/read"))
				if no == nil {
					return ui.Text("It was read.")
				}
				return templ.Join(no, ui.Text("The rest of the page."))
			}, asks: []string{"GET /api/v1/read"}},
			{at: "one", show: func(v *visit) templ.Component {
				_, no := ask[none](v, get("/api/v1/read"))
				return v.failed(no)
			}, asks: []string{"GET /api/v1/read"}},
		}})
	s.route("GET", "/api/v1/now", func(c *api.Call) error { return c.JSON(200, map[string]string{"cores": now}) })
	s.route("GET", "/api/v1/read", answer)
	s.route("POST", "/api/v1/change", func(c *api.Call) error {
		sent, _ := io.ReadAll(c.R.Body)
		bodies, keys = append(bodies, string(sent)), append(keys, c.R.Header.Get("Idempotency-Key"))
		return answer(c)
	})

	const unchanged, formAgain = "Nothing was changed.", `name="cores" value="8"`
	type wants struct {
		status  int
		body    string
		header  string // Retry-After
		has     []string
		hasNot  []string
		to      string // where the page leads
		sends   string // what the button of the page is called that sends the form once more
		newKey  bool   // with another key
		address string // /portal/size when empty
	}
	for name, tt := range map[string]wants{
		"401":                  {status: 401, body: `{"error":"Not authenticated"}`, to: "/portal/sign-in?to=%2Fportal%2Fsize&stay=1"},
		"403, a second factor": {status: 403, body: `{"error":"ENROLLMENT_REQUIRED","redirect":"/profile/2fa/enrollment"}`, to: "/portal/second-factor?to=%2Fportal%2Fsize"},
		"403, a right": {status: 403, body: `{"error":"Permission denied: vm.config"}`,
			has: []string{"Your role does not allow this", "Modify VM configuration", "(vm.config)", "“People”", unchanged}, hasNot: []string{"<form"}},
		"403, a right without words": {status: 403, body: `{"error":"Permission denied: x.y"}`, has: []string{"the right x.y."}},
		"403, something else":        {status: 403, body: `{"error":"vDC not accessible"}`, has: []string{"You may not do this", "vDC not accessible.", unchanged}},
		"404":                        {status: 404, body: `{"error":"Guest not found"}`, has: []string{"This is gone, or it is not yours", `<a href="/portal/size">Sizes</a>`}, hasNot: []string{unchanged, "<form"}},
		"422 with fields": {status: 422, body: `{"error":"Validation failed","details":{"fieldErrors":{"cores":["Too big: expected number to be <=128"],"password":["too short"]},"formErrors":[]}}`,
			has: []string{formAgain, `id="cores-e">Too big: expected number to be &lt;=128.</p>`, `id="password-e">Too short.</p>`, `aria-describedby="cores-e" autofocus`}, hasNot: []string{"Validation failed", `role="alert"`}},
		"400 with a field that the form lacks": {status: 400, body: `{"error":"Validation failed","details":{"fieldErrors":{"network":["Required"],"cores":[]},"formErrors":["choose one of them"]}}`,
			has: []string{formAgain, "Choose one of them.", "network: The server refused this (Required)."}},
		"400 with other words": {status: 400, body: `{"error":"memory must be a multiple of 4"}`, has: []string{formAgain, "Memory must be a multiple of 4.", `role="alert"`}, hasNot: []string{unchanged, "autofocus"}},
		"409 with other words": {status: 409, body: `{"error":"Guest 105 exists"}`, has: []string{formAgain, "Guest 105 exists."}, hasNot: []string{unchanged}},
		"409 without words":    {status: 409, body: `{}`, has: []string{formAgain, "did not say why"}},
		"409 with violations": {status: 409, body: `{"error":"Quota exceeded","violations":["RAM: 60.5 GB/64.0 GB used, +8.0 GB requested exceeds quota","VMs: 20/20 used, cannot create additional VM","Storage policy \"Fast\" (quick): 1.0 GB/2.0 GB used, +512 MB requested exceeds quota","something new"]}`,
			has: []string{formAgain, "This is more than you may have", "Memory: 60.5 of 64 GiB are used, and this takes 8 GiB more.", "Machines: 20 of 20 are used.", "Storage “Fast”: 1 of 2 GiB are used, and this takes 512 MiB more.", "Something new.", "ask the provider for more"}},
		"409 with seen": {status: 409, body: `{"error":"Look first","code":"LOOK_FIRST","seen":"d1","changes":["net0 may use only 10.0.0.2"],"wakes":["two rules let traffic in"],"effects":["RESTART","SOMETHING_ELSE"]}`,
			has: []string{"Look at this first", "Net0 may use only 10.0.0.2.", `<li class="wakes">Two rules let traffic in.</li>`, "The machine restarts.", "Something else.", unchanged, `name="seen" value="d1"`}, hasNot: []string{formAgain}, sends: "Go on with it"},
		"409 with seen inside of data": {status: 409, body: `{"error":"Look first","code":"LOOK_FIRST","data":{"seen":"d2","changes":["net0 may use only 10.0.0.2"],"wakes":["two rules let traffic in"]}}`,
			has: []string{"Look at this first", "Net0 may use only 10.0.0.2.", `<li class="wakes">Two rules let traffic in.</li>`, unchanged, `name="seen" value="d2"`}, hasNot: []string{formAgain}, sends: "Go on with it"},
		"409 with seen, and nothing else": {status: 409, body: `{"error":"Look first","code":"LOOK_FIRST","seen":"d1"}`, has: []string{formAgain, "changed this meanwhile", "Now it is “4”."}},
		"409, it has moved":               {status: 409, body: `{"error":"The guest is now on node pve7","code":"vm_moved","node":"pve7"}`, has: []string{formAgain, "This machine has moved meanwhile", "Now it is “4”."}, hasNot: []string{"pve7"}},
		"409, other rules":                {status: 409, body: `{"error":"x","code":"RULES_CHANGED"}`, has: []string{formAgain, "Somebody changed these rules meanwhile", "Now it is “4”."}},
		"409, the password of somebody else": {status: 409, body: `{"error":"x","code":"PASSWORD_NOT_OWN"}`,
			has: []string{"Somebody else set the password of your account", "Your invitation stays open", `<a href="/portal/password">Send me the link</a>`}, hasNot: []string{"<form"}},
		"409, the same without a mail server": {status: 409, body: `{"error":"x","code":"PASSWORD_NOT_OWN","way":"account"}`,
			has: []string{"Somebody else set the password of your account", "with the old one", "Your invitation stays open", `<a href="/portal/account/password">Change my password</a>`}, hasNot: []string{"Send me the link", "<form"}},
		"409, the same beside an identity provider": {status: 409, body: `{"error":"x","code":"PASSWORD_NOT_OWN","way":"provider"}`,
			has: []string{"Somebody else set the password of your account", "The provider can add you", "Your invitation stays open"}, hasNot: []string{"Send me the link", "/portal/password", "<form"}},
		"409, no letters":    {status: 409, body: `{"error":"x","code":"NO_MAIL"}`, has: []string{"This server sends no letters", "Ask an administrator", `<a href="/portal/account">Account</a>`}},
		"409, it still runs": {status: 409, body: `{"error":"x","code":"ONCE_RUNNING"}`, header: "2", has: []string{"This is still being done", `data-again="2"`}, hasNot: []string{unchanged}, sends: "Look again"},
		"409, nobody knows": {status: 409, body: `{"error":"x","code":"ONCE_UNKNOWN","look":{"kind":"guest","id":"105","name":"web-1","node":"pve7"}}`,
			has: []string{"Nobody knows whether this was done", "Look whether guest 105 “web-1” is there", `href="/portal/size"`}, hasNot: []string{unchanged, "pve7"}, sends: "It is not there, make it", newKey: true},
		"500, nobody knows":     {status: 500, body: `{"error":"x","code":"ONCE_UNKNOWN","look":{"kind":"guest","id":"105"}}`, has: []string{"Look whether guest 105 is there"}, sends: "It is not there, make it", newKey: true},
		"409, no answer":        {status: 409, body: `{"error":"x","code":"ONCE_NO_ANSWER","look":{"kind":"guest","id":"105"}}`, has: []string{"This was done already", "Look whether guest 105 is there"}, sends: "It is not there, make it", newKey: true},
		"422, another request":  {status: 422, body: `{"error":"x","code":"ONCE_OTHER_REQUEST","look":{"kind":"guest","id":"105"}}`, has: []string{"This form was sent before, with other values", "That was about guest 105"}, sends: "Make another one", newKey: true},
		"429":                   {status: 429, body: `{"error":"Too many"}`, header: "90", has: []string{formAgain, "This was too often", "Wait 90 seconds"}},
		"429 for longer":        {status: 429, body: `{"error":"Too many"}`, header: "601", has: []string{"Wait 11 minutes"}},
		"429 without a time":    {status: 429, body: `{"error":"Too many"}`, has: []string{"Try again later"}},
		"503 with a code":       {status: 503, body: `{"error":"the key cannot be checked","code":"SOMETHING"}`, has: []string{"Not possible at the moment", unchanged, "The key cannot be checked."}, sends: "Try again"},
		"409, a paused network": {status: 409, body: `{"error":"Changes of networks are paused","code":"NETWORK_PAUSED"}`, has: []string{"Not possible at the moment", unchanged, "Changes of networks are paused."}, sends: "Try again"},
		"409, paused balancers": {status: 409, body: `{"error":"Paused after an import","code":"BALANCERS_PAUSED"}`, has: []string{"Not possible at the moment", unchanged}, sends: "Try again"},
		"500":                   {status: 500, body: `{"error":"connect to pve7.example: refused"}`, has: []string{"Nobody knows whether this was done"}, hasNot: []string{unchanged, "pve7"}, sends: "Look again"},
		"503 without a code":    {status: 503, body: `upstream failed`, has: []string{"Nobody knows whether this was done"}, hasNot: []string{unchanged}, sends: "Look again"},
		// Some routes give the words of Proxmox a status that fits them.
		"409 from Proxmox":             {status: 409, body: `{"error":"Failed to create it: PVE 500 /nodes/pve7/network: it already exists"}`, has: []string{"Nobody knows whether this was done", "name the number"}, hasNot: []string{unchanged, "pve7", "PVE "}, sends: "Look again"},
		"403 from Proxmox":             {status: 403, body: `{"error":"PBS 403 /admin/datastore/main: 10.0.0.17 permission check failed"}`, has: []string{"name the number"}, hasNot: []string{unchanged, "10.0.0.17", "datastore"}, sends: "Look again"},
		"500 from Proxmox":             {status: 500, body: `{"error":"Proxmox answered 500: VM is locked (backup)"}`, has: []string{formAgain, "This machine is busy with something else: backup.", "Wait until that has ended"}, hasNot: []string{unchanged}},
		"500, runs already":            {status: 500, body: `{"error":"VM 100 already running"}`, has: []string{formAgain, "This machine runs already."}},
		"500, does not run":            {status: 500, body: `{"error":"VM 100 not running"}`, has: []string{formAgain, "This machine does not run."}},
		"500, a taken number":          {status: 500, body: `{"error":"PVE 500: unable to create VM 105 - VM 105 already exists on node 'pve7'"}`, has: []string{formAgain, "Somebody took the number of the new machine meanwhile."}, hasNot: []string{"pve7"}},
		"500, by a container":          {status: 500, body: `{"error":"PVE 500: unable to create VM 105 - CT 105 already exists on node 'pve7'"}`, has: []string{formAgain, "Somebody took the number of the new machine meanwhile."}, hasNot: []string{"pve7"}},
		"words of the area":            {status: 409, body: `{"error":"x","code":"PUBLIC_ADDRESS"}`, has: []string{formAgain, "This machine has a public address. Take it off first."}},
		"half of the words":            {status: 409, body: `{"error":"the route says this","code":"ONLY_DO"}`, has: []string{formAgain, "The route says this. Do this."}},
		"words for a field":            {status: 400, body: `{"error":"too few"}`, has: []string{formAgain, `id="cores-e">Take more. Two at least.</p>`}, hasNot: []string{`role="alert"`}},
		"words for no field":           {status: 409, body: `{"error":"x","code":"NO_SUCH_FIELD"}`, has: []string{formAgain, "network: Choose one."}},
		"a field that the route names": {status: 400, body: `{"error":"it is too small","code":"INVALID","field":"cores"}`, has: []string{formAgain, `id="cores-e">It is too small.</p>`}, hasNot: []string{`role="alert"`}},
		"words, and a time":            {status: 429, body: `{"error":"x","code":"TOO_MANY_LETTERS"}`, header: "1200", has: []string{formAgain, "Too many letters. Wait 20 minutes, then try again."}},
		"403, more than one has": {status: 403, body: `{"error":"You can only grant permissions you hold yourself: vm.config, x.y","code":"PERMISSION_NOT_HELD","permissions":["vm.config","x.y"]}`,
			has: []string{formAgain, "This gives more than you may do yourself.", "You lack “Modify VM configuration (excludes explicit tenant MAC and VLAN rights)” and “x.y”."}},
		"markup":        {status: 400, body: `{"error":"<script>alert(1)</script> is no name"}`, has: []string{"&lt;script&gt;alert(1)&lt;/script&gt; is no name."}},
		"a button, 401": {address: "/portal/size/press", status: 401, body: `{"error":"Unauthorized"}`, to: "/portal/sign-in?to=%2Fportal%2Fsize&stay=1"},
		"a button, 409": {address: "/portal/size/press", status: 409, body: `{"error":"x","code":"PUBLIC_ADDRESS"}`, has: []string{"This machine has a public address", "Take it off first"}, hasNot: []string{"<form"}},
	} {
		t.Run(name, func(t *testing.T) {
			status, body, bodies, keys = tt.status, tt.body, nil, nil
			header = http.Header{}
			if tt.header != "" {
				header.Set("Retry-After", tt.header)
			}
			if tt.address == "" {
				tt.address = "/portal/size"
			}
			w := s.visits(tt.address, url.Values{"cores": {"8"}, "password": {secret}, "disk": {"large"}, "key": {"k1"}})
			page := w.Body.String()
			if tt.to != "" {
				if w.Code != http.StatusSeeOther || w.Header().Get("Location") != tt.to {
					t.Errorf("%d %s, want %s", w.Code, w.Header().Get("Location"), tt.to)
				}
				return
			}
			if w.Code != tt.status {
				t.Errorf("the page has the status %d", w.Code)
			}
			for _, text := range tt.has {
				if !strings.Contains(page, text) {
					t.Errorf("%q is missing in %s", text, page)
				}
			}
			for _, text := range append(tt.hasNot, secret, "&#34;error&#34;") {
				if strings.Contains(page, text) {
					t.Errorf("%q is in %s", text, page)
				}
			}
			if slices.Contains(tt.has, formAgain) && !strings.Contains(page, `name="disk" value="large" checked`) {
				t.Errorf("the choice is gone: %s", page)
			}
			if tt.sends == "" {
				if len(bodies) != 1 {
					t.Errorf("%d changes were sent", len(bodies))
				}
				return
			}
			if !strings.Contains(page, ">"+tt.sends+"<") {
				t.Errorf("no button %q in %s", tt.sends, page)
			}
			// The same form goes once more, without anything typed again.
			carried := hidden(t, page)
			status, body = 200, `{}`
			if w := s.visits(tt.address, carried); w.Code != http.StatusSeeOther || len(bodies) != 2 {
				t.Fatalf("sent once more: %d %q %s", w.Code, bodies, w.Body)
			}
			want := bodies[0]
			if seen := carried.Get("seen"); seen != "" {
				want = strings.Replace(want, `"seen":""`, `"seen":"`+seen+`"`, 1)
			}
			if bodies[1] != want || (keys[1] == "k1") == tt.newKey || keys[1] == "" {
				t.Errorf("sent once more with the key %q: %s, want %s", keys[1], bodies[1], want)
			}
		})
	}

	// For a part of a page the rest stays, and there is nothing about a change.
	for _, tt := range []wants{
		{status: 500, body: `{"error":"connect to pve7.example: refused"}`, has: []string{"This could not be read", `<a href="/portal/reads?a=1">Try again</a>`}},
		{status: 503, body: `{"error":"it is off","code":"SOMETHING"}`, has: []string{"It is off."}},
		{status: 403, body: `{"error":"Permission denied: costs.view"}`, has: []string{"Your role does not allow this", "View what own vDCs cost"}},
		{status: 404, body: `{"error":"x"}`, has: []string{"This is gone, or it is not yours"}},
		{status: 409, body: `{"error":"it is not ready yet"}`, has: []string{"It is not ready yet."}},
	} {
		status, body, header = tt.status, tt.body, http.Header{}
		w := s.visits("/portal/reads?a=1", nil)
		for _, text := range append(tt.has, "The rest of the page.") {
			if !strings.Contains(w.Body.String(), text) {
				t.Errorf("a part with %d: %q is missing in %s", tt.status, text, w.Body)
			}
		}
		if w.Code != 200 || strings.Contains(w.Body.String(), "pve7") || strings.Contains(w.Body.String(), "changed") {
			t.Errorf("a part with %d: %d %s", tt.status, w.Code, w.Body)
		}
		if w := s.visits("/portal/reads/one", nil); w.Code != tt.status {
			t.Errorf("a page that is one thing, with %d: %d", tt.status, w.Code)
		}
	}
	status, body = 401, `{"error":"Not authenticated"}`
	if w := s.visits("/portal/size", url.Values{}); len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Name != noteCookie {
		t.Errorf("after a form, the sign-in does not say what became of it: %v", w.Header())
	}
	if w := s.visits("/portal/reads?a=1", nil); len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "/portal/sign-in?to=%2Fportal%2Freads%3Fa%3D1" {
		t.Errorf("reading without a sign-in: %d %v", w.Code, w.Header())
	}

	// The number on the page is the one in the log, which has the rest.
	s.log.take()
	status, body = 500, `{"error":"connect to pve7.example: refused"}`
	number := regexp.MustCompile(`name the number (\w+)`).FindStringSubmatch(s.visits("/portal/size", url.Values{"password": {secret}}).Body.String())
	if log := s.log.take(); number == nil || !strings.Contains(log, "number="+number[1]) || !strings.Contains(log, "pve7.example") || !strings.Contains(log, `route="POST /api/v1/change" status=500`) || strings.Contains(log, secret) {
		t.Errorf("number %q, log %s", number, log)
	}

	// A form that only needs to be corrected keeps its key, and one whose key is of
	// no use gets another.
	for answer, keeps := range map[string]bool{`{"error":"it is too small"}`: true, `{"error":"x","code":"ONCE_BAD_KEY"}`: false} {
		status, body = 400, answer
		if key := hidden(t, s.visits("/portal/size", url.Values{"key": {"k1"}}).Body.String()).Get("key"); (key == "k1") != keeps || key == "" {
			t.Errorf("after %s the form has the key %q", answer, key)
		}
	}

	// A sealed form belongs to its page and to its visitor, and nobody can change it.
	status, body = 503, `{"error":"x","code":"SOMETHING"}`
	carried := hidden(t, s.visits("/portal/size", url.Values{"cores": {"8"}, "key": {"k1"}}).Body.String())
	bodies = nil
	if w := s.visits("/portal/size/press", carried); w.Code != 400 || !strings.Contains(w.Body.String(), "This page is too old") {
		t.Errorf("the form of another page: %d %s", w.Code, w.Body)
	}
	carried.Set("again", carried.Get("again")+"x")
	if w := s.visits("/portal/size", carried); w.Code != 400 || bodies != nil {
		t.Errorf("a changed form: %d %q", w.Code, bodies)
	}
}

// TestForms is about what a form may be.
func TestForms(t *testing.T) {
	s := newStage(t, tried(nil, func(*visit) templ.Component { return ui.Text("The form.") }, func(v *visit) templ.Component { return v.goTo(v.typed("to")) }))
	for to, want := range map[string]string{
		"/portal": "/portal", "/portal/a/b?c=d%20e": "/portal/a/b?c=d%20e", "/portal?x=1": "/portal?x=1", "/portal/a%2Fb": "/portal/a%2Fb",
		"": home, "https://evil.example/portal": home, "//evil.example/portal": home, `/\evil.example`: home, "/portal/../api/auth/signout": home, "/portal/%2e%2e/x": home,
		"/portalx": home, "/api/v1/vms": home, "/portal//evil.example": home, "/portal/\n": home, "javascript:alert(1)": home, "/portal#x": home,
	} {
		if w := s.visits("/portal/try", url.Values{"to": {to}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("%q leads to %q, want %q", to, w.Header().Get("Location"), want)
		}
	}
	if w := s.visits("/portal/try", url.Values{"a": {strings.Repeat("x", maxForm)}}); w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "too much") {
		t.Errorf("a large form: %d", w.Code)
	}
	if w := s.visits("/portal/try", url.Values{}, func(r *http.Request) { r.Header.Set("Content-Type", "multipart/form-data; boundary=x") }); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("an upload: %d", w.Code)
	}
	// The database takes no text with a zero byte, and nobody types one.
	for _, form := range []url.Values{{"a": {"x\x00y"}}, {"a\x00": {"x"}}} {
		if w := s.visits("/portal/try", form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "This form cannot be read") {
			t.Errorf("a zero byte: %d", w.Code)
		}
	}
	if w := s.visits("/portal/try", url.Values{}, func(r *http.Request) { r.Body = io.NopCloser(iotest.TimeoutReader(strings.NewReader("a=b"))) }); w.Code != http.StatusRequestTimeout || !strings.Contains(w.Body.String(), "did not arrive") {
		t.Errorf("half a form: %d", w.Code)
	}
}

// TestLongLine has a line for the next page that repeats what somebody typed. It is in a
// cookie, and a browser gives up when the head of an answer is too long.
func TestLongLine(t *testing.T) {
	s := newStage(t, tried(nil, nil, func(v *visit) templ.Component {
		return v.done(home, strings.Repeat("ä", 100_000), strings.Repeat("b", 100_000))
	}))
	w := s.visits("/portal/try", url.Values{})
	claims, err := s.Sessions.Unseal(noteCookie, w.Result().Cookies()[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	title, text := claims["title"].(string), claims["text"].(string)
	if utf8.RuneCountInString(title) != 200 || !strings.HasSuffix(title, "ä…") || utf8.RuneCountInString(text) != 500 || len(w.Header().Get("Set-Cookie")) > 4096 {
		t.Errorf("%d and %d characters in a cookie of %d bytes", utf8.RuneCountInString(title), utf8.RuneCountInString(text), len(w.Header().Get("Set-Cookie")))
	}
}

// TestHalfDone has a page whose send asks two routes, and the second one refuses.
func TestHalfDone(t *testing.T) {
	for _, tt := range []struct {
		status int
		body   string
		says   string
	}{{403, `{"error":"Permission denied: vm.start"}`, "the page"}, {401, `{"error":"Unauthorized"}`, "the sign-in"}} {
		s := newStage(t, tried([]string{"POST /api/v1/one", "POST /api/v1/two"}, nil, func(v *visit) templ.Component {
			for _, path := range []string{"/api/v1/one", "/api/v1/two"} {
				if _, no := ask[none](v, post(path)); no != nil {
					return v.again(no)
				}
			}
			return nil
		}))
		s.says("POST", "/api/v1/one", 200, `{}`)
		s.says("POST", "/api/v1/two", tt.status, tt.body)
		w := s.visits("/portal/try", url.Values{})
		if tt.status == 401 {
			claims, err := s.Sessions.Unseal(noteCookie, w.Result().Cookies()[0].Value)
			if err != nil || !strings.HasPrefix(claims["text"].(string), "A part was done before that.") {
				t.Errorf("%s: %v, %v", tt.says, claims, err)
			}
			continue
		}
		if page := w.Body.String(); !strings.Contains(page, "A part was done before that.") || strings.Contains(page, "Nothing was changed") {
			t.Errorf("%s: %s", tt.says, page)
		}
	}
}
