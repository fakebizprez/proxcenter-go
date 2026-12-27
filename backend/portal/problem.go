package portal

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

// problem is what a person reads when a route did not do what a page asked, see
// "From a refusal to something a person can do" in docs/portal.md. As a component
// it stands in the place of what could not be read. For a change, give it to
// v.again.
type problem struct {
	kind   kind
	status int
	code   string // of the route
	say    string // what stands in the way
	do     string // what a person can do
	sure   bool   // nothing was changed
	link   ui.Link
	fields map[string]string // what is wrong with a field, by its name in the route
	used   bool              // the key of the form is of no use any more
	taken  bool              // somebody else has the number of the new machine
	said   string            // the words of the route, see read

	keyed   bool // the question had a key, so it can be sent again
	wait    time.Duration
	seen    string
	changes ui.Changes
	look    string // what to look for, such as “guest 105”
	about   thing  // what the request was about that the key belongs to
	instead string // what the button says that takes a new key
	retry   string // the address that reads again
	number  string // under which the log has what the page does not show
	answer  []byte // of the route, see tells
	id      string // of what is in the way, when the route names it
}

// kind is how a problem shows after a change.
type kind int

const (
	asForm     kind = iota // the form again, with a sentence on top or at its fields
	asPage                 // a page of its own, because the form would not help
	asSignIn               // nobody is signed in any more
	asFactor               // a second factor is due
	asChanged              // the form again, with the values of now beside what was typed
	asQuestion             // what else changes, and whether to go on
	asRunning              // it is still being done
	asUnknown              // whether the thing is there, a person has to see
	asPaused               // not at the moment. Later, the same form will do.
	asLost                 // nobody knows whether it was done
)

// words are how a person reads a code. An area has its own, and those come before
// the common ones. Without say, the sentence of the route stands.
type words struct {
	say   string
	do    string
	sure  bool    // nothing was changed, whatever the status
	link  ui.Link // where to do it
	kind  kind
	field string    // where it stands, instead of on top of the form
	read  []reading // for a code with several sentences, see wording.go

	taken bool // see problem
	// then is for what failed in the past, see whyFailed. Words with nothing else are
	// for a failure that nobody can do anything about now.
	then string
}

// conflict is a problem in these words, for what a page finds out itself.
func (w words) conflict() *problem {
	return &problem{status: http.StatusConflict, kind: w.kind, say: w.say, do: w.do, sure: w.sure}
}

// numberTaken is for a new machine whose number a guest has by now.
var numberTaken = words{say: "Somebody took the number of the new machine meanwhile.", do: "Send the form once more. It has another number now.", taken: true, then: "Another machine had its number."}

// common are the words for codes that any area can meet. A few routes have no
// code but always the same sentence, which then stands for it. When the answer also
// names a way out, that stands behind the code.
var common = map[string]words{
	"ENROLLMENT_REQUIRED": {kind: asFactor},
	"PASSWORD_NOT_OWN": {say: notYours, do: "Whoever knows it could sign in as you. Set one of your own first, with a link that we send you. Your invitation stays open.",
		link: ui.Link{Word: "Send me the link", To: home + "/password"}, sure: true, kind: asPage},
	"PASSWORD_NOT_OWN account": {say: notYours, do: "Whoever knows it could sign in as you. Set one of your own first, with the old one. Then come back to your invitation. Your invitation stays open.",
		link: ui.Link{Word: "Change my password", To: home + "/account/password"}, sure: true, kind: asPage},
	"PASSWORD_NOT_OWN provider": {say: notYours, do: "You sign in elsewhere, so nobody can change it here. The provider can add you instead. Your invitation stays open.", sure: true, kind: asPage},
	"NO_MAIL": {say: "This server sends no letters.", do: "Ask an administrator to set a new password for you. If you still know the old one, change it yourself under “Account”.",
		link: ui.Link{Word: "Account", To: home + "/account"}, sure: true, kind: asPage},

	"vm_moved": {say: "This machine has moved meanwhile.", do: "Look at it again, and send the form once more.", sure: true, kind: asChanged},
	unlikeSeen: {say: "Somebody changed this meanwhile.", do: "Look at it again, and send the form once more.", sure: true, kind: asChanged},

	"RULES_CHANGED": {say: "Somebody changed these rules meanwhile.", do: "Look at them again, and send the form once more.", sure: true, kind: asChanged},

	"ONCE_RUNNING":       {say: "This is still being done.", do: "Wait a moment, then look again. It is not done twice.", kind: asRunning},
	"ONCE_UNKNOWN":       {say: "Nobody knows whether this was done.", kind: asUnknown},
	"ONCE_NO_ANSWER":     {say: "This was done already, but nobody can say how it ended.", kind: asUnknown},
	"ONCE_OTHER_REQUEST": {say: "This form was sent before, with other values.", kind: asUnknown},
	"ONCE_BAD_KEY":       {say: "This form has lost its key.", do: "Send it once more.", sure: true},
	"ONCE_NOT_STORED":    {say: "The server cannot write down that you asked for this.", sure: true, kind: asPaused},

	"PUBLIC_ADDRESS":    {read: aboutPublicIPs, sure: true, kind: asPage},
	"BACKUP_UNREADABLE": {say: "The backup cannot be read right now.", do: "Try again in a moment.", sure: true, kind: asPaused},

	"NETWORK_PAUSED":   {sure: true, kind: asPaused},
	"BALANCERS_PAUSED": {sure: true, kind: asPaused},
	"key_unavailable":  {say: "The server cannot read its stored secrets.", do: "Only the provider can change that.", sure: true, kind: asPaused},

	"Re-authentication failed": {say: "The password or the code is wrong.", do: "Type both again.", sure: true},
	"invalid_code":             {say: "This code is wrong.", do: "Type the one that your app shows now.", sure: true},
}

const notYours = "Somebody else set the password of your account."

// unlikeSeen is what the route says about a configuration that is not the one its
// caller saw.
const unlikeSeen = "VM configuration changed; reload before saving"

// effects are words for what a change does besides, which routes name in
// capitals.
var effects = map[string]string{"RESTART": "The machine restarts."}

// sentenceLike are the words for a sentence that has no code.
type sentenceLike = struct {
	like *regexp.Regexp
	words
}

// proxmox are sentences of Proxmox that people meet often. All others can name
// hosts, so they only go to the log.
var proxmox = []sentenceLike{
	{regexp.MustCompile(`is locked \((backup|snapshot|migrate|clone|rollback)\)`), words{say: "This machine is busy with something else: $1.", do: "Wait until that has ended, then try again.", then: "Something else was being done with the machine: $1."}},
	{regexp.MustCompile(`can't lock file`), words{say: "Something else is being done with this machine.", do: "Wait until that has ended, then try again.", then: "Something else was being done with the machine."}},
	{regexp.MustCompile(`already running`), words{say: "This machine runs already.", then: "The machine ran already."}},
	{regexp.MustCompile(`not running`), words{say: "This machine does not run.", do: "Start it first.", then: "The machine did not run."}},
	{regexp.MustCompile(`(VM|CT) \d+ already exists`), numberTaken},
	{regexp.MustCompile(`protection mode enabled`), words{say: "This machine is protected against deletion.", do: "Take the protection off first.", then: "The machine was protected against deletion."}},
	{regexp.MustCompile(`clone of a running container`), words{say: "A container can be copied only while it is off.", then: "A container can be copied only while it is off."}},
	{regexp.MustCompile(`shrinking disks is not supported`), words{say: "A disk can only grow.", then: "A disk can only grow."}},
	{regexp.MustCompile(`(?i)no space left|not enough (free )?space|out of space`), words{then: "There was no space left."}},
	{regexp.MustCompile(`interrupted by signal`), words{then: "It was stopped."}},
	{regexp.MustCompile(`(?i)got timeout|timed out`), words{then: "It took too long."}},
	{regexp.MustCompile(`^job errors`), words{then: "At least one machine could not be backed up."}},
	{regexp.MustCompile(`(?i)error pruning backups`), words{then: "Old backups could not be cleaned up."}},
}

// fromProxmox finds words of Proxmox in the sentence of a route. Some routes give them a
// status that fits, so that alone does not say whose they are.
var fromProxmox = regexp.MustCompile(`\b(PVE|PBS) (\d{3} /|invalid JSON)`)

// fill puts the parts of a match into a sentence.
func fill(sentence string, match []string) string {
	for i, part := range match {
		sentence = strings.ReplaceAll(sentence, "$"+strconv.Itoa(i), part)
	}
	return sentence
}

// thing is what a request with a key was about.
type thing struct{ Kind, ID, Name string }

func (t thing) String() string {
	out := strings.TrimSpace(t.Kind + " " + t.ID)
	if t.Name != "" {
		out = strings.TrimSpace(out + " “" + t.Name + "”")
	}
	return out
}

// refused puts the answer of a route into words.
func (v *visit) refused(q question, a *api.Answered) *problem {
	var said struct {
		Error, Code, Way, ID, Field         string
		Look                                thing
		Seen                                string
		Changes, Wakes, Effects, Violations []string
		Permissions                         []string // that somebody wants to give and does not hold
		Data                                struct {
			Seen           string
			Changes, Wakes []string
		}
		Details struct {
			FieldErrors map[string][]string
			FormErrors  []string
		}
	}
	_ = json.Unmarshal(a.Body, &said) // what does not fit stays empty
	if said.Seen == "" {              // some routes answer a question with all of how a thing is
		said.Seen, said.Changes, said.Wakes = said.Data.Seen, said.Data.Changes, said.Data.Wakes
	}
	no := &problem{status: a.Status, code: said.Code, retry: v.here(), keyed: q.key, said: said.Error, id: said.ID, answer: a.Body}
	known, found := v.wordsFor(said.Code+" "+said.Way, said.Code, said.Error)
	denied, isRight := strings.CutPrefix(said.Error, "Permission denied: ")

	switch {
	case found:
		no.kind, no.say, no.do, no.sure, no.link, no.taken = known.kind, known.say, known.do, known.sure, known.link, known.taken
		if len(known.read) > 0 {
			no.say, no.do = known.in(said.Error)
		}
		if no.say == "" {
			no.say = sentence(said.Error)
		}
		if a.Status == http.StatusTooManyRequests && no.do == "" {
			no.do = later(a)
		}
		if known.field != "" {
			no.fields = map[string]string{known.field: no.whole()}
			no.say, no.do = "", ""
		}
	case a.Status == http.StatusUnauthorized:
		no.kind, no.sure = asSignIn, true
	case a.Status == http.StatusForbidden && isRight:
		no.kind, no.sure = asPage, true
		no.say, no.do = "Your role does not allow this.", v.whoGives(denied)
	case a.Status == http.StatusForbidden && len(said.Permissions) > 0:
		no.sure, no.say = true, "This gives more than you may do yourself."
		no.do = "You lack " + some(rights(said.Permissions)) + ". Choose less, or ask somebody who has it."
	case fromProxmox.MatchString(said.Error):
		v.failure(no, q, a.Status, said.Error)
	case a.Status == http.StatusForbidden:
		no.kind, no.sure = asPage, true
		no.say, no.do = "You may not do this.", sentence(said.Error)
	case a.Status == http.StatusNotFound:
		no.kind = asPage
		no.say, no.link = "This is gone, or it is not yours.", v.back()
	case len(said.Violations) > 0:
		no.say, no.do = "This is more than you may have.", strings.Join(limitWords(said.Violations), " ")+" Take less, or ask the provider for more."
	case said.Seen != "" && a.Status == http.StatusConflict:
		no.kind, no.sure, no.seen = asQuestion, true, said.Seen
		for _, line := range said.Changes {
			no.changes = append(no.changes, ui.Change{Is: ui.Text(sentence(line))})
		}
		for _, code := range said.Effects {
			no.changes = append(no.changes, ui.Change{Is: ui.Text(v.effect(code))})
		}
		for _, line := range said.Wakes {
			no.changes = append(no.changes, ui.Change{Is: ui.Text(sentence(line)), Sign: ui.Wakes})
		}
		if no.changes == nil {
			no.kind, no.say, no.do = asChanged, "Somebody changed this meanwhile.", "Look at it again, and send the form once more."
		}
	case a.Status == http.StatusTooManyRequests:
		no.sure = true
		no.say, no.do = "This was too often.", later(a)
	case a.Status == http.StatusServiceUnavailable && said.Code != "":
		no.kind, no.sure, no.say = asPaused, true, sentence(said.Error)
	case a.Status >= 400 && a.Status < 500:
		no.sure = a.Status == http.StatusUnprocessableEntity
		no.say = sentence(said.Error)
		no.fields = map[string]string{}
		for name, all := range said.Details.FieldErrors {
			if len(all) > 0 {
				no.fields[name] = strings.Join(sentences(all), " ")
			}
		}
		if len(no.fields) > 0 || len(said.Details.FormErrors) > 0 {
			no.say = strings.Join(sentences(said.Details.FormErrors), " ")
		} else if said.Field != "" {
			no.fields[said.Field], no.say = no.say, ""
		}
	default:
		v.failure(no, q, a.Status, said.Error)
	}
	if after, err := strconv.Atoi(a.Header.Get("Retry-After")); err == nil {
		no.wait = time.Duration(after) * time.Second
	}
	no.used = said.Code == "ONCE_BAD_KEY"
	if no.kind == asUnknown || no.kind == asLost {
		no.used, no.instead, no.about = true, "It is not there, make it", said.Look
		if about := said.Look.String(); about != "" {
			no.look = "Look whether " + about + " is there. Only if it is not, make it again."
		}
		if said.Code == "ONCE_OTHER_REQUEST" {
			no.instead, no.look = "Make another one", "That was about "+said.Look.String()+". Look at it first."
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if no.kind == asSignIn || no.kind == asFactor {
		v.stop = no
	}
	v.changed = v.changed || !q.reads() && no.used
	return no
}

// tells reads what else the route said, for an area that knows its answer.
func (no *problem) tells(out any) { _ = json.Unmarshal(no.answer, out) } // what does not fit stays empty

// later says when somebody can try again.
func later(a *api.Answered) string {
	if n, err := strconv.Atoi(a.Header.Get("Retry-After")); err == nil && n > 0 {
		return "Wait " + span(time.Duration(n)*time.Second) + ", then try again."
	}
	return "Try again later."
}

// inWords looks for a sentence of a cluster, or of a route, in a list of those that
// people can do something about.
func inWords(list []sentenceLike, text string) (words, bool) {
	for _, p := range list {
		if m := p.like.FindStringSubmatch(text); m != nil && p.say != "" {
			w := p.words
			w.say = fill(w.say, m)
			return w, true
		}
	}
	return words{}, false
}

// hides writes into the log what a page does not show, because it can name hosts.
// The page has the number that it returns.
func (v *visit) hides(what string, about ...any) (number string) {
	number = rand.Text()[:8]
	v.p.log.Warn(what, append([]any{"number", number}, about...)...)
	return number
}

// failure is for an answer that says nothing about what was asked: the route or
// Proxmox failed.
func (v *visit) failure(no *problem, q question, status int, text string) {
	if w, known := inWords(proxmox, text); known {
		no.say, no.do, no.taken = w.say, w.do, w.taken
		return
	}
	number := v.hides("a route failed for a page of the portal", "route", q.method+" "+q.path, "status", status, "text", text)
	if q.reads() {
		no.kind = asPage
		no.say, no.do = "This could not be read.", "If it stays so, name the number "+number+" to the provider."
		no.link = ui.Link{Word: "Try again", To: no.retry}
		return
	}
	no.kind, no.say, no.number = asLost, "Nobody knows whether this was done.", number
	switch {
	case no.keyed:
		no.do = "Look what became of it. It is not made twice." + no.askWith()
	case v.area.lost != "":
		no.do = v.area.lost + no.askWith()
	default:
		no.lost(v.back())
	}
}

// askWith is the sentence with the number for the log, when there is one.
func (no *problem) askWith() string {
	if no.number == "" {
		return ""
	}
	return " If you ask the provider, name the number " + no.number + "."
}

// whyFailed says why something in the past failed, when we know the sentence of Proxmox.
// Otherwise it gives a number, under which the log has the text. id is that of the task
// or the row, and the same one always gets the same number: such a page is read again
// and again, and the log should have it once.
func (v *visit) whyFailed(id, text string) string {
	if text == "" {
		return ""
	}
	for _, p := range proxmox {
		if m := p.like.FindStringSubmatch(text); m != nil && p.then != "" {
			return fill(p.then, m)
		}
	}
	sum := sha256.Sum256([]byte(id))
	number := base32.StdEncoding.EncodeToString(sum[:5])
	if v.p.told.first(number) {
		v.p.log.Info("the portal does not show why something failed", "number", number, "id", id, "text", text)
	}
	return "The provider can find out why, with the number " + number + "."
}

// told remembers which numbers the log has. After a while it starts again, so that the
// numbers do not pile up.
type told struct {
	mu      sync.Mutex
	numbers map[string]bool
}

func (t *told) first(number string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.numbers == nil || len(t.numbers) >= 10_000 {
		t.numbers = map[string]bool{}
	}
	was := t.numbers[number]
	t.numbers[number] = true
	return !was
}

// wordsFor looks for a code in the words of the area and then in the common ones.
// Some routes write the code where others have the sentence. The first key that is
// there counts.
func (v *visit) wordsFor(keys ...string) (words, bool) {
	for _, list := range []map[string]words{v.area.words, common} {
		for _, key := range keys {
			if w, ok := list[key]; ok && key != "" {
				return w, true
			}
		}
	}
	return words{}, false
}

func (v *visit) effect(code string) string {
	if w, ok := v.area.words[code]; ok {
		return w.say
	}
	if say := effects[code]; say != "" {
		return say
	}
	return sentence(strings.ToLower(strings.ReplaceAll(code, "_", " ")))
}

// whoGives says which right is missing, and who can give it.
func (v *visit) whoGives(right string) string {
	what := right
	if says := seed.Says(right); says != "" {
		what = "“" + says + "” (" + right + ")"
	}
	where := "your tenant"
	if v.tenant.Name != "" {
		where = v.tenant.Name
	}
	return "It takes the right " + what + ". An administrator of " + where + " can give it to you under “People”."
}

// rights are permissions in words.
func rights(all []string) (out []string) {
	for _, right := range all {
		out = append(out, "“"+cmp.Or(seed.Says(right), right)+"”")
	}
	return out
}

// sentence makes a text of a route one that can stand alone.
func sentence(text string) string {
	runes := []rune(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, ""))))
	if len(runes) == 0 {
		return "The server refused this and did not say why."
	}
	if !slices.Contains(runes, ' ') {
		return "The server refused this (" + string(runes[:min(len(runes), 60)]) + ")."
	}
	if len(runes) > 500 {
		runes = append(runes[:500], '…')
	}
	if len(runes) < 2 || !unicode.IsUpper(runes[1]) { // vCPUs and vDC stay as they are
		runes[0] = unicode.ToUpper(runes[0])
	}
	if last := runes[len(runes)-1]; !strings.ContainsRune(".!?…:", last) {
		runes = append(runes, '.')
	}
	return string(runes)
}

// overLimit is what the routes say about each limit that is too small.
var overLimit = regexp.MustCompile(`^(vCPUs|RAM|Storage|VMs|Storage policy "(.+)" \([^()]*\)): ([0-9.]+)( GB| MB)?/([0-9.]+)( GB| MB)? used, (?:\+([0-9.]+)( GB| MB)? requested|cannot create)`)

// limitWords puts them as the rest of the portal does: 60 of 64 GiB. What it does
// not know stays as it is.
func limitWords(all []string) (out []string) {
	number := func(text string) string { return strings.TrimSuffix(text, ".0") }
	unit := func(text string) string { return strings.Replace(text, "B", "iB", 1) }
	for _, text := range all {
		m := overLimit.FindStringSubmatch(text)
		if m == nil {
			out = append(out, sentence(text))
			continue
		}
		what := map[string]string{"vCPUs": "Processors", "RAM": "Memory", "VMs": "Machines"}[m[1]]
		if m[2] != "" {
			what = "Storage “" + m[2] + "”"
		}
		used := number(m[3])
		if m[4] != m[6] {
			used += unit(m[4])
		}
		line := cmp.Or(what, m[1]) + ": " + used + " of " + number(m[5]) + unit(m[6]) + " are used"
		if m[7] != "" {
			line += ", and this takes " + number(m[7]) + unit(m[8]) + " more"
		}
		out = append(out, line+".")
	}
	return out
}

func sentences(all []string) (out []string) {
	for _, text := range all {
		out = append(out, sentence(text))
	}
	return out
}

// span is a time to wait in words.
func span(d time.Duration) string {
	if d < 2*time.Minute {
		return count(int(d.Round(time.Second).Seconds()), "second")
	}
	return count(int((d + time.Minute - 1).Minutes()), "minute")
}

// Render implements templ.Component: a line in the place of what is missing.
func (no *problem) Render(ctx context.Context, w io.Writer) error { return no.here().Render(ctx, w) }

func (no *problem) note(isNew bool) ui.Note {
	n := ui.Note{Kind: ui.Care, Title: no.say, Text: no.do, New: isNew}
	if isNew {
		n.Kind = ui.Wrong
	}
	return n
}

// whole is what stands on top of a form.
func (no *problem) whole() string { return strings.TrimSpace(no.say + " " + no.do) }

// saysAll reports whether the page showed everything that was wrong.
func (v *visit) saysAll() bool { return len(v.unsaid()) == 0 }

// unsaid are the lines for what the form did not show, because it has no such
// field or did not ask.
func (v *visit) unsaid() (out []ui.Note) {
	if !v.told && v.no.whole() != "" {
		out = append(out, v.no.note(true))
	}
	for _, name := range slices.Sorted(maps.Keys(v.no.fields)) {
		if !slices.Contains(v.fields, name) {
			out = append(out, ui.Note{Kind: ui.Wrong, Title: name + ": " + v.no.fields[name], New: true})
		}
	}
	return out
}

// failed is a page that only says why there is nothing else, with the status of
// the route.
func (v *visit) failed(no *problem) templ.Component {
	v.status, v.title, v.no = no.status, no.heading(), nil
	return failedPage(v, no)
}

// again is what a person sees after a refused change: the form as it was typed,
// with the reason, or what the reason asks for in its place. The page is made by
// show once more, so that it has the values of now.
func (v *visit) again(no *problem) templ.Component {
	v.status = no.status
	switch {
	case no.kind == asSignIn, no.kind == asFactor:
		return nil // answer leads there
	case no.kind == asQuestion, no.kind == asRunning, no.kind == asUnknown, no.kind == asPaused, no.kind == asLost && no.keyed:
		v.title = no.heading()
		return onceMorePage(v, no)
	case no.kind == asPage, no.kind == asLost, v.page.show == nil:
		return v.failed(no)
	}
	v.no = no
	return v.page.show(v)
}

func (no *problem) heading() string {
	switch no.kind {
	case asQuestion:
		return "Look at this first"
	case asPaused:
		return "Not possible at the moment"
	}
	return strings.TrimSuffix(no.say, ".")
}

// unchanged says that nothing was changed, where that is sure.
func (v *visit) unchanged(no *problem) string {
	switch {
	case v.r.Method != http.MethodPost || !no.sure:
		return ""
	case v.changed:
		return "A part was done before that. Look what it was before you go on."
	}
	return "Nothing was changed."
}

// lines are what a page of its own says below its heading.
func (no *problem) lines(v *visit) (out []string) {
	say := no.say
	if strings.HasPrefix(say, no.heading()) {
		say = ""
	}
	for _, line := range []string{say, no.look, no.do, v.unchanged(no)} {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
