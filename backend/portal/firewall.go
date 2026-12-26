package portal

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// firewallRight is the right to change the firewall rules of a machine. Who sees the
// cluster may read them.
const firewallRight = "vm.firewall"

const firewallRoute = "/api/v1/firewall/vms/{connection}/{node}/{type}/{vmid}"

var (
	readsFirewall   = []string{"GET " + firewallRoute}
	changesFirewall = []string{"GET " + firewallRoute, "POST " + firewallRoute, "PUT " + firewallRoute, "PUT " + firewallRoute + "/rules/{place}", "DELETE " + firewallRoute + "/rules/{place}"}
)

var firewallPages = []page{
	onMachine(page{at: "firewall", show: askFirewall, send: setFirewall, asks: append([]string{"GET " + wallRoute}, changesFirewall...)}),
	onMachine(page{at: "firewall/rules/new", show: askNewRule, send: addRule, asks: changesFirewall}),
	onMachine(page{at: "firewall/rules/{place}", show: askRule, send: changeRule, asks: changesFirewall}),
	onMachine(page{at: "firewall/rules/{place}/up", send: raiseRule, asks: changesFirewall}),
	onMachine(page{at: "firewall/rules/{place}/delete", show: askRuleGone, send: deleteRule, asks: changesFirewall}),
}

// firewall is that of a machine: whether it is on, and its rules in their order.
type firewall struct {
	options config
	rules   []rule
}

// rule is one of them, as Proxmox names its parts.
type rule struct {
	Type, Action                      string
	Enable                            float64
	Source, Dest                      string
	Proto, Dport, Sport, Macro, Iface string
	Log, Comment                      string
	ICMP                              string `json:"icmp-type"`
	Pos                               int
	Digest                            string // of the whole list

	name string // what forms call it, see named
}

func (m machine) firewallPath(rest ...string) []string {
	return append([]string{"/api/v1/firewall/vms/", m.Connection, "/", m.Node, "/", m.Kind, "/", m.ID}, rest...)
}

func (v *visit) seesFirewall(m machine) bool {
	return v.rights.Can("node.view", authz.Connection(m.Connection)) || v.mayTo(m, firewallRight)
}

func (v *visit) firewall(m machine) (f firewall, no *problem) {
	var noRules *problem
	atOnce(
		func() { f.options, no = ask[config](v, get(m.firewallPath()...).where("type", "options")) },
		func() { f.rules, noRules = ask[[]rule](v, get(m.firewallPath()...).where("type", "rules")) },
	)
	f.named()
	return f, cmp.Or(no, noRules)
}

// named gives each rule the name that a form knows it by. Its place changes when
// somebody adds another rule, so the name is a hash of what it says, with how many like
// it there are. So a form that deletes one of two and is sent twice leaves the other.
func (f firewall) named() {
	alike := map[string]int{}
	for _, r := range f.rules {
		alike[r.mark()]++
	}
	for i, r := range f.rules {
		f.rules[i].name = r.mark() + "." + strconv.Itoa(alike[r.mark()])
	}
}

// places are where the rules with a name stand.
func (f firewall) places(name string) (out []int) {
	for i, r := range f.rules {
		if r.name == name {
			out = append(out, i)
		}
	}
	return out
}

func (f firewall) on() bool { return f.options.text("enable") == "1" }

// rest is what happens to what comes in and fits no rule. Without a word about it,
// Proxmox refuses it.
func (f firewall) rest() string { return cmp.Or(f.options.text("policy_in"), "DROP") }

// letsOut reports whether something goes out that no rule names.
func (f firewall) letsOut() bool { return cmp.Or(f.options.text("policy_out"), "ACCEPT") == "ACCEPT" }

// zoned reports whether the provider has put the machine into a zone.
func (f firewall) zoned() bool { return slices.ContainsFunc(f.rules, rule.ofZone) }

// marks are what the server writes in front of the comments of its own rules, with
// what each is for.
var marks = map[string]string{
	"[pc-wall]": "for its wall", "[pc-public]": "for its public address", "[pc-balancer]": "for its load balancer",
}

// ours says for what the server made a rule, or "".
func (r rule) ours() string {
	comment := strings.TrimLeftFunc(r.Comment, func(c rune) bool { return unicode.IsSpace(c) || !unicode.IsGraphic(c) })
	if r.ofZone() {
		return "for a zone of the provider"
	}
	if !strings.HasPrefix(strings.ToLower(comment), "[pc-") {
		return ""
	}
	mark, _, _ := strings.Cut(comment, " ")
	return cmp.Or(marks[mark], "for something else")
}

func (r rule) ofZone() bool {
	return strings.HasPrefix(strings.TrimSpace(r.Comment), "[pc-microseg]") || r.Type == "group" && strings.HasPrefix(strings.ToLower(r.Action), "pcz-")
}

func (r rule) on() bool { return r.Enable == 1 }

// letsIn reports whether somebody may get in because of a rule.
func (r rule) letsIn() bool {
	return r.on() && (r.Type == "group" && !r.ofZone() || r.Type == "in" && r.Action == "ACCEPT")
}

// mark tells a rule from others that say something else, wherever it stands.
func (r rule) mark() string {
	r.Pos, r.Digest = 0, ""
	if r.Log == "nolog" {
		r.Log = ""
	}
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// does is what a rule does, in words.
func (r rule) does() string {
	words := map[string]string{
		"in ACCEPT": "Let in", "in DROP": "Do not let in", "in REJECT": "Do not let in, and say so",
		"out ACCEPT": "Let out", "out DROP": "Do not let out", "out REJECT": "Do not let out, and say so",
	}
	if r.Type == "group" {
		if r.ofZone() {
			return "The rules of a zone"
		}
		return "The rules of " + r.Action
	}
	return cmp.Or(words[r.Type+" "+r.Action], r.Type+" "+r.Action)
}

// spaced lets a long list of addresses break into lines.
func spaced(list string) string { return strings.ReplaceAll(list, ",", ", ") }

// who is where the traffic comes from or goes to. A rule that names nobody is about
// everybody, and says so. One with the rules of a group leaves that to them.
func (r rule) who() (out []string) {
	if r.Source != "" {
		out = append(out, "from "+spaced(r.Source))
	}
	if r.Dest != "" {
		out = append(out, "to "+spaced(r.Dest))
	}
	if len(out) == 0 && r.Type != "group" {
		out = []string{map[bool]string{true: "everywhere", false: "everybody"}[r.Type == "out"]}
	}
	if r.Iface != "" {
		out = append(out, "on "+r.Iface)
	}
	return out
}

// what is the traffic itself.
func (r rule) what() (out []string) {
	if r.Macro != "" {
		out = append(out, r.Macro)
	}
	if text := strings.TrimSpace(protocol(r.Proto) + " " + r.Dport); text != "" {
		out = append(out, text)
	}
	if r.ICMP != "" {
		out = append(out, r.ICMP)
	}
	if r.Sport != "" {
		out = append(out, "from port "+r.Sport)
	}
	if len(out) == 0 && r.Type != "group" {
		return []string{"everything"}
	}
	return out
}

func protocol(name string) string {
	if name == "ipv6-icmp" || name == "icmpv6" {
		return "ICMP of IPv6"
	}
	return strings.ToUpper(name)
}

// whole is a rule in one line.
func (r rule) whole() string {
	parts := slices.Concat([]string{r.does()}, r.who(), r.what())
	if r.Comment != "" && r.ours() == "" {
		parts = append(parts, r.Comment)
	}
	return strings.Join(parts, ", ")
}

// onFirewall is for the pages behind the buttons of the part on the page of a machine.
func (v *visit) onFirewall(title string, show func(machine, firewall) templ.Component) templ.Component {
	return v.forRight(title, firewallRight, func(m machine) templ.Component {
		f, no := v.firewall(m)
		if no != nil {
			return v.failed(no)
		}
		return show(m, f)
	})
}

// rule finds the rule that a page is about. The address names its place, and a form
// also says which rule it showed there. When that one stands elsewhere now, because
// somebody added another one, it is meant all the same.
func (v *visit) rule(m machine, f firewall) (rule, *problem) {
	i, err := strconv.Atoi(v.param("place"))
	there := err == nil && i >= 0 && i < len(f.rules)
	if was := v.typed("was"); was != "" && (!there || f.rules[i].name != was) {
		same := f.places(was)
		if len(same) != 1 {
			return rule{}, m.otherRule()
		}
		i, there = same[0], true
	}
	if !there {
		return rule{}, &problem{status: http.StatusNotFound, kind: asPage, say: "There is no such rule.", link: m.link(m.Name)}
	}
	r := f.rules[i]
	r.Pos = i
	if why := r.ours(); why != "" {
		return r, &problem{status: http.StatusConflict, kind: asPage, say: "ProxCenter needs this rule " + why + ".", do: "It stays as it is.", sure: true, link: m.link(m.Name)}
	}
	return r, nil
}

func (m machine) otherRule() *problem {
	return &problem{status: http.StatusConflict, kind: asPage, say: "This rule was changed or deleted meanwhile.", do: "Look at the rules again.", sure: true, link: m.link(m.Name)}
}

func (v *visit) onRule(title string, show func(machine, firewall, rule) templ.Component) templ.Component {
	return v.onFirewall(title, func(m machine, f firewall) templ.Component {
		r, no := v.rule(m, f)
		if no != nil {
			return v.failed(no)
		}
		return show(m, f, r)
	})
}

// theRule is onRule for a form that was sent.
func (v *visit) theRule() (m machine, f firewall, r rule, no *problem) {
	if m, no = v.machine(); no == nil {
		if f, no = v.firewall(m); no == nil {
			r, no = v.rule(m, f)
		}
	}
	return m, f, r, no
}

// about are the hidden values of a form about a rule.
func (r rule) about() ui.Value { return ui.Value{Name: "was", Value: r.name} }

func askFirewall(v *visit) templ.Component {
	return v.onFirewall("Firewall", func(m machine, f firewall) templ.Component {
		var stopped []string
		if !f.on() && f.options.text("ipfilter") == "1" {
			w, _ := v.wall(m, "") // without an answer, no card is known to have a list
			stopped = w.unlisted(m)
		}
		return firewallPage(v, m, f, stopped)
	})
}

// unlisted are the cards that a filter for addresses would leave without any, because
// they have no list.
func (w wall) unlisted(m machine) (out []string) {
	for _, c := range m.cards() {
		listed := slices.ContainsFunc(w.Cards, func(o wallCard) bool { return o.Card == c.Key && o.Listed })
		if !listed && !slices.Contains(m.bare(), c.Key) {
			out = append(out, c.Key)
		}
	}
	return out
}

// setFirewall switches the firewall on, or says what happens to what fits no rule. Only
// the provider can switch it off again, so it must be that of the machine in the form.
func setFirewall(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	if instead := v.stays(m, firewallRight); instead != nil {
		return instead
	}
	f, no := v.firewall(m)
	if no != nil {
		return v.failed(no)
	}
	policy := v.typed("policy_in")
	if f.on() && policy == f.rest() {
		return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This is how it is already.", sure: true})
	}
	if seen := v.typed("was"); seen != "" && seen != f.mark() {
		return v.again(rulesChanged())
	}
	values := map[string]any{"policy_in": policy, "digest": f.options.text("digest")}
	if !f.on() {
		values["enable"] = 1
	}
	if _, no := ask[none](v, put(m.firewallPath()...).with(values)); no != nil {
		return v.again(no.lost(m.link("Firewall rules")))
	}
	more := "What no rule lets in is refused from now on."
	if policy == "ACCEPT" {
		more = "What no rule fits comes in."
	}
	if f.on() {
		return v.done(m.page(), "The firewall of "+m.Name+" is changed.", more)
	}
	return v.done(m.page(), "The firewall of "+m.Name+" is on.", more)
}

func rulesChanged() *problem {
	w := common["RULES_CHANGED"]
	return &problem{status: http.StatusConflict, kind: w.kind, say: w.say, do: w.do, sure: w.sure}
}

// mark tells whether somebody changed anything since a page was made.
func (f firewall) mark() string {
	all := f.options.text("digest")
	for _, r := range f.rules {
		all += " " + r.name
	}
	sum := sha256.Sum256([]byte(all))
	return hex.EncodeToString(sum[:8])
}

func askNewRule(v *visit) templ.Component {
	return v.onFirewall("Add a rule", func(m machine, f firewall) templ.Component { return newRulePage(v, m, f) })
}

// fields are what a form can change of a rule, as the route calls them.
func (r *rule) fields() map[string]*string {
	return map[string]*string{"source": &r.Source, "dest": &r.Dest, "proto": &r.Proto, "dport": &r.Dport, "iface": &r.Iface, "comment": &r.Comment}
}

// ruled is a rule with what the form says of it. The rest stays as it is. Lists show
// with spaces, so somebody may type them that way.
func (v *visit) ruled(r rule) rule {
	for name, field := range r.fields() {
		if !v.form.Has(name) {
			continue
		}
		*field = strings.TrimSpace(v.typed(name))
		if name == "source" || name == "dest" || name == "dport" {
			parts := strings.Split(*field, ",")
			for i, part := range parts {
				parts[i] = strings.TrimSpace(part)
			}
			*field = strings.Join(parts, ",")
		}
	}
	if r.Type != "group" {
		r.Type, r.Action = v.typed("type"), v.typed("action")
	}
	r.Enable = float64(v.switchedOn())
	return r
}

// addRule makes a rule once, however often its form is sent: the form says which rules
// there were, and the route refuses a rule that says the same as another one.
func addRule(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	if instead := v.stays(m, firewallRight); instead != nil {
		return instead
	}
	f, no := v.firewall(m)
	if no != nil {
		return v.failed(no)
	}
	made := v.ruled(rule{})
	like := slices.IndexFunc(f.rules, func(r rule) bool { return r.mark() == made.mark() })
	switch {
	case like >= 0 && v.typed("list") == f.mark():
		return v.again(&problem{status: http.StatusUnprocessableEntity, say: "There is such a rule already, as rule " + strconv.Itoa(like+1) + ".", do: "Move that one up if it has to be asked earlier.", sure: true})
	case like < 0:
		if q := f.wider(m, made, f.rules, made.opensAll()); q != nil && v.typed("seen") != f.mark() {
			return v.asksWider(m, f, *q, m.page("firewall", "rules", "new"))
		}
		values := map[string]any{"type": made.Type, "action": made.Action, "enable": made.Enable}
		for name, field := range made.fields() {
			if *field != "" {
				values[name] = *field
			}
		}
		if _, no := ask[none](v, post(m.firewallPath()...).with(values)); no != nil && no.code != "RULE_THERE" {
			return v.again(no.lost(m.link("Firewall rules")))
		}
	}
	var more []string
	if f, no := v.firewall(m); no == nil {
		if len(f.rules) > 0 && f.rules[0].mark() == made.mark() {
			more = append(more, "It is on top, so it is asked first.")
		}
		if !f.on() {
			more = append(more, "It does not count yet, because the firewall of "+m.Name+" is off.")
		}
	}
	made.Comment = ""
	return v.done(m.page(), "The rule “"+made.whole()+"” is there.", strings.Join(more, " "))
}

// switchedOn is the box that says whether a rule counts.
func (v *visit) switchedOn() int {
	if v.typed("enable") == "1" {
		return 1
	}
	return 0
}

func askRule(v *visit) templ.Component {
	return v.onRule("Change a rule", func(m machine, f firewall, r rule) templ.Component { return rulePage(v, m, f, r) })
}

// changeRule sends only what somebody changed. The rest of the rule stays, also what
// the form does not show.
func changeRule(v *visit) templ.Component {
	m, f, r, no := v.theRule()
	if no != nil {
		return v.failed(no)
	}
	next, values := v.ruled(r), map[string]any{}
	if next.Enable != r.Enable {
		values["enable"] = next.Enable
	}
	now := r.fields()
	for name, field := range next.fields() {
		if *field != *now[name] {
			values[name] = *field
		}
	}
	if next.Type != r.Type || next.Action != r.Action {
		values["type"], values["action"] = next.Type, next.Action
	}
	if len(values) == 0 {
		return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This is how it is already.", sure: true})
	}
	if next.widens(r) {
		if q := f.wider(m, next, f.rules[r.Pos+1:], next.opensAll() && !r.opensAll()); q != nil && v.typed("seen") != f.mark() {
			return v.asksWider(m, f, *q, m.page("firewall", "rules", strconv.Itoa(r.Pos)))
		}
	}
	values["digest"] = r.Digest
	if _, no := ask[none](v, put(m.firewallPath("/rules/", strconv.Itoa(r.Pos))...).with(values)); no != nil {
		return v.again(no.lost(m.link("Firewall rules")))
	}
	return v.done(m.page(), "The rule is changed.", "")
}

// above is the place before which a rule goes when it moves up. It goes over all the
// rules of ours that stand there together.
func (f firewall) above(at int) int {
	to := at - 1
	for to > 0 && f.rules[to].ours() != "" && f.rules[to-1].ours() != "" {
		to--
	}
	return to
}

// raises are the hidden values of the button that moves a rule up. They say which rule
// stood above it, so that a button that is pressed twice moves it once.
func (f firewall) raises(at int, list string) []ui.Value {
	return []ui.Value{f.rules[at].about(), {Name: "over", Value: f.rules[at-1].name}, {Name: "list", Value: list}}
}

// raisedTo is the place where the button moves a rule: above the one that it stood
// below when the page was made. When it has passed that one already, it stays.
func (v *visit) raisedTo(m machine, f firewall, r rule) (int, *problem) {
	if r.Pos == 0 || v.typed("list") == f.mark() {
		return max(f.above(r.Pos), 0), nil
	}
	over := f.places(v.typed("over"))
	switch {
	case len(over) != 1:
		return 0, m.otherRule()
	case over[0] > r.Pos:
		return r.Pos, nil
	}
	return f.above(over[0] + 1), nil
}

func raiseRule(v *visit) templ.Component {
	m, f, r, no := v.theRule()
	if no != nil {
		return v.failed(no)
	}
	to, no := v.raisedTo(m, f, r)
	if no != nil {
		return v.failed(no)
	}
	if to != r.Pos {
		if q := f.wider(m, r, f.rules[to:r.Pos], false); q != nil && v.typed("seen") != f.mark() {
			return v.asksWider(m, f, *q, m.page("firewall", "rules", strconv.Itoa(r.Pos)))
		}
		if _, no := ask[none](v, put(m.firewallPath("/rules/", strconv.Itoa(r.Pos))...).with(map[string]any{"moveto": to, "digest": r.Digest})); no != nil {
			return v.again(no.lost(m.link("Firewall rules")))
		}
	}
	return v.done(m.page(), "The rule is one further up.", "")
}

// fromAnybody reports whether a rule names no address that somebody has to come from.
func (r rule) fromAnybody() bool {
	return r.Source == "" || slices.ContainsFunc(strings.Split(r.Source, ","), func(one string) bool { return strings.HasSuffix(one, "/0") })
}

// opensAll reports whether everybody reaches every port because of a rule. A port that
// they come from does not limit that, because they choose it.
func (r rule) opensAll() bool {
	return r.letsIn() && r.Type == "in" && r.fromAnybody() && r.anyPort()
}

func (r rule) anyPort() bool {
	return r.Dport == "" && r.Macro == "" && (r.Proto == "" || r.Proto == "tcp" || r.Proto == "udp")
}

// widens reports whether a rule may let in more than it did before. One that only names
// what it left open lets in less.
func (r rule) widens(was rule) bool {
	if !was.letsIn() || r.Type != was.Type || r.Action != was.Action {
		return true
	}
	now := r.fields()
	for name, field := range was.fields() {
		if name != "comment" && *field != "" && *field != *now[name] {
			return true
		}
	}
	return false
}

// gets says who reaches what because of a rule.
func (r rule) gets(m machine) string {
	if r.Type == "group" {
		return "The rules of " + r.Action + " decide who reaches " + m.Name
	}
	who, what := "Everybody", strings.Join(r.what(), ", ")
	if !r.fromAnybody() {
		who = "Whoever comes from " + spaced(r.Source)
	}
	if r.anyPort() {
		if what = "every port"; r.Proto != "" {
			what += " of " + protocol(r.Proto)
		}
	}
	return who + " reaches " + what + " of " + m.Name
}

// shuts reports whether a rule of ours refuses what comes in, and on which card. Such a
// rule stands below those that open single ports of a public address.
func (r rule) shuts() bool { return r.on() && r.ours() != "" && r.Type == "in" && r.Action != "ACCEPT" }

// wider asks before a rule opens more than somebody may have meant: everything to
// everybody, or something on a card where a rule of ours below it refuses the rest. It
// is nil when there is nothing to ask.
func (f firewall) wider(m machine, r rule, below []rule, all bool) *ui.Question {
	if !r.letsIn() || f.zoned() { // in a zone the route refuses every change
		return nil
	}
	var q ui.Question
	if all {
		where := ""
		if r.Iface != "" {
			where = " on " + r.Iface
		}
		q.Title, q.Do = "Let everybody in to "+m.Name+"?", ui.Button{Word: "Let everybody in"}
		q.Changes = append(q.Changes, ui.Change{Is: ui.Text(r.gets(m) + where + "."), Sign: ui.Wakes})
	}
	for _, o := range below {
		if !o.shuts() || r.Iface != "" && o.Iface != "" && r.Iface != o.Iface {
			continue
		}
		card := cmp.Or(o.Iface, "every card")
		if q.Title == "" {
			q.Title, q.Do = "Let this in on "+card+" too?", ui.Button{Word: "Let it in there too"}
		}
		q.Changes = append(q.Changes, ui.Change{Is: ui.Text("The rule is asked before the one that ProxCenter has " + o.ours() + ", which refuses the rest on " + card + "."), Sign: ui.Goes})
		if !all {
			q.Changes = append(q.Changes, ui.Change{Is: ui.Text(r.gets(m) + " on " + card + " then."), Sign: ui.Wakes})
		}
	}
	if q.Title == "" {
		return nil
	}
	return &q
}

// asksWider shows such a question. Its answer holds for the rules as they are now.
func (v *visit) asksWider(m machine, f firewall, q ui.Question, limit string) templ.Component {
	no := &problem{status: http.StatusConflict, kind: asQuestion, sure: true, do: "If it is meant for one card or for some addresses only, say so in the rule first."}
	q.Back, q.Leave = m.link(m.Name), ui.Link{Word: "Limit the rule", To: limit}
	q.Answer, q.Post = "What now", v.same(ui.Value{Name: "seen", Value: f.mark()})
	v.status, v.title = no.status, "Look at this first"
	return askedPage(v, q, no)
}

// apart says which cards “All cards” includes although a rule of ours refuses the rest
// there.
func (f firewall) apart() string {
	for _, r := range f.rules {
		if r.shuts() && r.Iface != "" {
			return "“All cards” includes " + r.Iface + ", where ProxCenter refuses the rest " + r.ours() + "."
		}
	}
	return ""
}

func askRuleGone(v *visit) templ.Component {
	return v.onRule("Delete a rule", func(m machine, _ firewall, r rule) templ.Component { return ruleGonePage(v, m, r) })
}

func deleteRule(v *visit) templ.Component {
	m, f, r, no := v.theRule()
	if no != nil {
		return v.failed(no)
	}
	if _, no := ask[none](v, del(m.firewallPath("/rules/", strconv.Itoa(r.Pos))...).where("digest", r.Digest)); no != nil {
		return v.again(no.lost(m.link("Firewall rules")))
	}
	more := ""
	left := slices.Delete(slices.Clone(f.rules), r.Pos, r.Pos+1)
	if i := slices.IndexFunc(left, r.doesLike); r.on() && i >= 0 {
		more = "Rule " + strconv.Itoa(i+1) + " does the same, and is still there."
	}
	return v.done(m.page(), "The rule is deleted.", more)
}

// doesLike reports whether another rule that counts does the same, whatever its note
// says.
func (r rule) doesLike(o rule) bool {
	r.Comment, o.Comment, r.Log, o.Log = "", "", "", ""
	return o.on() && r.mark() == o.mark()
}

// wakesUp is what else takes effect when the firewall of a machine goes on. stopped are
// the cards that could send nothing then.
func (f firewall) wakesUp(m machine, stopped []string) ui.Changes {
	const most = 12
	out := ui.Changes{{Is: ui.Text("What " + m.Name + " is connected to now goes on until it ends.")}}
	wakes := func(sign ui.Sign, format string, about ...any) {
		out = append(out, ui.Change{Is: ui.Text(fmt.Sprintf(format, about...)), Sign: sign})
	}
	n := 0
	for _, r := range f.rules {
		if r.on() && r.ours() == "" {
			if n++; n <= most {
				wakes(ui.Wakes, "The rule “%s” takes effect.", r.whole())
			}
		}
	}
	if n > most {
		wakes(ui.Wakes, "%d more rules take effect.", n-most)
	}
	if !f.letsOut() {
		wakes(ui.Wakes, "What goes out is refused unless a rule lets it out. That was set before.")
	}
	for option, what := range map[string]string{"dhcp": "Questions for an address (DHCP) are refused. That was set before.", "ndp": "The neighbor discovery of IPv6 is refused. That was set before."} {
		if f.options.text(option) == "0" {
			wakes(ui.Wakes, "%s", what)
		}
	}
	if len(stopped) > 0 {
		sends := "sends nothing there"
		if m.container() {
			sends = "sends there only from the address in its configuration"
		}
		wakes(ui.Goes, "The filter for addresses takes effect. That was set before, and %s has no list of addresses. From then on, %s %s. Hold it to its addresses first.", strings.Join(stopped, " and "), m.Name, sends)
	}
	if !slices.ContainsFunc(f.rules, rule.letsIn) {
		wakes(ui.Goes, "No rule lets anybody in. If you refuse the rest, nobody reaches %s from its networks any more. Its screen here goes on working.", m.Name)
	}
	return append(out, ui.Change{Is: ui.Text("Only the provider can switch it off again. You can let everything in instead."), Sign: ui.Wakes})
}

// bare names the cards whose firewall is off, so that no rule counts for them.
func (m machine) bare() (out []string) {
	for _, c := range m.cards() {
		if !slices.Contains(strings.Split(c.line, ","), "firewall=1") {
			out = append(out, c.Key)
		}
	}
	return out
}
