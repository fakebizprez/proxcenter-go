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
	onMachine(page{at: "firewall", show: askFirewall, send: setFirewall, asks: changesFirewall}),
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
	return f, cmp.Or(no, noRules)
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

// mark tells a rule from others, wherever it stands.
func (r rule) mark() string {
	r.Pos, r.Digest = 0, ""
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
	if was := v.typed("was"); was != "" && (!there || f.rules[i].mark() != was) {
		var same []int
		for j, r := range f.rules {
			if r.mark() == was {
				same = append(same, j)
			}
		}
		if len(same) != 1 {
			return rule{}, &problem{status: http.StatusConflict, kind: asPage, say: "This rule was changed or deleted meanwhile.", do: "Look at the rules again.", sure: true, link: m.link(m.Name)}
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

func (v *visit) onRule(title string, show func(machine, rule) templ.Component) templ.Component {
	return v.onFirewall(title, func(m machine, f firewall) templ.Component {
		r, no := v.rule(m, f)
		if no != nil {
			return v.failed(no)
		}
		return show(m, r)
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
func (r rule) about() ui.Value { return ui.Value{Name: "was", Value: r.mark()} }

func askFirewall(v *visit) templ.Component {
	return v.onFirewall("Firewall", func(m machine, f firewall) templ.Component { return firewallPage(v, m, f) })
}

// setFirewall switches the firewall on, or says what happens to what fits no rule.
func setFirewall(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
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
		return v.again(no)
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
		all += " " + r.mark()
	}
	sum := sha256.Sum256([]byte(all))
	return hex.EncodeToString(sum[:8])
}

func askNewRule(v *visit) templ.Component {
	return v.onFirewall("Add a rule", func(m machine, f firewall) templ.Component { return newRulePage(v, m, f) })
}

// ruleFields are what a form for a rule can change, as the route calls them.
var ruleFields = []string{"source", "dest", "proto", "dport", "iface", "comment"}

func addRule(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	values := map[string]any{"type": v.typed("type"), "action": v.typed("action"), "enable": v.switchedOn()}
	for _, name := range ruleFields {
		if text := strings.TrimSpace(v.typed(name)); text != "" {
			values[name] = text
		}
	}
	if _, no := ask[none](v, post(m.firewallPath()...).with(values)); no != nil {
		return v.again(no)
	}
	made := rule{Type: v.typed("type"), Action: v.typed("action")}
	made.Source, made.Dest, made.Proto = strings.TrimSpace(v.typed("source")), strings.TrimSpace(v.typed("dest")), v.typed("proto")
	made.Dport, made.Iface = strings.TrimSpace(v.typed("dport")), v.typed("iface")
	more := "It is on top, so it is asked first."
	if f, no := v.firewall(m); no == nil && !f.on() {
		more += " It does not count yet, because the firewall of " + m.Name + " is off."
	}
	return v.done(m.page(), "The rule “"+made.whole()+"” is there.", more)
}

// switchedOn is the box that says whether a rule counts.
func (v *visit) switchedOn() int {
	if v.typed("enable") == "1" {
		return 1
	}
	return 0
}

func askRule(v *visit) templ.Component {
	return v.onRule("Change a rule", func(m machine, r rule) templ.Component { return rulePage(v, m, r) })
}

// changeRule sends only what somebody changed. The rest of the rule stays, also what
// the form does not show.
func changeRule(v *visit) templ.Component {
	m, _, r, no := v.theRule()
	if no != nil {
		return v.failed(no)
	}
	values := map[string]any{}
	if on := v.switchedOn(); float64(on) != r.Enable {
		values["enable"] = on
	}
	now := map[string]string{"source": r.Source, "dest": r.Dest, "proto": r.Proto, "dport": r.Dport, "iface": r.Iface, "comment": r.Comment}
	for _, name := range ruleFields {
		if text := strings.TrimSpace(v.typed(name)); v.form.Has(name) && text != now[name] {
			values[name] = text
		}
	}
	if kind, action := v.typed("type"), v.typed("action"); r.Type != "group" && (kind != r.Type || action != r.Action) {
		values["type"], values["action"] = kind, action
	}
	if len(values) == 0 {
		return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This is how it is already.", sure: true})
	}
	values["digest"] = r.Digest
	if _, no := ask[none](v, put(m.firewallPath("/rules/", strconv.Itoa(r.Pos))...).with(values)); no != nil {
		return v.again(no)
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

func raiseRule(v *visit) templ.Component {
	m, f, r, no := v.theRule()
	if no != nil {
		return v.failed(no)
	}
	if r.Pos == 0 {
		return v.goTo(m.page())
	}
	if _, no := ask[none](v, put(m.firewallPath("/rules/", strconv.Itoa(r.Pos))...).with(map[string]any{"moveto": f.above(r.Pos), "digest": r.Digest})); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), "The rule is one further up.", "")
}

func askRuleGone(v *visit) templ.Component {
	return v.onRule("Delete a rule", func(m machine, r rule) templ.Component { return ruleGonePage(v, m, r) })
}

func deleteRule(v *visit) templ.Component {
	m, _, r, no := v.theRule()
	if no != nil {
		return v.failed(no)
	}
	if _, no := ask[none](v, del(m.firewallPath("/rules/", strconv.Itoa(r.Pos))...).where("digest", r.Digest)); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), "The rule is deleted.", "")
}

// wakesUp is what else takes effect when the firewall of a machine goes on.
func (f firewall) wakesUp(m machine) ui.Changes {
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
	if !slices.ContainsFunc(f.rules, rule.letsIn) {
		wakes(ui.Goes, "No rule lets anybody in. If you refuse the rest, nobody reaches %s from its networks any more. Its screen here goes on working.", m.Name)
	}
	return out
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
