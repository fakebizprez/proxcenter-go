package zones

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file decides what to change next. Each function looks at how something
// is, and returns one change that brings it nearer to how it should be, or nil
// when nothing is left. So a run that stopped anywhere goes on from there.

// write is one change in Proxmox.
type write struct {
	method, path string
	form         proxmox.Form
}

func (w write) key() string { return w.method + " " + w.path + " " + w.form.Encode() }

// line is a rule of a guest or a group.
type line struct {
	Type    string `json:"type"`
	Action  string `json:"action"`
	Source  string `json:"source,omitempty"`
	Dest    string `json:"dest,omitempty"`
	Proto   string `json:"proto,omitempty"`
	Ports   string `json:"dport,omitempty"`
	From    string `json:"sport,omitempty"`
	ICMP    string `json:"icmp,omitempty"`
	Macro   string `json:"macro,omitempty"`
	Card    string `json:"iface,omitempty"`
	Log     string `json:"log,omitempty"`
	Comment string `json:"comment,omitempty"`
	On      bool   `json:"on"`
	digest  string
}

func lineOf(o object) line {
	text := func(key string) string {
		if o[key] == nil {
			return ""
		}
		return strings.TrimSpace(loose.Text(o[key]))
	}
	l := line{Type: text("type"), Action: text("action"), Source: text("source"), Dest: text("dest"), Proto: text("proto"), Ports: text("dport"), From: text("sport"), ICMP: text("icmp-type"),
		Macro: text("macro"), Card: text("iface"), Log: text("log"), Comment: text("comment"), On: firewall.IsOn(o), digest: text("digest")}
	if l.Log == "nolog" {
		l.Log = ""
	}
	return l
}

func (l line) marked() bool { return firewall.IsMarked(l.Comment) }

// narrow reports whether a rule fits only some of what comes in.
func (l line) narrow() bool {
	return l.Source+l.Dest+l.Proto+l.Ports+l.From+l.ICMP+l.Macro+l.Card != ""
}

// tag is the zone that one of our rules is of, or "".
func (l line) tag() string {
	switch {
	case !l.marked():
		return ""
	case l.Type == "group":
		return l.Action
	}
	for word := range strings.FieldsSeq(l.Comment) {
		if strings.HasPrefix(word, firewall.Prefix) {
			return word
		}
	}
	return ""
}

// of reports whether a rule is ours and of one of some zones, or with all of any.
func (l line) of(tags []string, all bool) bool {
	return l.marked() && (all || slices.Contains(tags, l.tag()))
}

func (l line) form() proxmox.Form {
	form := proxmox.Form{{"type", l.Type}, {"action", l.Action}, {"enable", map[bool]string{true: "1", false: "0"}[l.On]}}
	for _, f := range [][2]string{{"source", l.Source}, {"dest", l.Dest}, {"proto", l.Proto}, {"dport", l.Ports}, {"sport", l.From}, {"icmp-type", l.ICMP}, {"macro", l.Macro}, {"iface", l.Card}, {"log", l.Log}, {"comment", l.Comment}} {
		if f[1] != "" {
			form.Add(f[0], f[1])
		}
	}
	return form
}

// same compares two rules, without the digest of their lists.
func (l line) same(o line) bool { l.digest, o.digest = "", ""; return l == o }

func (l line) says() string {
	from := map[bool]string{true: "anywhere", false: l.Source}[l.Source == ""]
	if l.Type == "group" {
		return "the group " + l.Action
	}
	what := strings.TrimSpace(l.Macro + " " + l.Proto)
	if l.Ports != "" {
		what += " port " + l.Ports
	}
	if what == "" {
		what = "everything"
	}
	return l.Type + " " + l.Action + " " + what + " from " + from
}

// The comments of what we make.
func markFor(rest string) string { return firewall.Mark + " " + rest }

func lastMark(tag string, s *switched) string {
	comment := markFor("rest " + tag)
	if s == nil {
		return comment
	}
	var on []string
	if s.Options {
		on = append(on, "fw")
	}
	return comment + " on=" + strings.Join(append(on, s.Cards...), ",")
}

// switchedIn reads from the last rule of a guest what was switched on for it. A
// clone or a restored guest has only that.
func switchedIn(rules []line) (out *switched) {
	for _, l := range rules {
		if !l.marked() || l.Type == "group" {
			continue
		}
		for word := range strings.FieldsSeq(l.Comment) {
			list, ok := strings.CutPrefix(word, "on=")
			if !ok {
				continue
			}
			s := &switched{Cards: []string{}}
			for name := range strings.SplitSeq(list, ",") {
				if name == "fw" {
					s.Options = true
				} else if cardForm.MatchString(name) {
					s.Cards = append(s.Cards, name)
				}
			}
			out = out.and(s)
		}
	}
	return out
}

func digestOf(rules []line) string {
	if len(rules) == 0 {
		return ""
	}
	return rules[0].digest
}

func withDigest(form proxmox.Form, digest string) proxmox.Form {
	if digest != "" {
		form.Add("digest", digest)
	}
	return form
}

func at(base string, i int) string { return base + "/rules/" + strconv.Itoa(i) }

func dropRule(base string, i int, digest string) *write {
	path := at(base, i)
	if digest != "" {
		path += "?digest=" + proxmox.Escape(digest)
	}
	return &write{method: "DELETE", path: path}
}

func moveRule(base string, i, to int, digest string) *write {
	return &write{"PUT", at(base, i), withDigest(proxmox.Form{{"moveto", strconv.Itoa(to)}}, digest)}
}

// correct changes a rule of ours into what it should be, in one step.
func correct(base string, i int, is, want line) *write {
	form := want.form()
	var cleared []string
	for _, f := range [][3]string{{"source", is.Source, want.Source}, {"dest", is.Dest, want.Dest}, {"proto", is.Proto, want.Proto}, {"dport", is.Ports, want.Ports}, {"sport", is.From, want.From}, {"icmp-type", is.ICMP, want.ICMP}, {"macro", is.Macro, want.Macro}, {"iface", is.Card, want.Card}, {"log", is.Log, want.Log}} {
		if f[1] != "" && f[2] == "" {
			cleared = append(cleared, f[0])
		}
	}
	if len(cleared) > 0 {
		form.Add("delete", strings.Join(cleared, ","))
	}
	return &write{"PUT", at(base, i), withDigest(form, is.digest)}
}

// place is how the rules of a guest should end: with the group of its zone, and
// a rule for the rest.
type place struct {
	base    string // the path of its firewall
	tag     string
	action  string
	comment string // of the last rule
	tags    []string
}

func (p place) group() line {
	return line{Type: "group", Action: p.tag, Comment: markFor("zone " + p.tag), On: true}
}

func (p place) last() line {
	return line{Type: "in", Action: p.action, Log: logLevel, Comment: p.comment, On: true}
}

func (p place) isLast(l line) bool { return l.of(p.tags, false) && l.Type != "group" }

// tail is where the rules of our zones at the end begin.
func (p place) tail(rules []line) int {
	n := len(rules)
	for n > 0 && rules[n-1].of(p.tags, false) {
		n--
	}
	return n
}

// attach puts the group of the zone at the end, before the last rule. A new rule
// of Proxmox comes on top, where it must not count yet: so it is made switched
// off, moved, and then switched on.
func (p place) attach(rules []line) *write {
	digest, want := digestOf(rules), p.group()
	var mine []int
	lasting := -1
	for i, l := range rules {
		if l.of(p.tags, false) && l.Type == "group" && l.Action == p.tag {
			mine = append(mine, i)
		}
		if p.isLast(l) {
			lasting = i
		}
	}
	if len(mine) == 0 {
		want.On = false
		return &write{"POST", p.base + "/rules", want.form()}
	}
	i := mine[0]
	for _, n := range mine {
		if rules[n].On {
			i = n
		}
	}
	for _, n := range mine { // a second one, after an answer that got lost
		if n != i {
			return dropRule(p.base, n, digest)
		}
	}
	tail := p.tail(rules)
	switch {
	case lasting >= tail && (i < tail || i > lasting):
		return moveRule(p.base, i, lasting, digest)
	case i < tail:
		return moveRule(p.base, i, len(rules), digest)
	case !rules[i].same(want):
		return correct(p.base, i, rules[i], want)
	}
	return nil
}

// finish puts the last rule at the very end, and takes away the groups of
// earlier zones.
func (p place) finish(rules []line) *write {
	digest, want := digestOf(rules), p.last()
	i := -1
	var mine []int
	for n, l := range rules {
		if p.isLast(l) {
			if mine = append(mine, n); i < 0 || l.On {
				i = n
			}
		}
	}
	if i < 0 {
		want.On = false
		return &write{"POST", p.base + "/rules", want.form()}
	}
	for _, n := range mine {
		if n != i {
			return dropRule(p.base, n, digest)
		}
	}
	if i != len(rules)-1 {
		return moveRule(p.base, i, len(rules), digest)
	}
	if !rules[i].same(want) {
		return correct(p.base, i, rules[i], want)
	}
	for n, l := range rules {
		if l.of(p.tags, false) && l.Type == "group" && l.Action != p.tag {
			return dropRule(p.base, n, digest)
		}
	}
	return nil
}

// free takes our rules away. The last one goes first, because it refuses.
func free(base string, rules []line, tags []string, all bool) *write {
	for _, group := range []bool{false, true} {
		for i, l := range rules {
			if l.of(tags, all) && (l.Type == "group") == group {
				return dropRule(base, i, l.digest)
			}
		}
	}
	return nil
}

// named is a set or a group of the cluster.
type named struct {
	Name    string
	Comment string
	Digest  string // of the list of all of them
	Entries []entry
	Rules   []line
}

type entry struct {
	Net     string
	Comment string
	Not     bool // an exception
	digest  string
}

func (n *named) ours() bool {
	return strings.HasPrefix(n.Name, firewall.Prefix) && firewall.IsMarked(n.Comment)
}

func (n *named) held() bool {
	return slices.ContainsFunc(n.Entries, entry.foreign) || slices.ContainsFunc(n.Rules, line.foreign)
}

func (e entry) foreign() bool { return !firewall.IsMarked(e.Comment) }
func (l line) foreign() bool  { return !l.marked() }

const (
	setsPath   = "/cluster/firewall/ipset"
	groupsPath = "/cluster/firewall/groups"
)

// begin makes a set or a group, or writes its comment anew. Renaming one to its
// own name does that.
func begin(n *named, path, key, name, comment string) (*write, error) {
	switch {
	case n == nil:
		return &write{"POST", path, proxmox.Form{{key, name}, {"comment", comment}}}, nil
	case !n.ours():
		return nil, fmt.Errorf("Proxmox has something named %s that does not carry our mark, so it was not touched", name)
	case n.Comment != comment:
		return &write{"POST", path, withDigest(proxmox.Form{{key, name}, {"rename", name}, {"comment", comment}}, n.Digest)}, nil
	}
	return nil, nil
}

// fill adds the addresses that a set lacks. addresses has the comment for each.
func fill(n *named, name, comment string, addresses map[string]string) (*write, error) {
	if w, err := begin(n, setsPath, "name", name, comment); w != nil || err != nil {
		return w, err
	}
	path := setsPath + "/" + proxmox.Escape(name)
	there := map[string]bool{}
	for _, e := range n.Entries {
		if _, wanted := addresses[e.Net]; wanted && e.Not && !e.foreign() {
			return dropEntry(name, e), nil // somebody made it an exception
		}
		there[e.Net] = true
	}
	for _, ip := range slices.Sorted(maps.Keys(addresses)) {
		if !there[ip] {
			return &write{"POST", path, proxmox.Form{{"cidr", ip}, {"comment", addresses[ip]}}}, nil
		}
	}
	return nil, nil
}

func dropEntry(set string, e entry) *write {
	path := setsPath + "/" + proxmox.Escape(set) + "/" + proxmox.Escape(e.Net)
	if e.digest != "" {
		path += "?digest=" + proxmox.Escape(e.digest)
	}
	return &write{method: "DELETE", path: path}
}

// trim deletes our entries that a set should not have.
func trim(n *named, addresses map[string]string) *write {
	if n == nil || !n.ours() {
		return nil
	}
	for _, e := range n.Entries {
		if _, wanted := addresses[e.Net]; !wanted && !e.foreign() {
			return dropEntry(n.Name, e)
		}
	}
	return nil
}

// extend adds the rules that a group lacks. All of them accept, so their order
// does not matter.
func extend(n *named, name, comment string, rules []line) (*write, error) {
	if w, err := begin(n, groupsPath, "group", name, comment); w != nil || err != nil {
		return w, err
	}
	for _, want := range rules {
		if !slices.ContainsFunc(n.Rules, want.same) {
			return &write{"POST", groupsPath + "/" + proxmox.Escape(name), want.form()}, nil
		}
	}
	return nil, nil
}

// prune deletes our rules that a group should not have.
func prune(n *named, rules []line) *write {
	if n == nil || !n.ours() {
		return nil
	}
	for i, l := range n.Rules {
		twice := slices.ContainsFunc(n.Rules[:i], l.same)
		if l.marked() && (twice || !slices.ContainsFunc(rules, l.same)) {
			path := groupsPath + "/" + proxmox.Escape(n.Name) + "/" + strconv.Itoa(i)
			if l.digest != "" {
				path += "?digest=" + proxmox.Escape(l.digest)
			}
			return &write{method: "DELETE", path: path}
		}
	}
	return nil
}

var errHeld = errors.New("held")

// drop empties a set or a group of ours and deletes it. It is errHeld when
// somebody else put something in: that stays, and so does what holds it.
func drop(n *named, path string) (*write, error) {
	if n == nil || !n.ours() {
		return nil, nil
	}
	w := trim(n, nil)
	if path == groupsPath {
		w = prune(n, nil)
	}
	switch {
	case w != nil:
		return w, nil
	case n.held():
		return nil, errHeld
	}
	return &write{method: "DELETE", path: path + "/" + proxmox.Escape(n.Name)}, nil
}

// linesOf writes what a zone lets in as rules of its group. ICMP is another
// protocol for each version of IP.
func (b book) linesOf(z zone) []line {
	out := []line{}
	for _, a := range z.Rules {
		l := line{Type: "in", Action: "ACCEPT", Proto: a.Proto, Ports: a.Ports, On: true, Comment: markFor(a.ID)}
		six, four := true, true
		switch a.Source {
		case "zone":
			// With its scope, or a guest could have a set of the same name.
			l.Source = "+dc/" + b.zone(a.Zone).Tag
		case "net":
			l.Source = a.Net
			six = strings.Contains(a.Net, ":")
			four = !six
		}
		if a.Proto != "icmp" {
			out = append(out, l)
			continue
		}
		if four {
			out = append(out, l)
		}
		if l.Proto = "ipv6-icmp"; six {
			out = append(out, l)
		}
	}
	return out
}
