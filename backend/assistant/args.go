package assistant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// args is what the model passed to a tool, in its order. It is as untrusted as
// a query string.
type args struct {
	names  []string
	values map[string]any
}

// readArgs reads the arguments of a call: an object, or an object as a text.
// Small models send anything here, and what is no object counts as nothing.
func readArgs(raw json.RawMessage) args {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		raw = json.RawMessage(strings.TrimSpace(s))
	}
	a := args{values: map[string]any{}}
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') || json.Unmarshal(raw, &a.values) != nil {
		return args{values: map[string]any{}}
	}
	for d.More() {
		name, err := d.Token()
		var value json.RawMessage
		if err != nil || d.Decode(&value) != nil {
			break
		}
		if name := name.(string); !slices.Contains(a.names, name) {
			a.names = append(a.names, name)
		}
	}
	return a
}

// text returns an argument as a text, "" when it was not given. Models write
// "null" for that too.
func (a args) text(name string) string {
	v := a.values[name]
	if v == nil {
		return ""
	}
	s := strings.TrimSpace(text(v))
	if s == "null" || s == "undefined" {
		return ""
	}
	return s
}

var leadingNumber = regexp.MustCompile(`^[+-]?\d+`)

func (a args) number(name string, otherwise, low, high int) int {
	digits := leadingNumber.FindString(a.text(name))
	if digits == "" {
		return otherwise
	}
	n, err := strconv.ParseFloat(digits, 64)
	if err != nil && !math.IsInf(n, 0) {
		return otherwise
	}
	return int(min(float64(high), max(float64(low), n)))
}

// choice returns an argument that must be one of some words. A guess at what
// another word means could give a wrong figure under the right name.
func (a args) choice(name, otherwise string, allowed ...string) (string, error) {
	s := strings.ToLower(a.text(name))
	if s == "" {
		return otherwise, nil
	}
	if !slices.Contains(allowed, s) {
		return "", badArgument("Invalid value \"%s\" for \"%s\". Accepted values: %s.", s, name, strings.Join(allowed, ", "))
	}
	return s, nil
}

// order is choice for an argument that only sorts or groups an answer. A wrong
// one gives the default, with a note.
func (a args) order(name, otherwise string, notes *[]string, allowed ...string) string {
	s, err := a.choice(name, otherwise, allowed...)
	if err != nil {
		*notes = append(*notes, fmt.Sprintf(`%s="%s" is not accepted (%s), used "%s".`, name, a.text(name), strings.Join(allowed, ", "), otherwise))
		return otherwise
	}
	return s
}

// refusal is an answer the model can act on: it asked for something the caller
// does not see, or in a way a tool does not take.
type refusal struct {
	kind    string // out-of-scope or bad-argument
	message string
	choices []choice // what an ambiguous name may mean, for the user to pick
}

func (r *refusal) Error() string { return r.message }

func outOfScope(format string, a ...any) error {
	return &refusal{kind: "out-of-scope", message: fmt.Sprintf(format, a...)}
}

func badArgument(format string, a ...any) error {
	return &refusal{kind: "bad-argument", message: fmt.Sprintf(format, a...)}
}

func ambiguous(message string, choices []choice) error {
	return &refusal{kind: "out-of-scope", message: message, choices: cut(choices, mostChoices)}
}

func guestChoice(g guest) choice {
	return choice{Kind: "guest", GuestKind: g.kind, Label: fmt.Sprintf("%s · #%s · %s · %s", g.name, g.vmid, g.node, g.cluster), Reply: fmt.Sprintf("%s (vmid %s, %s, %s)", g.name, g.vmid, g.node, g.cluster)}
}

func hostChoice(h host) choice {
	return choice{Kind: "host", Label: h.name + " · " + h.cluster, Reply: h.name + " (" + h.cluster + ")"}
}

func clusterChoice(c cluster) choice { return choice{Kind: "cluster", Label: c.name, Reply: c.name} }

func names[T any](from []T, name func(T) string, otherwise string) string {
	if len(from) == 0 {
		return otherwise
	}
	return strings.Join(list(from, name), ", ")
}

func clusterName(c cluster) string { return c.name }
func hostName(h host) string       { return h.name }

func is(name, wanted string) bool { return strings.ToLower(name) == wanted }

// findCluster finds a cluster by name or id. Without either, the only one there
// is will do.
func (s snapshot) findCluster(ref string) (cluster, error) {
	if len(s.clusters) == 0 {
		return cluster{}, outOfScope("No cluster is visible to you.")
	}
	all := names(s.clusters, clusterName, "")
	if ref == "" {
		if len(s.clusters) == 1 {
			return s.clusters[0], nil
		}
		return cluster{}, ambiguous(fmt.Sprintf(`Several clusters are visible: pass the "cluster" argument with one of: %s.`, all), list(s.clusters, clusterChoice))
	}
	wanted := lower(ref)
	for _, c := range s.clusters {
		if is(c.id, wanted) || is(c.name, wanted) {
			return c, nil
		}
	}
	return cluster{}, outOfScope(`Unknown cluster "%s". Visible clusters: %s.`, ref, all)
}

// clusterOf is findCluster for a filter: without a name it is nil.
func (s snapshot) clusterOf(ref string) (*cluster, error) {
	if ref == "" {
		return nil, nil
	}
	c, err := s.findCluster(ref)
	return &c, err
}

// parens splits "head (inner)".
func parens(s string) (before, inner string, ok bool) {
	s = strings.TrimSpace(s)
	open := strings.LastIndexByte(s, '(')
	if !strings.HasSuffix(s, ")") || open < 1 {
		return "", "", false
	}
	before, inner = strings.TrimSpace(s[:open]), s[open+1:len(s)-1]
	return before, inner, before != "" && strings.TrimSpace(inner) != "" && !strings.Contains(inner, ")")
}

// findHost finds a node by name. The cluster may be left out when only one has
// such a node.
func (s snapshot) findHost(ref, in string) (cluster, host, error) {
	none := func(err error) (cluster, host, error) { return cluster{}, host{}, err }
	if ref != "" && in == "" {
		if name, of, ok := parens(ref); ok {
			if c, err := s.findCluster(of); err == nil {
				ref, in = name, c.id // what the click on a choice sends
			}
		}
	}
	wanted := lower(ref)
	if ref != "" && in == "" {
		same := keep(s.hosts, func(h host) bool { return is(h.name, wanted) })
		if len(same) == 1 {
			if c := s.cluster(same[0].conn); c != nil {
				return *c, same[0], nil
			}
		}
		if len(same) > 1 {
			return none(ambiguous(fmt.Sprintf(`Several clusters have a host named "%s": pass the "cluster" argument with one of: %s.`, ref, names(same, func(h host) string { return h.cluster }, "")), list(same, hostChoice)))
		}
		if len(s.clusters) > 1 {
			return none(outOfScope(`Unknown host "%s". Visible hosts: %s.`, ref, names(s.hosts, hostName, "none")))
		}
	}
	c, err := s.findCluster(in)
	if err != nil {
		return none(err)
	}
	there := keep(s.hosts, func(h host) bool { return h.conn == c.id })
	if ref == "" {
		if len(there) == 1 {
			return c, there[0], nil
		}
		message := fmt.Sprintf("Name a host, one of: %s.", names(there, hostName, "none visible"))
		if len(there) == 0 {
			return none(outOfScope("%s", message))
		}
		return none(ambiguous(message, list(there, hostChoice)))
	}
	for _, h := range there {
		if is(h.name, wanted) {
			return c, h, nil
		}
	}
	return none(outOfScope(`Unknown host "%s" in cluster %s. Visible hosts: %s.`, ref, c.name, names(there, hostName, "none")))
}

// reference is what a text says about a guest besides its bare number.
type reference struct{ vmid, kind, name, node, cluster string }

var (
	allDigits    = regexp.MustCompile(`^\d+$`)
	prefixedVMID = regexp.MustCompile(`(?i)^(?:(vmid|vm|qemu|ct|lxc)|#)[\s#:/]*(\d+)$`)
	choiceVMID   = regexp.MustCompile(`(?i)^vmid\s+(\d+)$`)
	guestKinds   = map[string]string{"vm": "qemu", "qemu": "qemu", "ct": "lxc", "lxc": "lxc"}
)

// readReference reads "VM 100", "lxc/101", "#100" and what the click on a choice
// sends: "web (vmid 100, pve1, lab)".
func readReference(s string) (reference, bool) {
	s = strings.TrimSpace(s)
	if m := prefixedVMID.FindStringSubmatch(s); m != nil {
		return reference{vmid: m[2], kind: guestKinds[strings.ToLower(m[1])]}, true
	}
	name, inner, ok := parens(s)
	if !ok {
		return reference{}, false
	}
	parts := list(strings.Split(inner, ","), strings.TrimSpace)
	m := choiceVMID.FindStringSubmatch(parts[0])
	if m == nil {
		return reference{}, false
	}
	r := reference{vmid: m[1], name: name}
	if len(parts) > 1 {
		r.node, r.cluster = parts[1], strings.Join(parts[2:], ", ")
	}
	return r, true
}

// narrow keeps the guests each detail fits. A detail that fits none is ignored.
func (r reference) narrow(from []guest) []guest {
	for _, fits := range []func(guest) bool{
		func(g guest) bool { return r.kind == "" || g.kind == r.kind },
		func(g guest) bool {
			return r.cluster == "" || is(g.cluster, lower(r.cluster)) || is(g.conn, lower(r.cluster))
		},
		func(g guest) bool { return r.node == "" || is(g.node, lower(r.node)) },
		func(g guest) bool { return r.name == "" || is(strings.TrimSpace(g.name), lower(r.name)) },
	} {
		if left := keep(from, fits); len(left) > 0 {
			from = left
		}
	}
	return from
}

func placed(g guest) string { return fmt.Sprintf("%s (%s on %s)", g.name, g.vmid, g.cluster) }

// findGuest finds a guest by its number, its name or a part of the name that
// only one has. When several fit, the user picks: the model never does.
func (s snapshot) findGuest(ref string) (guest, error) {
	if ref == "" {
		return guest{}, outOfScope("Name a VM or container, by name or by vmid.")
	}
	wanted := lower(ref)
	exact := keep(s.guests, func(g guest) bool { return is(g.name, wanted) })
	of, ok := reference{vmid: wanted}, allDigits.MatchString(wanted)
	if !ok && len(exact) == 0 {
		of, ok = readReference(ref)
	}
	if ok {
		same := of.narrow(keep(s.guests, func(g guest) bool { return g.vmid == of.vmid }))
		if len(same) == 1 {
			return same[0], nil
		}
		if len(same) > 1 {
			return guest{}, ambiguous(fmt.Sprintf(`Several guests have vmid %s: %s. Pass the "cluster" argument.`, of.vmid, names(same, placed, "")), list(same, guestChoice))
		}
	}
	if len(exact) == 1 {
		return exact[0], nil
	}
	if len(exact) > 1 {
		return guest{}, ambiguous(fmt.Sprintf(`Several guests are named "%s": %s. Use the vmid.`, ref, names(exact, placed, "")), list(exact, guestChoice))
	}
	partly := keep(s.guests, func(g guest) bool { return strings.Contains(strings.ToLower(g.name), wanted) })
	if len(partly) == 1 {
		return partly[0], nil
	}
	if len(partly) > 1 {
		return guest{}, ambiguous(fmt.Sprintf(`"%s" matches several guests: %s. Be more specific.`, ref, names(cut(partly, 10), func(g guest) string { return g.name + " (" + g.vmid + ")" }, "")), list(partly, guestChoice))
	}
	return guest{}, outOfScope(`No VM or container matching "%s" is visible to you.`, ref)
}
