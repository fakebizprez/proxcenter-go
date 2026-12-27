package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// scope is one list of rules: that of the cluster, a host or a guest.
type scope struct{ kind, node, vmType, vmid string }

func (s scope) key() string {
	switch s.kind {
	case "cluster":
		return "cluster"
	case "host":
		return "host:" + s.node
	}
	return "guest:" + s.vmType + "/" + s.vmid
}

func (s scope) path() string {
	switch s.kind {
	case "cluster":
		return "/cluster/firewall"
	case "host":
		return "/nodes/" + proxmox.Escape(s.node) + "/firewall"
	}
	return pathOf(s.vmType, s.node, s.vmid) + "/firewall"
}

// operation is one change of a draft. Positions are those in the list as the
// operations before it left it.
type operation struct {
	kind    string
	scope   scope
	pos, to int               // to is also where a new rule goes
	rule    map[string]string // the fields of a new rule, or those to change
	expect  map[string]string // the rule that must be at pos, nil when not given
	options map[string]string
}

// writes is how many changes an operation makes at most.
func (o operation) writes() int {
	if o.kind == "rule.add" && o.to > 0 || o.kind == "guest.enable" {
		return 2
	}
	return 1
}

// calls is how many calls an operation makes at most, without the first read of
// its list.
func (o operation) calls() int {
	if o.kind == "rule.add" && o.to > 0 || o.kind == "guest.enable" || o.kind == "options.set" {
		return 4
	}
	return 2
}

type draft struct {
	ops       []operation
	digests   map[string]string // what the draft was made on, by scope
	confirmed bool
}

const (
	maxDraft     = 256 << 10
	maxWrites    = 200
	confirmAbove = 50
	// engineMark starts the comment of a rule that belongs to micro-segmentation.
	engineMark = "[pc-microseg]"
	zonePrefix = "pcz-" // and the names of its security groups
)

var (
	ruleTexts    = []string{"source", "dest", "proto", "dport", "sport", "macro", "iface", "log", "comment", "icmp-type"}
	expectFields = []string{"type", "action", "source", "dest", "proto", "dport", "comment"}
	optionNames  = []string{"enable", "policy_in", "policy_out", "log_level_in", "log_level_out"}
	// switches are more options, each 0 or 1, that Node did not offer.
	switches = map[string][]string{"host": {"nosmurfs", "tcpflags", "ndp"}, "guest": {"macfilter", "ipfilter", "dhcp", "ndp", "radv"}}

	draftNode  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	draftGroup = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,31}$`)
)

func ofEngine(comment string) bool { return strings.HasPrefix(trimmed(comment), engineMark) }

func ofWall(comment string) bool { return strings.HasPrefix(trimmed(comment), WallMark) }

func isAction(s string) bool { return s == "ACCEPT" || s == "DROP" || s == "REJECT" }

func isLevel(s string) bool { _, ok := levels[s]; return ok || s == "nolog" }

// index reads a position.
func index(v any) (int, bool) {
	n, ok := loose.Integer(v)
	return n, ok && n >= 0 && n <= 10000
}

func isDraftText(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok && len(utf16.Encode([]rune(s))) <= 512 && !strings.ContainsAny(s, "\r\n\x00")
}

// readDraft reads the body of a publication and checks each field, because it
// goes to Proxmox without a person looking at it again.
func readDraft(body io.Reader) (draft, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxDraft+1))
	var in object
	if err != nil || len(raw) > maxDraft || json.Unmarshal(raw, &in) != nil {
		in = nil
	}
	list, ok := in["ops"].([]any)
	many := fmt.Errorf("at most %d writes per publish", maxWrites)
	switch {
	case !ok:
		return draft{}, errors.New("ops must be a list")
	case len(list) == 0:
		return draft{}, errors.New("nothing to publish")
	case len(list) > maxWrites:
		return draft{}, many
	}
	d := draft{digests: map[string]string{}, confirmed: in["confirmed"] == true}
	writes := 0
	for i, v := range list {
		op, err := readOperation(v)
		if err != nil {
			return draft{}, fmt.Errorf("operation %d: %w", i+1, err)
		}
		d.ops = append(d.ops, op)
		writes += op.writes()
	}
	if writes > maxWrites {
		return draft{}, many
	}
	if v, given := in["digests"]; given {
		digests, ok := v.(object)
		if !ok {
			return draft{}, errors.New("digests must be an object")
		}
		for key, v := range digests {
			digest, ok := v.(string)
			if !ok || len(digest) > 128 || len(key) > 128 {
				return draft{}, errors.New("digests holds a value that is not a digest")
			}
			d.digests[key] = digest
		}
	}
	return d, nil
}

func readScope(v any) (scope, error) {
	in, ok := v.(object)
	if !ok {
		return scope{}, errors.New("scope must be an object")
	}
	if in["kind"] == "cluster" {
		return scope{kind: "cluster"}, nil
	}
	s := scope{node: field(in, "node")}
	if !draftNode.MatchString(s.node) || !isNode(s.node) {
		return s, errors.New("scope.node is not a node name")
	}
	switch in["kind"] {
	case "host":
		s.kind = "host"
		return s, nil
	case "guest":
		s.kind = "guest"
	default:
		return s, errors.New("scope.kind must be cluster, host or guest")
	}
	if s.vmType = field(in, "vmType"); s.vmType != "qemu" && s.vmType != "lxc" {
		return s, errors.New("scope.vmType must be qemu or lxc")
	}
	vmid, ok := loose.Integer(in["vmid"])
	if !ok || vmid < 100 || vmid > 999_999_999 {
		return s, errors.New("scope.vmid is not a guest id")
	}
	s.vmid = strconv.Itoa(vmid)
	return s, nil
}

func readOperation(v any) (operation, error) {
	in, ok := v.(object)
	if !ok {
		return operation{}, errors.New("an operation must be an object")
	}
	s, err := readScope(in["scope"])
	if err != nil {
		return operation{}, err
	}
	op := operation{kind: field(in, "kind"), scope: s}
	switch op.kind {
	case "rule.add":
		if op.to, ok = index(in["index"]); !ok {
			return op, errors.New("rule.add needs an index")
		}
		op.rule, err = readRule(in["rule"], false)
		return op, err
	case "rule.edit", "rule.delete", "rule.move":
		return op, op.readPlace(in)
	case "options.set":
		op.options, err = readOptions(in["options"], switches[s.kind])
		return op, err
	case "guest.enable":
		if s.kind != "guest" {
			return op, errors.New("guest.enable applies to a guest")
		}
		return op, nil
	}
	return op, errors.New("unknown operation kind")
}

// readPlace reads an operation on a rule that is there.
func (o *operation) readPlace(in object) error {
	var ok bool
	if o.pos, ok = index(in["pos"]); !ok {
		return fmt.Errorf("%s needs a pos", o.kind)
	}
	if v, given := in["expect"]; given {
		expect, ok := v.(object)
		if !ok {
			return errors.New("expect must be an object")
		}
		o.expect = map[string]string{}
		for _, key := range expectFields {
			if expect[key] == nil {
				o.expect[key] = ""
				continue
			}
			if o.expect[key], ok = isDraftText(expect[key]); !ok {
				return fmt.Errorf("expect.%s is not acceptable", key)
			}
		}
	}
	switch o.kind {
	case "rule.move":
		if o.to, ok = index(in["to"]); !ok || o.to == o.pos {
			return errors.New("rule.move needs another position to go to")
		}
	case "rule.edit":
		var err error
		if o.rule, err = readRule(in["patch"], true); err != nil {
			return err
		}
		if len(o.rule) == 0 {
			return errors.New("rule.edit has nothing to change")
		}
	}
	return nil
}

// readRule reads the fields of a new rule, or with some those that change.
func readRule(v any, some bool) (map[string]string, error) {
	in, ok := v.(object)
	if !ok {
		return nil, errors.New("rule must be an object")
	}
	out := map[string]string{}
	_, typed := in["type"]
	_, acts := in["action"]
	// One of the two alone could not be judged.
	if !some || typed || acts {
		if err := checkAction(in["type"], in["action"]); err != nil {
			return nil, err
		}
		out["type"], out["action"] = field(in, "type"), field(in, "action")
	}
	switch enable, given := in["enable"]; {
	case !given && !some:
		out["enable"] = "1"
	case !given:
	case enable != 0.0 && enable != 1.0:
		return nil, errors.New("rule.enable must be 0 or 1")
	default:
		out["enable"] = loose.Text(enable)
	}
	for _, key := range ruleTexts {
		v, given := in[key]
		if !given {
			continue
		}
		if out[key], ok = isDraftText(v); !ok {
			return nil, fmt.Errorf("rule.%s is not acceptable", key)
		}
	}
	if out["log"] != "" && !isLevel(out["log"]) {
		return nil, errors.New("rule.log is not a log level")
	}
	if ofEngine(out["comment"]) {
		return nil, errors.New("a rule marked for the micro-segmentation engine cannot be written here")
	}
	if ofWall(out["comment"]) {
		return nil, errors.New("a rule marked for the wall of a guest cannot be written here")
	}
	if ofAddress(out["comment"]) {
		return nil, errors.New("a rule marked for a public address cannot be written here")
	}
	return out, nil
}

func checkAction(kind, action any) error {
	if kind != "in" && kind != "out" && kind != "group" {
		return errors.New("rule.type must be in, out or group")
	}
	name, ok := action.(string)
	switch {
	case !ok:
		return errors.New("rule.action is missing")
	case kind != "group" && !isAction(name):
		return errors.New("rule.action must be ACCEPT, DROP or REJECT")
	case kind == "group" && strings.HasPrefix(strings.ToLower(name), zonePrefix):
		return errors.New("the zone groups of the micro-segmentation are attached by its engine only")
	case kind == "group" && !draftGroup.MatchString(name):
		return errors.New("rule.action is not a security group name")
	}
	return nil
}

func readOptions(v any, more []string) (map[string]string, error) {
	in, ok := v.(object)
	if !ok {
		return nil, errors.New("options must be an object")
	}
	out := map[string]string{}
	for _, key := range optionNames {
		v, given := in[key]
		if !given {
			continue
		}
		text, _ := v.(string)
		switch {
		case key == "enable":
			if v != 0.0 && v != 1.0 {
				return nil, errors.New("options.enable must be 0 or 1")
			}
			text = loose.Text(v)
		case strings.HasPrefix(key, "policy") && !isAction(text):
			return nil, fmt.Errorf("options.%s must be ACCEPT, DROP or REJECT", key)
		case strings.HasPrefix(key, "log") && !isLevel(text):
			return nil, fmt.Errorf("options.%s is not a log level", key)
		}
		out[key] = text
	}
	for _, key := range more {
		v, given := in[key]
		if !given {
			continue
		}
		if v != 0.0 && v != 1.0 {
			return nil, fmt.Errorf("options.%s must be 0 or 1", key)
		}
		out[key] = loose.Text(v)
	}
	if len(out) == 0 {
		return nil, errors.New("options is empty")
	}
	return out, nil
}

// summary is what the audit log keeps of a draft: how many operations of each
// kind on how many scopes, and the first of these.
func (d draft) summary() object {
	const most = 20
	kinds, scopes := map[string]int{}, map[string]int{}
	keys := []string{}
	for _, op := range d.ops {
		kinds[op.kind]++
		if key := op.scope.key(); !slices.Contains(keys, key) {
			keys = append(keys, key)
			scopes[op.scope.kind]++
		}
	}
	return object{"kinds": kinds, "scopes": scopes, "scopeKeys": keys[:min(most, len(keys))], "moreScopes": max(0, len(keys)-most)}
}

func (d draft) details(more object) object {
	details := d.summary()
	maps.Copy(details, more)
	return details
}
