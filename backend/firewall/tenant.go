package firewall

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// This file is what somebody may do with the right vm.firewall alone: change the rules
// of the guests of their virtual datacenters, switch the firewall of these on, and set
// its policy for what comes in. See "What tenants cannot do today" in docs/portal.md.
//
// A guest can have rules that others rely on: those of a wall, of a public address, of a
// zone. Each has a comment that starts with a mark. They stay as they are, nobody writes
// such a comment, and every change is bound to the list that its caller saw.

const own = "vm.firewall"

// anyMark starts the comment of every rule that the server makes, in small letters.
const anyMark = "[pc-"

// orTheirs is ofOwnGuest for a route that vm.firewall opens as well. theirs is what it
// does for somebody who has only that.
func orTheirs(permission string, do, theirs func(*request) error, params ...param) func(*api.Call) error {
	today := ofOwnGuest(permission, do, params...)
	return func(c *api.Call) error {
		only, err := onlyTheirs(c, permission)
		if err != nil {
			return err
		}
		if !only {
			return today(c)
		}
		id := c.Param("connectionId")
		if err := c.Tenants.CheckConnection(c.Context(), c.Caller.Tenant, id); err != nil {
			return err
		}
		return load(c, id, onGuest(theirs, params...))
	}
}

// onlyTheirs reports whether the caller lacks the right that a route asks for on the
// cluster, but holds vm.firewall on the guest of the path. That counts only for people
// of a tenant with virtual datacenters, and not for API tokens. Everybody else gets the
// answer of before.
func onlyTheirs(c *api.Call, permission string) (bool, error) {
	id, kind, node, vmid := c.Param("connectionId"), c.Param("vmType"), c.Param("node"), c.Param("vmid")
	if c.Caller.Kind != principal.Session || tenant.CheckGuestPath(kind, node, vmid) != nil {
		return false, nil
	}
	if has, err := holds(c, permission, authz.Connection(id)); has || err != nil {
		return false, err
	}
	if infra, err := c.Infra(); err != nil || infra.Kind != tenant.IaaS {
		return false, nil
	}
	return holds(c, own, authz.VM(id, node, kind, vmid))
}

func holds(c *api.Call, permission string, on authz.Resource) (bool, error) {
	err := c.Can(permission, on)
	var no *api.Refusal
	if errors.As(err, &no) && no.Status == http.StatusForbidden {
		return false, nil
	}
	return err == nil, err
}

func conflict(code, text string) error {
	return &api.Refusal{Status: http.StatusConflict, Body: object{"error": text, "code": code}}
}

func rulesChanged() error {
	return conflict("RULES_CHANGED", "Somebody changed the firewall of this guest meanwhile. Look at it again")
}

// wrongField is a refusal of one value.
func wrongField(name, text string) error {
	return &api.Refusal{Status: http.StatusBadRequest, Body: object{
		"error": text, "details": object{"formErrors": []string{}, "fieldErrors": map[string][]string{name: {text}}},
	}}
}

// isOurs reports whether a rule has a mark. Proxmox drops spaces before a comment, and
// nobody sees some letters.
func isOurs(comment string) bool {
	comment = strings.TrimLeftFunc(comment, func(c rune) bool { return unicode.IsSpace(c) || !unicode.IsGraphic(c) })
	return strings.HasPrefix(strings.ToLower(comment), anyMark)
}

// ofZone reports whether a rule belongs to a zone.
func ofZone(rule object) bool {
	return ofEngine(field(rule, "comment")) || rule["type"] == "group" && strings.HasPrefix(strings.ToLower(field(rule, "action")), zonePrefix)
}

// theirRules reads the rules of a guest right before a change, with their digest. While
// the guest is in a zone, it refuses.
func (r *request) theirRules() (rules []object, digest string, err error) {
	var zoned bool
	if err := r.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM zone_guests WHERE connection_id = $1 AND vmid::text = $2 AND kind IN ($3, '') AND NOT gone)`,
		r.conn.ID, r.Param("vmid"), r.Param("vmType")).Scan(&zoned); err != nil {
		return nil, "", fmt.Errorf("look for the zone of a guest: %w", err)
	}
	if rules, err = r.source().rows(r.Context(), guestPath(r)+"/rules"); err != nil {
		return nil, "", err
	}
	if zoned || slices.ContainsFunc(rules, ofZone) {
		return nil, "", conflict("ZONED", "The provider has put this guest into a zone, and decides about its firewall as long as it is there")
	}
	if len(rules) > 0 {
		digest = field(rules[0], "digest")
	}
	return rules, digest, nil
}

// place finds the rule that a change names by its position. seen is the digest of the
// list in which the caller saw it there.
func (r *request) place(seen string) (rules []object, at int, err error) {
	if seen == "" {
		return nil, 0, bad("Send the digest of the list you saw, because a rule is named by its position")
	}
	rules, digest, err := r.theirRules()
	if err != nil {
		return nil, 0, err
	}
	at, _ = strconv.Atoi(r.Param("pos"))
	switch {
	case digest != seen, at >= len(rules):
		return nil, 0, rulesChanged()
	case isOurs(field(rules[at], "comment")):
		return nil, 0, conflict("MANAGED_RULE", "ProxCenter made this rule and needs it as it is")
	}
	return rules, at, nil
}

// writes makes a change, and puts the refusals that Proxmox has for it into words.
func (r *request) writes(w *Write, status int, answer object) error {
	return said(r.change(w.Method, w.Path, w.Form, status, answer))
}

func said(err error) error {
	var no *proxmox.StatusError
	switch {
	case err == nil:
		return nil
	case isClash(err):
		return rulesChanged()
	case errors.As(err, &no) && no.Status == http.StatusBadRequest:
		return bad(Said(err))
	}
	return err
}

func (r *request) theirBody() (object, error) {
	in, err := r.body()
	if err != nil {
		return nil, bad("The body of the request is no JSON object")
	}
	return object(in), nil
}

// mostRules is how many rules of its own a guest can have when a tenant adds one. All
// nodes read them from a file system that they share.
const mostRules = 200

// adding lets rules come to a guest one after another. Proxmox takes no digest with a new
// one, so of two equal ones that come at once the second one would not be seen.
var adding [64]sync.Mutex

func addTheirRule(r *request) error {
	in, err := r.theirBody()
	if err != nil {
		return err
	}
	if pos, given := in["pos"]; given && pos != 0.0 {
		return bad("A new rule comes on top. Move it from there")
	}
	delete(in, "pos")
	rule, err := theirRule(in, nil)
	if err != nil {
		return err
	}
	vmid, _ := strconv.Atoi(r.Param("vmid"))
	turn := &adding[vmid%len(adding)]
	turn.Lock()
	defer turn.Unlock()
	rules, _, err := r.theirRules()
	if err != nil {
		return err
	}
	theirs := 0
	for i, other := range rules {
		if saysTheSame(other, rule) {
			return conflict("RULE_THERE", fmt.Sprintf("There is such a rule already, in place %d", i+1))
		}
		if !isOurs(field(other, "comment")) {
			theirs++
		}
	}
	if theirs >= mostRules {
		return conflict("TOO_MANY_RULES", fmt.Sprintf("A guest has at most %d rules besides those of ProxCenter. Delete one that nobody needs any more", mostRules))
	}
	return r.writes(Post(guestPath(r)+"/rules", createForm(rule), ""), http.StatusCreated, created)
}

// saysTheSame reports whether a rule that is there says exactly what a new one does.
func saysTheSame(there object, rule map[string]string) bool {
	level := func(s string) string { return strings.TrimPrefix(s, "nolog") }
	for _, key := range append([]string{"type", "action"}, ruleTexts...) {
		if now, next := text(there, key), trimmed(rule[key]); now != next && (key != "log" || level(now) != level(next)) {
			return false
		}
	}
	return IsOn(there) == (rule["enable"] == "1")
}

func changeTheirRule(r *request) error {
	in, err := r.theirBody()
	if err != nil {
		return err
	}
	digest := field(in, "digest")
	rules, at, err := r.place(digest)
	if err != nil {
		return err
	}
	delete(in, "digest")
	var form proxmox.Form
	if to, moves := in["moveto"]; moves {
		form, err = moveForm(rules, at, to, len(in) > 1)
	} else {
		var patch map[string]string
		if patch, err = theirRule(in, rules[at]); err == nil {
			form = editForm(patch, "")
		}
	}
	if err != nil {
		return err
	}
	return r.writes(Put(guestPath(r)+"/rules/"+strconv.Itoa(at), form, digest), http.StatusOK, updated)
}

func removeTheirRule(r *request) error {
	digest := r.R.URL.Query().Get("digest")
	_, at, err := r.place(digest)
	if err != nil {
		return err
	}
	return r.writes(Delete(guestPath(r)+"/rules/"+strconv.Itoa(at), digest), http.StatusOK, deleted)
}

// moveForm puts a rule before the one that stands at another position. A rule above our
// last one stays above it, because that one may refuse the rest.
func moveForm(rules []object, at int, to any, more bool) (proxmox.Form, error) {
	before, ok := loose.Integer(to)
	switch {
	case more:
		return nil, bad("moveto stands alone: a change either moves a rule or changes its fields")
	case !ok || before < 0 || before > len(rules):
		return nil, bad("moveto is no position in this list")
	}
	last := -1
	for i, rule := range rules {
		if isOurs(field(rule, "comment")) {
			last = i
		}
	}
	if at < last && before > last {
		return nil, conflict("MANAGED_RULE", "This rule cannot go below the ones that ProxCenter made")
	}
	return proxmox.Form{{"moveto", strconv.Itoa(before)}}, nil
}

func setTheirOptions(r *request) error {
	in, err := r.theirBody()
	if err != nil {
		return err
	}
	seen := field(in, "digest")
	delete(in, "digest")
	for _, key := range slices.Sorted(maps.Keys(in)) {
		if on, is := in[key].(float64); key != "policy_in" && (key != "enable" || is && on == 0 || in[key] == false) {
			return &api.Refusal{Status: http.StatusForbidden, Body: object{
				"error": fmt.Sprintf("Only the provider can change %s. You can switch the firewall on, and set policy_in", key), "code": "OPTION_OF_PROVIDER",
			}}
		}
	}
	options, err := readOptions(in, nil)
	if err != nil {
		return bad(err.Error())
	}
	if _, _, err := r.theirRules(); err != nil {
		return err
	}
	now, err := proxmox.Get[object](r.Context(), r.Proxmox, r.conn, guestPath(r)+"/options")
	if err != nil {
		return err
	}
	digest := field(now, "digest")
	if seen != "" && seen != digest {
		return rulesChanged()
	}
	form := proxmox.Form{}
	for _, key := range []string{"enable", "policy_in"} {
		if v, given := options[key]; given {
			form.Add(key, v)
		}
	}
	return said(r.writeOptions(form, digest))
}

// theirRule reads the fields of a new rule, or those that change when there is one now.
// It names the field that is wrong. Proxmox checks the rest, such as whether a list of
// addresses exists.
func theirRule(in, now object) (map[string]string, error) {
	known := append([]string{"type", "action", "enable"}, ruleTexts...)
	for _, key := range slices.Sorted(maps.Keys(in)) {
		if !slices.Contains(known, key) {
			return nil, bad(fmt.Sprintf("A rule has no field “%s”", key))
		}
		if _, isText := in[key].(string); !isText && key != "enable" {
			return nil, wrongField(key, "This has to be a text")
		}
	}
	for _, key := range []string{"source", "dest", "dport", "sport"} {
		if list, given := in[key].(string); given {
			in[key] = tight(list)
		}
	}
	comment := field(in, "comment")
	switch {
	case strings.ContainsFunc(comment, func(c rune) bool { return unicode.IsControl(c) || c == '\u2028' || c == '\u2029' }):
		return nil, wrongField("comment", "The comment has to be one line")
	case isOurs(comment):
		return nil, wrongField("comment", "A comment cannot start with "+anyMark+", because ProxCenter marks its own rules with that")
	}
	if _, given := in["action"]; given || now == nil {
		if err := checkAction(in["type"], in["action"]); err != nil {
			return nil, wrongField("action", strings.TrimPrefix(err.Error(), "rule."))
		}
	}
	rule, err := readRule(in, now != nil)
	switch {
	case err != nil && field(in, "log") != "" && !isLevel(field(in, "log")):
		return nil, wrongField("log", "This is no level of the log")
	case err != nil:
		return nil, bad(err.Error())
	case len(rule) == 0:
		return nil, bad("There is nothing to change")
	}
	for name, check := range ruleChecks {
		if v := rule[name]; v != "" {
			if why := check(v); why != "" {
				return nil, wrongField(name, why)
			}
		}
	}
	whole := func(name string) string {
		if v, given := rule[name]; given {
			return v
		}
		return text(now, name)
	}
	for _, name := range []string{"dport", "sport"} {
		if whole(name) != "" && whole("proto") == "" && rule[name] != "" {
			return nil, wrongField(name, "Ports need a protocol that has them, such as tcp")
		}
	}
	return rule, nil
}

// tight takes the spaces beside the commas out of a list, which people type and Proxmox
// refuses. Any other space stays, and is wrong.
func tight(list string) string {
	parts := strings.Split(list, ",")
	for i, part := range parts {
		parts[i] = strings.TrimSpace(part)
	}
	return strings.Join(parts, ",")
}

var (
	protoForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,31}$`)
	cardForm  = regexp.MustCompile(`^net[0-9]{1,2}$`)
	macroForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+_-]{0,63}$`)
	// nameForm is an alias or a list of addresses, with where it is known.
	nameForm    = regexp.MustCompile(`^\+?([a-z]+/)?[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	serviceForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
)

// ruleChecks say what is wrong with a field, or "".
var ruleChecks = map[string]func(string) string{
	"source": wrongAddresses, "dest": wrongAddresses, "sport": wrongPorts, "dport": wrongPorts,
	"proto": likes(protoForm, "This is no protocol. Write tcp, udp or icmp"),
	"iface": likes(cardForm, "This is no card. Write net0 for the first one"),
	"macro": likes(macroForm, "This is no macro of Proxmox"),
}

func likes(form *regexp.Regexp, why string) func(string) string {
	return func(v string) string {
		if form.MatchString(v) {
			return ""
		}
		return why
	}
}

// wrongAddresses says why Proxmox does not take a value as source or destination. It
// takes one name, one range, or a list of addresses and networks of one kind.
func wrongAddresses(list string) string {
	if nameForm.MatchString(list) {
		return ""
	}
	parts := strings.Split(list, ",")
	kinds := map[bool]bool{}
	for _, part := range parts {
		first, last, isRange := strings.Cut(part, "-")
		if ip, err := netip.ParseAddr(first); err == nil && ip.Zone() == "" {
			end, err := netip.ParseAddr(last)
			switch {
			case !isRange:
			case err != nil || end.Is4() != ip.Is4() || end.Less(ip):
				return fmt.Sprintf("“%s” is no range. Write it as 192.0.2.10-192.0.2.20", part)
			case len(parts) > 1:
				return "A range stands alone, and not in a list"
			}
			kinds[ip.Is4()] = true
			continue
		}
		network, err := netip.ParsePrefix(part)
		if err != nil {
			return fmt.Sprintf("“%s” is no address. Write 192.0.2.10, 192.0.2.0/24, or several with a comma between them", part)
		}
		if network != network.Masked() {
			return fmt.Sprintf("“%s” is an address inside a network. The network is %s", part, network.Masked())
		}
		kinds[network.Addr().Is4()] = true
	}
	if len(kinds) > 1 {
		return "Addresses of IPv4 and of IPv6 need a rule for each"
	}
	return ""
}

// wrongPorts takes names such as ntp beside numbers.
func wrongPorts(list string) string {
	var numbers []string
	for part := range strings.SplitSeq(list, ",") {
		if !serviceForm.MatchString(part) {
			numbers = append(numbers, part)
		}
	}
	if len(numbers) == 0 {
		return ""
	}
	if err := CheckPorts(strings.Join(numbers, ",")); err != nil {
		return err.Error()
	}
	return ""
}
