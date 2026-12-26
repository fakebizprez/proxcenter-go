package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

// publisher applies a draft of changes to a cluster, one draft at a time.
type publisher struct {
	watch   *watch
	mu      sync.Mutex
	running map[string]bool // by connection
}

// published says how far a draft came. The operations after a failure were not
// tried.
type published struct {
	Applied int              `json:"applied"`
	Total   int              `json:"total"`
	Scopes  map[string]*list `json:"scopes"`
	Failed  *failure         `json:"failed,omitempty"`
}

// list is what a scope holds after the last change.
type list struct {
	Digest string    `json:"digest"`
	Rules  *[]object `json:"rules,omitempty"`
}

type failure struct {
	Index   int    `json:"index"`
	Kind    string `json:"kind"`
	Scope   string `json:"scope"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (p *publisher) start(conn string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running[conn] {
		return false
	}
	p.running[conn] = true
	return true
}

func (p *publisher) end(conn string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.running, conn)
}

// publish applies the operations of a draft one after the other and stops at
// the first that fails.
func (p *publisher) publish(r *request) error {
	d, err := readDraft(r.R.Body)
	if err != nil {
		return r.JSON(http.StatusBadRequest, object{"error": err.Error(), "code": "INVALID"})
	}
	if n := len(d.ops); n > confirmAbove && !d.confirmed {
		return r.JSON(http.StatusBadRequest, object{"error": fmt.Sprintf("A publish of %d changes must be confirmed", n), "code": "CONFIRM_REQUIRED", "count": n})
	}
	row := audit.Entry{Action: "firewall.publish", Category: "firewall", ResourceType: "connection", ResourceID: r.conn.ID}
	if !p.start(r.conn.ID) {
		first := d.ops[0]
		out := published{Total: len(d.ops), Scopes: map[string]*list{}, Failed: &failure{
			Kind: first.kind, Scope: first.scope.key(), Code: "PUBLISH_RUNNING", Message: "A publish of this connection is already running: try again once it ends",
		}}
		summary := d.summary()
		row.Status, row.Error = audit.Failure, out.Failed.Message
		row.Details = object{"reason": "publish_running", "scopeKeys": summary["scopeKeys"], "moreScopes": summary["moreScopes"], "total": out.Total}
		if _, err := r.Audit.Record(r.Context(), row); err != nil {
			return err
		}
		return r.JSON(http.StatusConflict, out)
	}
	defer p.end(r.conn.ID)

	// A half applied operation is worse than a caller who no longer listens.
	ctx := context.WithoutCancel(r.Context())
	e := &executor{source: r.source(), kit: r.Kit, tenant: r.Caller.Tenant, digests: d.digests, scopes: map[string]*list{}, watch: p.watch, started: time.Now()}
	out := e.apply(ctx, d.ops)
	// Before the answer, or a view that is asked for next shows the old state.
	for _, op := range d.ops {
		if op.scope.kind == "guest" {
			p.watch.options(r.conn.ID, op.scope.vmType, op.scope.vmid)
			p.watch.rules(r.conn.ID, op.scope.vmType, op.scope.vmid)
		}
	}
	result := object{"applied": out.Applied, "total": out.Total}
	if f := out.Failed; f != nil {
		row.Status, row.Error = audit.Failure, f.Message
		result["failed"] = object{"index": f.Index, "kind": f.Kind, "scope": f.Scope, "code": f.Code}
	}
	row.Details = d.details(result)
	if _, err := r.Audit.Record(ctx, row); err != nil {
		return err
	}
	return r.JSON(out.status(), out)
}

func (p published) status() int {
	if p.Failed == nil {
		return http.StatusOK
	}
	switch p.Failed.Code {
	case "DIGEST_CONFLICT", "STALE_POSITION", "NOT_OURS", "MANAGED_RULE", "WALLED":
		return http.StatusConflict
	case "TIME_BUDGET":
		return http.StatusServiceUnavailable
	}
	return http.StatusBadGateway
}

const (
	// A proxy in front of the server may give up after a minute, so no operation
	// starts that could end later than this.
	publishFor = 55 * time.Second
	perCall    = 8 * time.Second
)

// stop ends a publication for a reason of its own.
type stop struct{ code, text string }

func (s *stop) Error() string { return s.text }

// executor applies operations. Before the first change of a list it reads the
// list and compares its digest with that of the draft. Each change of a rule
// that is there carries the digest, and Proxmox refuses it when someone else
// changed the list in between. After each change the list is read again.
type executor struct {
	source
	kit     *api.Kit
	tenant  string // of the caller
	digests map[string]string
	scopes  map[string]*list // what was read last, and options by "scope#options"
	watch   *watch
	started time.Time
}

func (e *executor) apply(ctx context.Context, ops []operation) published {
	out := published{Total: len(ops), Scopes: e.scopes}
	seen := map[string]bool{}
	for i, op := range ops {
		key := op.scope.key()
		calls := op.calls()
		if !seen[key] {
			calls++
		}
		seen[key] = true
		failed := func(code, text string) published {
			out.Failed = &failure{i, op.kind, key, code, text}
			return out
		}
		if time.Since(e.started)+time.Duration(calls)*perCall > publishFor {
			return failed("TIME_BUDGET", "The publish stopped before running out of time: publish again for the remaining changes")
		}
		before, known := e.digests[key], e.scopes[key]
		if known != nil {
			before = known.Digest
		}
		if err := e.run(ctx, op); err != nil {
			// The operation may be half done, and the caller does not know the
			// list as it is now. With the digest from before, the next draft
			// stops instead of doing it again.
			if now := e.scopes[key]; now != nil {
				e.scopes[key] = &list{before, now.Rules}
			}
			var own *stop
			if errors.As(err, &own) {
				return failed(own.code, own.text)
			}
			text, code := err.Error(), "PVE_ERROR"
			if lower := strings.ToLower(text); strings.Contains(lower, "detected modified configuration") || strings.Contains(lower, "file changed by other user") {
				code = "DIGEST_CONFLICT"
			}
			return failed(code, firstUnits(text, 500))
		}
		out.Applied++
	}
	return out
}

func firstUnits(s string, n int) string {
	units := utf16.Encode([]rune(s))
	return string(utf16.Decode(units[:min(n, len(units))]))
}

// trimmed is a text as Proxmox stores it. JavaScript also trims the mark that
// some editors put before a text.
func trimmed(s string) string {
	return strings.TrimFunc(s, func(c rune) bool { return unicode.IsSpace(c) || c == '\uFEFF' })
}

func text(row object, key string) string {
	if row[key] == nil {
		return ""
	}
	return trimmed(pveform.Text(row[key]))
}

func (e *executor) read(ctx context.Context, s scope) (*list, error) {
	rows, err := e.rows(ctx, s.path()+"/rules")
	if err != nil {
		return nil, err
	}
	l := &list{Rules: &rows}
	for _, row := range rows {
		if digest, ok := row["digest"].(string); ok {
			l.Digest = digest
			break
		}
	}
	e.scopes[s.key()] = l
	return l, nil
}

// list returns the rules of a scope as they are now.
func (e *executor) list(ctx context.Context, s scope) (*list, error) {
	if known := e.scopes[s.key()]; known != nil {
		return known, nil
	}
	l, err := e.read(ctx, s)
	if err != nil {
		return nil, err
	}
	if expected, given := e.digests[s.key()]; given && expected != l.Digest {
		return nil, &stop{"DIGEST_CONFLICT", "The rules of this scope were changed in Proxmox since they were read: discard this section's changes, then publish again"}
	}
	return l, nil
}

func (e *executor) write(ctx context.Context, method, path string, form proxmox.Form) error {
	q := proxmox.Request{Method: method, Path: path}
	if form != nil {
		q.Body = form
	}
	_, err := e.client.PVE(ctx, e.conn, q)
	return err
}

func (e *executor) run(ctx context.Context, op operation) error {
	switch op.kind {
	case "rule.add":
		return e.add(ctx, op)
	case "options.set":
		return e.setOptions(ctx, op)
	case "guest.enable":
		return e.enable(ctx, op.scope)
	}
	l, err := e.list(ctx, op.scope)
	if err != nil {
		return err
	}
	if err := checkPlace(*l.Rules, op); err != nil {
		return err
	}
	if op.scope.kind == "guest" {
		if address, err := e.keptFor(ctx, op.scope, (*l.Rules)[op.pos]); err != nil {
			return err
		} else if address != "" {
			return &stop{"MANAGED_RULE", ofAnAddress + address}
		}
	}
	path := op.scope.path() + "/rules/" + strconv.Itoa(op.pos)
	switch op.kind {
	case "rule.edit":
		err = e.write(ctx, "PUT", path, editForm(op.rule, l.Digest))
	case "rule.delete":
		if l.Digest != "" {
			path += "?digest=" + proxmox.Escape(l.Digest)
		}
		err = e.write(ctx, "DELETE", path, nil)
	case "rule.move":
		err = e.move(ctx, op.scope, op.pos, op.to, l.Digest)
	}
	if err != nil {
		return err
	}
	_, err = e.read(ctx, op.scope)
	return err
}

// checkPlace makes sure that an operation hits the rule it was made for, and no
// rule of the engine.
func checkPlace(rules []object, op operation) error {
	if op.pos >= len(rules) {
		return &stop{"STALE_POSITION", fmt.Sprintf("There is no rule at position %d any more", op.pos)}
	}
	rule := rules[op.pos]
	if ofEngine(field(rule, "comment")) {
		return &stop{"MANAGED_RULE", "This rule belongs to the micro-segmentation engine"}
	}
	if ofWall(field(rule, "comment")) {
		return &stop{"MANAGED_RULE", "This rule belongs to the wall of the guest"}
	}
	if op.expect != nil && !sameRule(rule, op.expect) {
		return &stop{"STALE_POSITION", fmt.Sprintf("The rule at position %d is not the one the draft was made on", op.pos)}
	}
	if op.kind == "rule.move" {
		for i := min(op.pos, op.to); i <= max(op.pos, op.to) && i < len(rules); i++ {
			if ofEngine(field(rules[i], "comment")) {
				return &stop{"MANAGED_RULE", "A rule cannot be moved across a rule of the micro-segmentation engine"}
			}
		}
	}
	return nil
}

func sameRule(rule object, want map[string]string) bool {
	return !slices.ContainsFunc(expectFields, func(key string) bool { return text(rule, key) != trimmed(want[key]) })
}

// move puts a rule at another position. Proxmox wants to know the rule it goes
// before, in the list that still has it.
func (e *executor) move(ctx context.Context, s scope, pos, to int, digest string) error {
	if to > pos {
		to++
	}
	form := withDigest(proxmox.Form{{"moveto", strconv.Itoa(to)}}, digest)
	return e.write(ctx, "PUT", s.path()+"/rules/"+strconv.Itoa(pos), form)
}

func withDigest(form proxmox.Form, digest string) proxmox.Form {
	if digest != "" {
		form.Add("digest", digest)
	}
	return form
}

// add creates a rule. Proxmox puts it on top, so one for further down is then
// moved, if it is still the rule on top.
func (e *executor) add(ctx context.Context, op operation) error {
	l, err := e.list(ctx, op.scope)
	if err != nil {
		return err
	}
	if low, high := freePlaces(*l.Rules); op.to < low || op.to > high {
		return &stop{"MANAGED_RULE", "A rule cannot be put among the rules of the micro-segmentation engine"}
	}
	if err := e.write(ctx, "POST", op.scope.path()+"/rules", createForm(op.rule)); err != nil {
		return err
	}
	if l, err = e.read(ctx, op.scope); err != nil || op.to == 0 {
		return err
	}
	if len(*l.Rules) == 0 || !sameRule((*l.Rules)[0], op.rule) {
		return &stop{"NOT_OURS", fmt.Sprintf("Rule created at the top, not moved to position %d: the rule at the top is not the one just created", op.to)}
	}
	if err := e.move(ctx, op.scope, 0, op.to, l.Digest); err != nil {
		return err
	}
	_, err = e.read(ctx, op.scope)
	return err
}

// freePlaces are the first and last position for a new rule: below the rules of
// the engine at the top and above those it has at the end.
func freePlaces(rules []object) (low, high int) {
	high = len(rules)
	for high > 0 && ofEngine(field(rules[high-1], "comment")) {
		high--
	}
	for low < high && ofEngine(field(rules[low], "comment")) {
		low++
	}
	return low, high
}

func createForm(rule map[string]string) proxmox.Form {
	form := proxmox.Form{{"type", rule["type"]}, {"action", rule["action"]}, {"enable", rule["enable"]}}
	for _, key := range ruleTexts {
		if v := rule[key]; v != "" && !(key == "log" && v == "nolog") {
			form.Add(key, v)
		}
	}
	return form
}

func editForm(patch map[string]string, digest string) proxmox.Form {
	form := proxmox.Form{}
	var cleared []string
	for _, key := range append([]string{"type", "action", "enable"}, ruleTexts...) {
		v, given := patch[key]
		switch {
		case !given:
		case v == "":
			cleared = append(cleared, key)
		default:
			form.Add(key, v)
		}
	}
	if len(cleared) > 0 {
		form.Add("delete", strings.Join(cleared, ","))
	}
	return withDigest(form, digest)
}

// setOptions writes options with the digest read just before. The engine owns
// some of those of a guest that has its rules.
func (e *executor) setOptions(ctx context.Context, op operation) error {
	owned := func(key string) bool { _, ok := op.options[key]; return ok }
	if op.scope.kind == "guest" && slices.ContainsFunc([]string{"enable", "policy_in", "log_level_in"}, owned) {
		l, err := e.list(ctx, op.scope)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(*l.Rules, func(r object) bool { return ofEngine(field(r, "comment")) }) {
			return &stop{"MANAGED_RULE", "The micro-segmentation engine owns the firewall switch, the inbound policy and log level of this guest"}
		}
	}
	w, err := e.wall(ctx, op.scope)
	if err != nil {
		return err
	}
	if why := w.keeps(op.options); why != "" {
		return &stop{"WALLED", why}
	}
	path, key := op.scope.path()+"/options", op.scope.key()+"#options"
	current, err := proxmox.Get[object](ctx, e.client, e.conn, path)
	if err != nil {
		return err
	}
	digest := field(current, "digest")
	if expected, given := e.digests[key]; given && expected != digest {
		return &stop{"DIGEST_CONFLICT", "The firewall options of this scope were changed in Proxmox since they were read"}
	}
	form := proxmox.Form{}
	for _, name := range slices.Concat(optionNames, switches[op.scope.kind]) {
		if v, given := op.options[name]; given {
			form.Add(name, v)
		}
	}
	if err := e.handOver(ctx, w, op.options, e.write(ctx, "PUT", path, withDigest(append(form, w.theirs(op.options, current)...), digest))); err != nil {
		return err
	}
	e.scopes[key] = &list{Digest: digest}
	return nil
}

func (e *executor) wall(ctx context.Context, s scope) (*Wall, error) {
	if s.kind != "guest" {
		return nil, nil
	}
	return Walled(ctx, e.kit.DB, e.conn.ID, s.vmType, s.vmid)
}

// handOver goes on after a change of options, which may have failed.
func (e *executor) handOver(ctx context.Context, w *Wall, options map[string]string, err error) error {
	if err == nil || proxmox.MaybeDone(err) {
		err = errors.Join(err, w.handOver(ctx, e.kit.DB, options))
	}
	return err
}

// enable turns the firewall of a guest on: in its options, and then on each
// network card.
func (e *executor) enable(ctx context.Context, s scope) error {
	path := s.path() + "/options"
	options, err := proxmox.Get[object](ctx, e.client, e.conn, path)
	if err != nil {
		return err
	}
	w, err := e.wall(ctx, s)
	if err != nil {
		return err
	}
	on, form := map[string]string{"enable": "1"}, proxmox.Form{}
	if !turnedOn(options) {
		form.Add("enable", "1")
	}
	if form = append(form, w.theirs(on, options)...); len(form) > 0 {
		err = e.write(ctx, "PUT", path, withDigest(form, field(options, "digest")))
	}
	if err = e.handOver(ctx, w, on, err); err != nil {
		return err
	}
	path = pathOf(s.vmType, s.node, s.vmid) + "/config"
	config, err := proxmox.Get[object](ctx, e.client, e.conn, path)
	if err != nil {
		return err
	}
	form = proxmox.Form{}
	for i := range maxCards {
		name := "net" + strconv.Itoa(i)
		if line, ok := config[name].(string); ok && !filtered(line) {
			form.Add(name, filteredCard(line))
		}
	}
	if len(form) == 0 {
		return nil
	}
	if err := e.write(ctx, "PUT", path, withDigest(form, field(config, "digest"))); err != nil {
		return err
	}
	e.watch.cardsSet(e.conn, s.vmType, s.vmid, true)
	return nil
}

func firewallOption(line string) (options []string, at int) {
	options = strings.Split(line, ",")
	return options, slices.IndexFunc(options, func(o string) bool { return strings.HasPrefix(o, "firewall=") })
}

func filtered(line string) bool {
	options, at := firewallOption(line)
	return at >= 0 && options[at] == "firewall=1"
}

// filteredCard turns the firewall of a card on and leaves the rest as it is.
func filteredCard(line string) string {
	options, at := firewallOption(line)
	if at < 0 {
		return line + ",firewall=1"
	}
	options[at] = "firewall=1"
	return strings.Join(options, ",")
}
