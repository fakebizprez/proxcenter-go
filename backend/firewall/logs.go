package firewall

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// guestLog answers with the log of a guest as Proxmox has it: the first lines,
// or with "page" the newest ones a page at a time.
func guestLog(r *request) error {
	query := r.R.URL.Query()
	if query.Has("page") {
		p, err := pageOf(r.Context(), query, r.source().pages(guestPath(r)))
		if err != nil {
			return err
		}
		return r.JSON(http.StatusOK, struct {
			Total int     `json:"total"`
			Lines []entry `json:"lines"`
		}{p.total, append([]entry{}, p.lines...)})
	}
	number := func(text string) string {
		n, ok := loose.Numeric(text)
		if !ok {
			return "NaN"
		}
		return loose.Text(n)
	}
	path := guestPath(r) + "/log?limit=" + number(cmp.Or(query.Get("limit"), "50"))
	for _, key := range []string{"since", "until"} {
		if n := number(query.Get(key)); n != "0" && n != "NaN" {
			path += "&" + key + "=" + proxmox.Escape(n)
		}
	}
	rows, err := r.source().rows(r.Context(), path)
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, rows)
}

// pageOf reads one page. Page 0 has the end of the log. "total" is the length
// the caller saw on its first page, so that the pages stay where they are while
// the log grows. "after" asks for what came after a number of lines.
func pageOf(ctx context.Context, asked url.Values, read pages) (page, error) {
	whole := func(name string, least, usual int) int {
		if n, err := strconv.Atoi(asked.Get(name)); err == nil && digits.MatchString(asked.Get(name)) && n >= least && n <= 1<<53 {
			return n
		}
		return usual
	}
	size := min(2000, whole("size", 1, 20))
	if after := whole("after", 0, -1); after >= 0 {
		return read(ctx, query{start: after, limit: size})
	}
	total := whole("total", 0, -1)
	if total < 0 {
		head, err := read(ctx, query{limit: 1})
		if err != nil {
			return page{}, err
		}
		total = head.total
	}
	number := whole("page", 0, 0)
	if number > total/size {
		return page{total: total}, nil
	}
	end := total - number*size
	if end <= 0 {
		return page{total: total}, nil
	}
	start := max(0, end-size)
	p, err := read(ctx, query{start: start, limit: end - start})
	return page{total, p.lines}, err
}

// logs answers with the parsed firewall log of a guest, a security group, a
// node or the rules of the hosts of a cluster.
type logs struct{ gate *gate }

const (
	maxWindow = 7 * 24 * 3600 // Proxmox keeps no more
	maxRows   = 5000
)

var (
	logNode  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
	logGroup = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
)

func (l *logs) answer(c *api.Call) error {
	query := c.R.URL.Query()
	kind := query.Get("scope")
	// Every other log has the traffic of all customers on the cluster.
	if kind != "vm" {
		if err := c.NotIaaS(); err != nil {
			return err
		}
	}
	return onConnection(c, c.Param("connectionId"), view, func(r *request) error {
		seconds := 3600
		if query.Has("window") {
			n, ok := loose.Whole(query.Get("window"))
			if !ok || n <= 0 || n > maxWindow {
				return bad("invalid window")
			}
			seconds = n
		}
		v := &logView{request: r, gate: l.gate, since: time.Unix(time.Now().Unix()-int64(seconds), 0)}
		v.warnings, v.rows = []warning{}, []logRow{}
		node, group := query.Get("node"), query.Get("group")
		if (kind == "vm" || kind == "node") && !logNode.MatchString(node) {
			return bad("invalid node")
		}
		var err error
		switch kind {
		case "group":
			if !logGroup.MatchString(group) {
				return bad("invalid group")
			}
			err = v.everyNode(func(p line) bool { return p.group != "" && strings.EqualFold(p.group, group) })
		case "vm":
			vmType := query.Get("vmType")
			if vmType != "qemu" && vmType != "lxc" {
				return bad("invalid vmType")
			}
			vmid, ok := loose.Whole(query.Get("vmid"))
			if !ok || vmid <= 0 {
				return bad("invalid vmid")
			}
			if err := r.checkGuest(vmType, node, strconv.Itoa(vmid)); err != nil {
				return err
			}
			if !isNode(node) || !vmidForm.MatchString(strconv.Itoa(vmid)) {
				return api.Refuse(http.StatusInternalServerError, "Invalid guest")
			}
			err = v.guest(vmType, node, vmid)
		case "node":
			if !isNode(node) {
				return api.Refuse(http.StatusInternalServerError, "Invalid node name")
			}
			err = v.node(node)
		case "cluster":
			err = v.everyNode(func(p line) bool { return p.vmid == 0 && p.group == "" && p.guest < 0 })
		default:
			return bad("scope must be vm, group, node or cluster")
		}
		if err != nil {
			return err
		}
		return r.JSON(http.StatusOK, v.result())
	})
}

type warning struct {
	Node    string `json:"node"`
	Kind    string `json:"kind"` // "permission", "offline", "error" or "partial"
	Message string `json:"message"`
	// Before is when the lines begin that a partial read has, in milliseconds.
	Before int64 `json:"missingBefore,omitempty"`
}

type logRow struct {
	ID         string `json:"id"`
	Node       string `json:"node"`
	Time       int64  `json:"ts"` // in milliseconds
	Level      int    `json:"level"`
	Chain      string `json:"chain"`
	Direction  string `json:"direction,omitempty"`
	Action     string `json:"action,omitempty"`
	Deduced    bool   `json:"actionInferred"`
	Policy     bool   `json:"policy"`
	Origin     string `json:"origin"` // "group", "guest" or "host"
	Group      string `json:"group,omitempty"`
	VMID       *int   `json:"vmid,omitempty"`
	Source     string `json:"src,omitempty"`
	Target     string `json:"dst,omitempty"`
	Protocol   string `json:"proto,omitempty"`
	SourcePort *int   `json:"sport,omitempty"`
	TargetPort *int   `json:"dport,omitempty"`
	ICMP       *int   `json:"icmpType,omitempty"`
	// Rules are the positions of the rules that may have written the line.
	Rules *[]any `json:"ruleCandidates,omitempty"`
	Raw   string `json:"raw"`
}

// logView collects the lines of one answer.
type logView struct {
	*request
	gate  *gate
	since time.Time

	mu       sync.Mutex
	rows     []logRow
	warnings []warning
	cut      bool
	groups   lazy[[]object]
	book     lazy[book]
	rules    func() ([]object, error) // those of the guest, for the log of one
}

// lazy reads something once, for the first line that needs it.
type lazy[T any] struct {
	once  sync.Once
	value T
	err   error
}

func (l *lazy[T]) get(read func() (T, error)) (T, error) {
	l.once.Do(func() { l.value, l.err = read() })
	return l.value, l.err
}

func (v *logView) allGroups() ([]object, error) {
	return v.groups.get(func() ([]object, error) { return v.source().groups(v.Context()) })
}

// addresses reads the aliases and IP sets. Rules that name one that could not
// be read stay candidates.
func (v *logView) addresses() book {
	b, _ := v.book.get(func() (b book, _ error) {
		var both sync.WaitGroup
		both.Go(func() { b.aliases, _ = v.source().aliases(v.Context()) })
		both.Go(func() { b.sets, _ = v.source().sets(v.Context()) })
		both.Wait()
		return b, nil
	})
	return b
}

func (v *logView) log(node, path string) pages {
	return remembered(v.gate.guard(v.conn.ID+"/"+node, v.conn.ID+path, v.source().pages(path)))
}

func (v *logView) nodeLog(node string) pages {
	return v.log(node, "/nodes/"+proxmox.Escape(node)+"/firewall")
}

func (v *logView) warn(node string, err error) {
	kind := "error"
	if noPermission.MatchString(err.Error()) {
		kind = "permission"
	}
	v.add(warning{Node: node, Kind: kind, Message: wording(err)})
}

func (v *logView) add(w warning) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if w.Kind != "partial" || !slices.ContainsFunc(v.warnings, func(o warning) bool { return o.Node == w.Node && o.Kind == w.Kind }) {
		v.warnings = append(v.warnings, w)
	}
}

func wording(err error) string { return strings.TrimSpace(err.Error()) }

func (v *logView) read(node string, log pages, start func() (time.Time, bool, error)) ([]entry, error) {
	if start == nil {
		start = func() (time.Time, bool, error) { return begins(v.Context(), log) }
	}
	w, err := readWindow(v.Context(), log, v.since, start)
	if err != nil {
		return nil, err
	}
	if w.missing != nil {
		partial := warning{Node: node, Kind: "partial", Message: wording(w.missing)}
		if !w.before.IsZero() {
			partial.Before = w.before.UnixMilli()
		}
		v.add(partial)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.cut = v.cut || w.cut
	return w.lines, nil
}

// guest shows the log of a guest, which has its own rules and its policy, and
// from the log of its node the lines of security groups on its cards.
func (v *logView) guest(kind, node string, vmid int) error {
	path := pathOf(kind, node, strconv.Itoa(vmid)) + "/firewall"
	var rules lazy[[]object]
	v.rules = func() ([]object, error) {
		return rules.get(func() ([]object, error) { return v.source().rows(v.Context(), path+"/rules") })
	}
	own, host := v.log(node, path), v.nodeLog(node)
	start := func() (time.Time, bool, error) {
		at, ok, err := begins(v.Context(), host)
		if err != nil { // without Sys.Syslog the first line of the guest is the best guess
			return begins(v.Context(), own)
		}
		return at, ok, nil
	}
	var (
		both         sync.WaitGroup
		lines, hosts []entry
		err          error
	)
	both.Go(func() { lines, err = v.read(node, own, start) })
	both.Go(func() {
		var failed error
		if hosts, failed = v.read(node, host, nil); failed != nil {
			v.warn(node, failed)
		}
	})
	both.Wait()
	if err != nil {
		return err
	}
	v.show(node, "vm", lines, func(line) bool { return true })
	v.show(node, "node", hosts, func(p line) bool { return p.vmid == 0 && p.group != "" && p.guest == vmid })
	return nil
}

func (v *logView) node(node string) error {
	lines, err := v.read(node, v.nodeLog(node), nil)
	if err != nil {
		return err
	}
	v.show(node, "node", lines, func(line) bool { return true })
	return nil
}

// everyNode shows some lines of all nodes. One that cannot be read becomes a
// warning.
func (v *logView) everyNode(keep func(line) bool) error {
	nodes, err := v.source().rows(v.Context(), "/nodes")
	if err != nil {
		return err
	}
	var work sync.WaitGroup
	for _, n := range nodes {
		node := field(n, "node")
		if state := field(n, "status"); state != "" && state != "online" {
			v.add(warning{Node: node, Kind: "offline", Message: state})
			continue
		}
		if !isNode(node) {
			continue
		}
		work.Go(func() {
			lines, err := v.read(node, v.nodeLog(node), nil)
			if err != nil {
				v.warn(node, err)
				return
			}
			v.show(node, "node", lines, keep)
		})
	}
	work.Wait()
	return nil
}

func (v *logView) show(node, log string, lines []entry, keep func(line) bool) {
	rows := []logRow{}
	for _, e := range lines {
		p, ok := readLine(e.T)
		if !ok || !keep(p) {
			continue
		}
		row := logRow{
			ID: node + ":" + log + ":" + loose.Text(float64(e.N.(int))), Node: node, Time: p.at.UnixMilli(), Level: p.level, Chain: p.chain,
			Direction: p.direction, Action: p.action, Policy: p.policy, Origin: "host", Group: p.group,
			Source: p.fields["SRC"], Target: p.fields["DST"], Protocol: p.fields["PROTO"], SourcePort: p.number("SPT"), TargetPort: p.number("DPT"), Raw: p.raw,
		}
		switch {
		case p.group != "":
			row.Origin = "group"
		case p.vmid > 0 || p.guest >= 0:
			row.Origin = "guest"
		}
		if p.vmid > 0 {
			row.VMID = &p.vmid
		} else if p.guest >= 0 {
			row.VMID = &p.guest
		}
		if strings.HasPrefix(strings.ToLower(row.Protocol), "icmp") {
			row.ICMP = p.number("TYPE")
		}
		v.explain(&row, p)
		rows = append(rows, row)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.rows = append(v.rows, rows...)
}

// explain adds which rules may have written a line, and what they did when the
// line does not say. Without the rules it stays as it is.
func (v *logView) explain(row *logRow, p line) {
	var rules []object
	switch {
	case p.group != "":
		groups, err := v.allGroups()
		if err != nil {
			return
		}
		i := slices.IndexFunc(groups, func(g object) bool { return strings.EqualFold(field(g, "group"), p.group) })
		if i < 0 {
			return
		}
		rules, _ = groups[i]["rules"].([]object)
		if p.action == "" {
			p.action = v.addresses().deduce(p, rules)
			row.Action, row.Deduced = p.action, p.action != ""
		}
	case v.rules != nil && p.vmid > 0 && !p.policy && p.action != "":
		var err error
		if rules, err = v.rules(); err != nil {
			return
		}
	default:
		return
	}
	found := []any{}
	for _, rule := range v.addresses().candidates(p, rules) {
		found = append(found, rule["pos"])
	}
	row.Rules = &found
}

func (v *logView) result() any {
	// Of one second, the later line of a log is the newer one.
	slices.Reverse(v.rows)
	slices.SortStableFunc(v.rows, func(a, b logRow) int { return cmp.Compare(b.Time, a.Time) })
	slices.SortStableFunc(v.warnings, func(a, b warning) int { return loose.Compare(a.Node, b.Node) })
	return struct {
		Rows     []logRow  `json:"rows"`
		Warnings []warning `json:"warnings"`
		Cut      bool      `json:"truncated"`
	}{v.rows[:min(len(v.rows), maxRows)], v.warnings, v.cut || len(v.rows) > maxRows}
}
