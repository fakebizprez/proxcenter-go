package connections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/x509"
	"encoding/pem"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// item is one line of a connection check. The interface has a sentence for each
// hint, which takes the params.
type item struct {
	ID     string `json:"id"`
	Probe  string `json:"probe"`
	Status string `json:"status"` // ok, warn, fail or skip
	Hint   string `json:"hint"`
	Params object `json:"params"`
}

func newItem(id, status, hint string, params object) item {
	probe, _, _ := strings.Cut(id, ".")
	return item{id, probe, status, hint, params}
}

const (
	apiWait  = 6 * time.Second
	tlsWait  = 5 * time.Second
	readWait = 8 * time.Second
	sshWait  = 10 * time.Second
)

// spare is another address of the cluster, for when the first is down.
type spare struct {
	Node, IP string
	Verified bool
}

// checker checks a cluster.
type checker struct {
	*api.Call
	row    row
	conn   proxmox.Connection
	spares []spare
}

// check looks at everything ProxCenter needs from a cluster: its addresses,
// certificate, privileges, versions, clocks and quorum, and SSH.
func check(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	ctx, id := c.Context(), c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return err
	}
	r, err := managed(c, id)
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	if err != nil {
		return err
	}
	if r.Type != "pve" {
		return bad("Connection check is only available for Proxmox VE connections")
	}
	k := checker{Call: c, row: r}
	if k.conn, err = c.PVE(id); err != nil {
		return err
	}
	rows, err := c.DB.Query(ctx, `SELECT node, ip, "ipVerified" FROM "ManagedHost" WHERE "connectionId" = $1 AND enabled AND ip <> '' ORDER BY node`, id)
	if err != nil {
		return err
	}
	if k.spares, err = pgx.CollectRows(rows, pgx.RowToStructByPos[spare]); err != nil {
		return err
	}

	var (
		wave  sync.WaitGroup
		found [7][]item
		nodes nodeList
	)
	run := func(at int, probe string, budget time.Duration, f func(context.Context) []item) {
		wave.Go(func() { found[at] = guard(ctx, probe, budget, f) })
	}
	run(0, "api", 10*time.Second, k.addresses)
	run(1, "tls", 8*time.Second, k.certificate)
	wave.Go(func() { nodes = k.nodes(ctx) })
	wave.Wait()
	run(2, "privileges", 10*time.Second, k.privileges)
	run(3, "version", 12*time.Second, func(ctx context.Context) []item { return k.versions(ctx, nodes) })
	run(4, "clock", 12*time.Second, func(ctx context.Context) []item { return k.clocks(ctx, nodes) })
	run(5, "quorum", 10*time.Second, k.quorum)
	wave.Wait()
	// A host that is down is the finding. Logging in too would only add to what
	// a node counts as an attack.
	ready := slices.ContainsFunc(found[0], func(i item) bool { return i.ID == "api.primary" && i.Status == "ok" }) &&
		!slices.ContainsFunc(found[1], func(i item) bool { return i.ID == "tls.certificate" && i.Status == "fail" })
	run(6, "ssh", 15*time.Second, func(ctx context.Context) []item { return k.logins(ctx, nodes, ready) })
	wave.Wait()
	return c.JSON(http.StatusOK, object{"items": slices.Concat(found[:]...)})
}

// guard gives a probe a time limit, after which it is one failed item.
func guard(ctx context.Context, probe string, budget time.Duration, f func(context.Context) []item) []item {
	ctx, stop := context.WithTimeout(ctx, budget)
	defer stop()
	done := make(chan []item, 1)
	go func() { done <- f(ctx) }()
	select {
	case items := <-done:
		return items
	case <-ctx.Done():
		return []item{newItem(probe, "fail", "probe.timeout", object{"probe": probe, "timeoutMs": budget.Milliseconds()})}
	}
}

func (k checker) get(ctx context.Context, path string) (v any, err error) {
	raw, err := k.Proxmox.PVE(ctx, k.conn, proxmox.Request{Path: path, Timeout: readWait})
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &v)
	}
	return v, err
}

// Why a request got no answer.
var (
	errorCode = regexp.MustCompile(`\b(ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ENOTFOUND|EAI_AGAIN|ECONNRESET|EPIPE|ETIMEDOUT|EHOSTDOWN)\b`)
	tlsCodes  = []struct{ message, code string }{
		{"self-signed certificate", "DEPTH_ZERO_SELF_SIGNED_CERT"},
		{"certificate has expired", "CERT_HAS_EXPIRED"},
		{"certificate is not yet valid", "CERT_NOT_YET_VALID"},
		{"unable to verify the first certificate", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"},
		{"unable to get local issuer certificate", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"},
		{"does not match certificate", "ERR_TLS_CERT_ALTNAME_INVALID"},
	}
)

// cause sorts a failed request into what the operator must fix: "tls",
// "timeout" or something else, with the short name Node has for it.
func cause(err error) (kind, name string) {
	message := err.Error()
	for _, c := range tlsCodes {
		if strings.Contains(message, c.message) {
			return "tls", c.code
		}
	}
	if strings.Contains(message, "certificate") {
		return "tls", message
	}
	name = message
	if m := errorCode.FindString(message); m != "" {
		name = m
	}
	var c *proxmox.ConnError
	if errors.As(err, &c) && (c.Class == proxmox.NoAnswer || c.Class == proxmox.ConnectTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return "timeout", name
	}
	return "", name
}

// answer is how one address of the cluster responds.
type answer struct {
	hint, reason, version string // hint is empty when it works
	status                int
	took                  int64
}

func (k checker) ask(ctx context.Context, baseURL string) answer {
	conn := k.conn
	conn.ID, conn.BaseURL = "", baseURL // without an id no other node answers
	start := time.Now()
	raw, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Path: "/version", Timeout: apiWait})
	took := time.Since(start).Milliseconds()
	if s := (*proxmox.StatusError)(nil); errors.As(err, &s) {
		switch {
		case s.Status == http.StatusUnauthorized:
			return answer{hint: "api.unauthorized", reason: "HTTP 401", status: s.Status}
		case s.Status < 200 || s.Status >= 300:
			return answer{hint: "api.httpError", reason: "HTTP " + strconv.Itoa(s.Status), status: s.Status}
		}
	} else if err != nil {
		kind, reason := cause(err)
		return answer{hint: map[string]string{"tls": "api.tlsRejected", "timeout": "api.timeout", "": "api.unreachable"}[kind], reason: reason}
	}
	var v any
	_ = json.Unmarshal(raw, &v)
	return answer{version: versionOf(v), took: took}
}

func (k checker) addresses(ctx context.Context) []item {
	host := proxmox.Hostname(k.conn.BaseURL)
	first := k.ask(ctx, k.conn.BaseURL)
	items := []item{newItem("api.primary", "ok", "api.ok", object{"host": host, "version": first.version, "latencyMs": first.took})}
	if first.hint != "" {
		params := object{"host": host, "error": first.reason, "timeoutMs": apiWait.Milliseconds()}
		if first.status != 0 {
			params["status"] = first.status
		}
		if first.hint == "api.tlsRejected" {
			params["reason"] = first.reason
		}
		items[0] = newItem("api.primary", "fail", first.hint, params)
	}
	if k.conn.BehindProxy {
		return append(items, newItem("api.fallback", "skip", "api.fallbackBehindProxy", object{"host": host}))
	}
	others := slices.DeleteFunc(slices.Clone(k.spares), func(s spare) bool { return s.IP == host })
	if len(others) == 0 {
		return append(items, newItem("api.fallback", "skip", "api.noFallbackHosts", object{"host": host}))
	}
	return append(items, forEach(others, func(s spare) item {
		id, params := "api.fallback."+s.Node, object{"node": s.Node, "host": s.IP}
		got := k.ask(ctx, withHost(k.conn.BaseURL, s.IP))
		if got.hint == "" {
			params["latencyMs"], params["version"] = got.took, got.version
			if s.Verified {
				return newItem(id, "ok", "api.fallbackOk", params)
			}
			return newItem(id, "ok", "api.fallbackOkUnverified", params)
		}
		// An address that was only guessed says nothing about the node.
		if s.Verified && got.hint == "api.tlsRejected" {
			params["reason"] = got.reason
			return newItem(id, "warn", "api.fallbackTlsRejected", params)
		}
		params["error"] = got.reason
		if s.Verified {
			return newItem(id, "warn", "api.fallbackUnreachable", params)
		}
		return newItem(id, "warn", "api.fallbackUnverifiedUnreachable", params)
	})...)
}

// withHost puts another host into an address.
func withHost(baseURL, host string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	if strings.Contains(host, ":") {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	u.Host = host
	return strings.TrimSuffix(u.String(), "/")
}

// forEach asks about every entry at the same time.
func forEach[T any](of []T, f func(T) item) []item {
	out := make([]item, len(of))
	var work sync.WaitGroup
	for i, v := range of {
		work.Go(func() { out[i] = f(v) })
	}
	work.Wait()
	return out
}

func (k checker) certificate(ctx context.Context) []item {
	host := proxmox.Hostname(k.conn.BaseURL)
	const id, pin = "tls.certificate", "tls.fingerprint"
	unchecked := newItem(pin, "skip", "tls.pinUnchecked", object{"host": host})
	if u, err := url.Parse(k.conn.BaseURL); err != nil || u.Scheme != "https" {
		return []item{newItem(id, "skip", "tls.notHttps", object{"host": host}), unchecked}
	}
	timed, stop := context.WithTimeout(ctx, tlsWait)
	defer stop()
	seen, err := proxmox.ProbeTLS(timed, k.conn.BaseURL)
	var cert *x509.Certificate
	if err == nil {
		if block, _ := pem.Decode([]byte(seen.PEM)); block != nil {
			cert, err = x509.ParseCertificate(block.Bytes)
		} else {
			err = errors.New("no certificate presented")
		}
	}
	if err != nil {
		_, reason := cause(err)
		if timed.Err() != nil {
			reason = fmt.Sprintf("TLS handshake timeout after %dms", tlsWait.Milliseconds())
		}
		return []item{newItem(id, "fail", "tls.unreachable", object{"host": host, "error": reason}), unchecked}
	}
	items := []item{judgeCertificate(host, cert, time.Now(), k.conn, seen)}
	print, want := seen.Certificate.Fingerprint, text(k.row.Fingerprint)
	switch {
	case want == "":
		return append(items, newItem(pin, "skip", "tls.noPin", object{"host": host}))
	case proxmox.NormalizeFingerprint(want) == proxmox.NormalizeFingerprint(print):
		return append(items, newItem(pin, "ok", "tls.pinMatch", object{"host": host, "fingerprint": print}))
	}
	return append(items, newItem(pin, "fail", "tls.pinMismatch", object{"host": host, "expected": want, "actual": print}))
}

func judgeCertificate(host string, cert *x509.Certificate, now time.Time, conn proxmox.Connection, seen *proxmox.Probe) item {
	day := func(t time.Time) string { return t.UTC().Format(time.DateOnly) }
	left := cert.NotAfter.Sub(now)
	days := int(left.Hours() / 24)
	params := object{"host": host, "days": days, "validTo": day(cert.NotAfter)}
	trusted := seen.TrustedBySystem
	if conn.Trust != nil && !conn.InsecureTLS {
		trusted = conn.Trust.Vouches(seen.PEM, host)
	}
	const id = "tls.certificate"
	switch {
	case left < 0:
		return newItem(id, "fail", "tls.expired", object{"host": host, "validTo": day(cert.NotAfter)})
	case cert.NotBefore.After(now):
		return newItem(id, "fail", "tls.notYetValid", object{"host": host, "validFrom": day(cert.NotBefore)})
	case days <= 30:
		return newItem(id, "warn", "tls.expiringSoon", params)
	case trusted:
		return newItem(id, "ok", "tls.ok", params)
	case conn.InsecureTLS:
		return newItem(id, "ok", "tls.okUntrusted", params)
	}
	reason := "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
	if seen.Certificate.SelfSigned {
		reason = "DEPTH_ZERO_SELF_SIGNED_CERT"
	}
	return newItem(id, "warn", "tls.untrusted", object{"host": host, "days": days, "reason": reason})
}

func (k checker) privileges(ctx context.Context) []item {
	token, _, _ := strings.Cut(string(k.conn.Token), "=")
	user, name, isToken := strings.Cut(token, "!")
	var (
		work     sync.WaitGroup
		separate *bool
	)
	if isToken {
		work.Go(func() {
			v, _ := k.get(ctx, "/access/users/"+proxmox.Escape(user)+"/token/"+proxmox.Escape(name))
			separate = separated(v)
		})
	}
	v, err := k.get(ctx, "/access/permissions")
	work.Wait()
	if err != nil {
		return []item{newItem("privileges", "fail", "privileges.unreadable", object{"tokenId": token, "error": err.Error()})}
	}
	permissions, _ := v.(object)
	return judgeRights(permissions, token, separate)
}

// nodeList is the nodes of a cluster, or why they cannot be read.
type nodeList struct {
	online, offline []string
	err             error
}

func (k checker) nodes(ctx context.Context) (l nodeList) {
	v, err := k.get(ctx, "/nodes")
	l.err = err
	for _, n := range objects(v) {
		name := loose.Text(n["node"])
		if status := loose.Text(n["status"]); name != "" && status != "" && status != "online" {
			l.offline = append(l.offline, name)
		} else if name != "" {
			l.online = append(l.online, name)
		}
	}
	return l
}

// each asks every node that is up and names the others.
func (l nodeList) each(probe string, f func(node string) item) []item {
	if l.err != nil {
		return []item{newItem(probe, "skip", "nodes.unreadable", object{"error": l.err.Error()})}
	}
	items := forEach(l.online, f)
	for _, node := range l.offline {
		items = append(items, newItem(probe+"."+node, "skip", "node.offline", object{"node": node}))
	}
	return items
}

// gates are the features that need a newer Proxmox VE, the newest first.
var gates = []struct {
	feature      string
	major, minor int
}{
	{"warmMigration", 9, 0}, {"haAffinityRules", 9, 0}, {"sdnFabrics", 9, 0}, {"vnetFirewall", 8, 3}, {"nestedPools", 8, 1}, {"hardwareMappings", 8, 0},
}

const oldestPVE = 7

var releaseForm = regexp.MustCompile(`([0-9]+)\.([0-9]+)`)

func (k checker) versions(ctx context.Context, nodes nodeList) []item {
	releases := map[string]string{}
	var mu sync.Mutex
	items := nodes.each("version", func(node string) item {
		id := "version." + node
		v, err := k.get(ctx, "/nodes/"+proxmox.Escape(node)+"/version")
		if err != nil {
			return newItem(id, "fail", "version.unreadable", object{"node": node, "error": err.Error()})
		}
		o, _ := v.(object)
		version, ok := o["version"].(string)
		if !ok {
			version = "unknown"
		}
		m := releaseForm.FindStringSubmatch(version)
		if m == nil {
			return newItem(id, "warn", "version.unreadable", object{"node": node, "error": `unparsable version "` + version + `"`})
		}
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		mu.Lock()
		releases[node] = fmt.Sprintf("%d.%d", major, minor)
		mu.Unlock()
		if major < oldestPVE {
			return newItem(id, "warn", "version.belowSupported", object{"node": node, "version": version, "min": oldestPVE})
		}
		var closed []string
		required := ""
		for _, g := range gates {
			if major < g.major || major == g.major && minor < g.minor {
				if required == "" {
					required = fmt.Sprintf("%d.%d", g.major, g.minor)
				}
				closed = append(closed, g.feature)
			}
		}
		if len(closed) > 0 {
			return newItem(id, "warn", "version.gated", object{"node": node, "version": version, "required": required, "features": closed})
		}
		return newItem(id, "ok", "version.ok", object{"node": node, "version": version})
	})
	var named []string
	mixed, last := false, ""
	for _, node := range nodes.online {
		if release := releases[node]; release != "" {
			named = append(named, node+" "+release)
			mixed = mixed || last != "" && last != release
			last = release
		}
	}
	if mixed {
		items = append(items, newItem("version.cluster", "warn", "version.mixed", object{"versions": strings.Join(named, ", ")}))
	}
	return items
}

func isForbidden(err error) bool {
	var s *proxmox.StatusError
	return errors.As(err, &s) && s.Status == http.StatusForbidden
}

func (k checker) clocks(ctx context.Context, nodes nodeList) []item {
	return nodes.each("clock", func(node string) item {
		id := "clock." + node
		before := time.Now()
		v, err := k.get(ctx, "/nodes/"+proxmox.Escape(node)+"/time")
		middle := before.Add(time.Since(before) / 2) // when the node read its clock
		o, _ := v.(object)
		at, ok := loose.Numeric(o["time"])
		switch {
		case isForbidden(err):
			return newItem(id, "skip", "clock.forbidden", object{"node": node})
		case err == nil && !ok:
			err = errors.New("no time in answer")
			fallthrough
		case err != nil:
			return newItem(id, "fail", "clock.unreadable", object{"node": node, "error": err.Error()})
		}
		off := loose.Round(at-float64(middle.UnixMilli())/1000, 0)
		zone, _ := o["timezone"].(string)
		status := "ok"
		if off > 120 || off < -120 {
			status = "fail"
		} else if off > 30 || off < -30 {
			status = "warn"
		}
		return newItem(id, status, "clock."+status, object{"node": node, "skewSeconds": off, "timezone": zone})
	})
}

func (k checker) quorum(ctx context.Context) []item {
	v, err := k.get(ctx, "/cluster/status")
	one := func(status, hint string, params object) []item {
		return []item{newItem("quorum", status, hint, params)}
	}
	if isForbidden(err) {
		return one("skip", "quorum.forbidden", object{})
	}
	if err != nil {
		return one("fail", "quorum.unreadable", object{"error": err.Error()})
	}
	var cluster object
	var down []string
	total := 0
	for _, e := range objects(v) {
		switch e["type"] {
		case "cluster":
			if cluster == nil {
				cluster = e
			}
		case "node":
			total++
			if !yes(e["online"]) {
				name := loose.Text(e["name"])
				if name == "" {
					name = "?"
				}
				down = append(down, name)
			}
		}
	}
	if cluster == nil {
		return one("ok", "quorum.standalone", object{"total": total})
	}
	name, _ := cluster["name"].(string)
	params := object{"cluster": name, "online": total - len(down), "total": total}
	switch {
	case !yes(cluster["quorate"]):
		return one("fail", "quorum.lost", params)
	case len(down) > 0:
		params["offline"], params["nodes"] = len(down), strings.Join(down, ", ")
		return one("warn", "quorum.degraded", params)
	}
	return one("ok", "quorum.ok", params)
}

var (
	keyRefusal  = regexp.MustCompile(`(?i)host[\s_-]?key\s+mismatch|host key of \S+ (?:changed|is not confirmed)`)
	authRefusal = regexp.MustCompile(`(?i)authentication methods failed|permission denied|auth`)
	lateAnswer  = regexp.MustCompile(`(?i)timeout|ETIMEDOUT`)
)

func (k checker) logins(ctx context.Context, nodes nodeList, ready bool) []item {
	skip := func(hint string) []item { return []item{newItem("ssh", "skip", hint, object{})} }
	if !k.row.SSH {
		return skip("ssh.disabled")
	}
	if !ready {
		return skip("ssh.prerequisitesFailed")
	}
	access := sshAccess(k.Call, k.row)
	if access.Port == 0 {
		access.Port = 22
	}
	if access.Key == "" && access.Password == "" {
		return skip("ssh.noCredentials")
	}
	return nodes.each("ssh", func(node string) item {
		id, a := "ssh."+node, access
		params := object{"node": node, "host": "", "port": a.Port, "user": a.User}
		at, err := k.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: k.row.ID, BaseURL: k.conn.BaseURL, BehindProxy: k.conn.BehindProxy, SSHPort: a.Port}, node)
		var got nodessh.Result
		if err == nil {
			a.Host, a.Port = at.Host, at.Port
			params["host"], params["port"] = at.Host, at.Port
			got, err = k.SSH.RunAs(ctx, a, nodessh.Command{Op: nodessh.OpTest, Line: nodessh.HostnameCommand, Timeout: sshWait})
		}
		if err != nil {
			k.Log.Error("cannot check SSH", "connection", k.row.ID, "node", node, "error", err)
			params["error"] = loginError(err)
			return newItem(id, "fail", "ssh.failed", params)
		}
		if got.Success {
			params["hostname"] = strings.TrimSpace(got.Output)
			return newItem(id, "ok", "ssh.ok", params)
		}
		params["error"] = got.Error
		hint := "ssh.failed"
		switch {
		case keyRefusal.MatchString(got.Error):
			hint = "ssh.hostKeyMismatch"
		case authRefusal.MatchString(got.Error):
			hint = "ssh.authFailed"
		case lateAnswer.MatchString(got.Error):
			hint = "ssh.timeout"
		}
		return newItem(id, "fail", hint, params)
	})
}
