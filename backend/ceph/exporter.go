package ceph

import (
	"cmp"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

const (
	exporterPort  = 9926
	exporterLimit = 5 << 20
	exporterWait  = 3 * time.Second
	maxExporters  = 20
	addressesKept = 5 * time.Minute
)

// exporters reads the counters of the OSDs from the Ceph exporter on each
// node. Where to connect comes only from Proxmox, never from the request.
type exporters struct {
	client *http.Client

	mu   sync.Mutex
	kept map[string]addresses // by connection and its address
}

type addresses struct {
	at time.Time
	of map[string]string // by node
}

func newExporters() *exporters {
	return &exporters{
		kept: map[string]addresses{},
		client: &http.Client{
			Timeout:       exporterWait,
			Transport:     &http.Transport{DisableKeepAlives: true}, // never through a proxy
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// addresses returns the address of each node. A page reads the counters every
// few seconds, so they are kept for a while.
func (e *exporters) addresses(r *request) (map[string]string, error) {
	key := r.id + " " + r.conn.BaseURL
	e.mu.Lock()
	known, ok := e.kept[key]
	e.mu.Unlock()
	if ok && time.Since(known.at) < addressesKept {
		return known.of, nil
	}
	status, err := r.get("/cluster/status")
	if err != nil {
		return nil, err
	}
	of := map[string]string{}
	for _, row := range list(status) {
		row := rec(row)
		name, ok := row["name"].(string)
		if address := text(row["ip"]); ok && row["type"] == "node" && mayAsk(address) {
			of[name] = address
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, a := range e.kept {
		if time.Since(a.at) >= addressesKept {
			delete(e.kept, k)
		}
	}
	e.kept[key] = addresses{time.Now(), of}
	return of, nil
}

// mayAsk refuses the addresses of ProxCenter itself and those no node has.
func mayAsk(address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	return !a.Is4() || a.As4()[0] != 0 && a.As4()[0] < 224
}

func (r *request) exporterPort() (int, error) {
	var port *int
	if err := r.DB.QueryRow(r.Context(), `SELECT "cephExporterPort" FROM "Connection" WHERE id = $1`, r.id).Scan(&port); err != nil {
		return 0, err
	}
	if port == nil || *port < 1 || *port > 65535 {
		return exporterPort, nil
	}
	return *port, nil
}

// read asks the exporter of a node. reason says why there are no counters:
// "refused", "timeout" or "invalid".
func (e *exporters) read(ctx context.Context, address string, port int) (counters map[int]counter, reason string) {
	target := url.URL{Scheme: "http", Host: net.JoinHostPort(address, strconv.Itoa(port)), Path: "/metrics"}
	req, err := http.NewRequestWithContext(ctx, "GET", target.String(), nil)
	if err != nil {
		return nil, "invalid"
	}
	res, err := e.client.Do(req)
	if err != nil {
		return nil, failure(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, "invalid"
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, exporterLimit+1))
	if err != nil {
		return nil, cmp.Or(map[string]string{"timeout": "timeout"}[failure(err)], "invalid")
	}
	if len(body) > exporterLimit {
		return nil, "invalid"
	}
	return parseCounters(string(body)), ""
}

func failure(err error) string {
	var timeout net.Error
	switch {
	case errors.As(err, &timeout) && timeout.Timeout(), errors.Is(err, context.Canceled),
		errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return "refused"
	}
	return "invalid"
}

// counter has what an OSD did since it started.
type counter struct {
	Reads  float64 `json:"op_r"`
	Writes float64 `json:"op_w"`
	Out    float64 `json:"op_r_out_bytes"`
	In     float64 `json:"op_w_in_bytes"`
}

var (
	daemon  = regexp.MustCompile(`(?:^|,)ceph_daemon="osd\.(\d{1,9})"`)
	metrics = []string{"ceph_osd_op_r", "ceph_osd_op_w", "ceph_osd_op_r_out_bytes", "ceph_osd_op_w_in_bytes"}
)

// parseCounters reads the OSDs that have every counter.
func parseCounters(body string) map[int]counter {
	type partial struct {
		values [4]float64
		seen   [4]bool
	}
	found := map[int]*partial{}
	for line := range strings.SplitSeq(body, "\n") {
		name, rest, ok := strings.Cut(line, "{")
		which := slices.Index(metrics, name)
		labels, value, closed := strings.Cut(rest, "}")
		if !ok || !closed || which < 0 {
			continue
		}
		m, words := daemon.FindStringSubmatch(labels), strings.Fields(value)
		if m == nil || len(words) == 0 {
			continue
		}
		n, err := strconv.ParseFloat(words[0], 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			continue
		}
		id, _ := strconv.Atoi(m[1])
		if found[id] == nil {
			found[id] = &partial{}
		}
		found[id].values[which], found[id].seen[which] = n, true
	}
	out := map[int]counter{}
	for id, p := range found {
		if p.seen == [4]bool{true, true, true, true} {
			out[id] = counter{p.values[0], p.values[1], p.values[2], p.values[3]}
		}
	}
	return out
}

// cluster reads the counters of several nodes. A node that does not answer
// only lacks its own.
func (e *exporters) cluster(r *request) error {
	var nodes []string
	for n := range strings.SplitSeq(r.query("nodes"), ",") {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(nodes, n) {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == 0 || len(nodes) > maxExporters {
		return bad("nodes must list between 1 and " + strconv.Itoa(maxExporters) + " node names")
	}
	for _, n := range nodes {
		if _, err := nodessh.NodeName(n); err != nil {
			return bad("Invalid node name")
		}
	}
	if err := r.load(); err != nil {
		return err
	}
	of, err := e.addresses(r)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if of[n] == "" {
			return api.Refuse(http.StatusNotFound, "Node not found in this connection")
		}
	}
	port, err := r.exporterPort()
	if err != nil {
		return err
	}

	type nodeCounter struct {
		Node string `json:"node"`
		counter
	}
	type reading struct {
		counters map[int]counter
		reason   string
	}
	readings := make([]reading, len(nodes))
	reads := make([]func(), len(nodes))
	slots := make(chan struct{}, 4)
	for i, n := range nodes {
		reads[i] = func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			readings[i].counters, readings[i].reason = e.read(r.Context(), of[n], port)
		}
	}
	together(reads...)
	states, osds := Row{}, map[int]nodeCounter{}
	for i, n := range nodes {
		if reason := readings[i].reason; reason != "" {
			states[n] = Row{"ok": false, "reason": reason}
			continue
		}
		states[n] = Row{"ok": true}
		for id, c := range readings[i].counters {
			osds[id] = nodeCounter{n, c}
		}
	}
	return r.data(Row{"at": time.Now().UnixMilli(), "nodes": states, "osds": osds})
}

var osdNumber = regexp.MustCompile(`^\d{1,9}$`)

// osd reads the counters of one OSD.
func (e *exporters) osd(r *request) error {
	if !osdNumber.MatchString(r.query("osd")) {
		return bad("osd must be a non-negative integer")
	}
	id, _ := strconv.Atoi(r.query("osd"))
	if err := r.load(); err != nil {
		return err
	}
	of, err := e.addresses(r)
	if err != nil {
		return err
	}
	if of[r.node] == "" {
		return api.Refuse(http.StatusNotFound, "Node not found in this connection")
	}
	port, err := r.exporterPort()
	if err != nil {
		return err
	}
	counters, reason := e.read(r.Context(), of[r.node], port)
	if reason != "" {
		return coded(http.StatusServiceUnavailable, "exporter_unreachable", "The Ceph exporter of this node is not reachable", Row{"reason": reason})
	}
	c, ok := counters[id]
	if !ok {
		return coded(http.StatusNotFound, "osd_not_exported", "This OSD is not reported by the exporter of this node", nil)
	}
	return r.data(struct {
		OSD int   `json:"osd"`
		At  int64 `json:"at"`
		counter
	}{id, time.Now().UnixMilli(), c})
}
