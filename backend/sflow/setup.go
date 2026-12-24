package sflow

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// samples is how the nodes send samples, and where to. It is kept, to set a
// node up again that lost it.
type samples struct {
	Collector string `json:"collectorTarget"`
	Sampling  int    `json:"samplingRate"`
	Polling   int    `json:"pollingInterval"`
}

const desired = "sflow.desiredConfig"

const noBridge = "no OVS bridge on this node, nothing to configure"

// These values become part of a command, so their form is checked here, and
// the whole command again by nodessh.
var collectorForm = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,255}$`)

const (
	leastSampling = 64 // a busy node spends its processor on more
	mostSampling  = 1_000_000_000
	longestPoll   = 86_400
)

// read reads what to set and on which nodes.
func read(c *api.Call) (nodes []loose.Object, s samples, err error) {
	refuse := func(why string) ([]loose.Object, samples, error) {
		return nil, s, api.Refuse(http.StatusBadRequest, why)
	}
	form, err := loose.Read(c.R.Body)
	if err != nil {
		return nil, s, api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	items, _ := form["nodes"].([]any)
	if len(items) == 0 {
		return refuse("No nodes specified")
	}
	if !loose.Truthy(form["collectorTarget"]) {
		return refuse("Collector target is required (ip:port)")
	}
	if s.Collector = form.String("collectorTarget"); !collectorForm.MatchString(s.Collector) {
		return refuse("Invalid collector target (expected ip:port)")
	}
	number := func(key string, otherwise, least, most int) (int, error) {
		if !form.Has(key) {
			return otherwise, nil
		}
		n, ok := loose.Numeric(form[key])
		if !ok || n != math.Trunc(n) || n < float64(least) || n > float64(most) {
			return 0, api.Refuse(http.StatusBadRequest, fmt.Sprintf("%s must be an integer between %d and %d", key, least, most))
		}
		return int(n), nil
	}
	if s.Sampling, err = number("samplingRate", 512, leastSampling, mostSampling); err != nil {
		return nil, s, err
	}
	if s.Polling, err = number("pollingInterval", 30, 1, longestPoll); err != nil {
		return nil, s, err
	}
	for _, item := range items {
		if item == nil {
			// Node sets up the nodes before this one, and fails then.
			return nil, s, api.Refuse(http.StatusInternalServerError, "A node is null")
		}
		o, _ := item.(map[string]any)
		nodes = append(nodes, o)
	}
	return nodes, s, nil
}

// result is what became of one node. Node and IP are as they were sent.
type result struct {
	Node    any    `json:"node,omitempty"`
	IP      any    `json:"ip,omitempty"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
	Bridges *int   `json:"bridgesConfigured,omitempty"`
}

func (a *agents) setUp(c *api.Call) error {
	if _, err := c.Scope("connection.manage"); err != nil {
		return err
	}
	nodes, s, err := read(c)
	if err != nil {
		return err
	}
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	all, _, err := connections(c.Context(), c.Kit, c.Caller.Tenant)
	if err != nil {
		return err
	}
	known, err := hosts(c.Context(), c.Kit, c.Caller.Tenant)
	if err != nil {
		return err
	}
	managed := func(id string) bool { return grants.Can("connection.manage", authz.Connection(id)) }

	results := make([]result, len(nodes))
	done := 0
	for i, n := range nodes {
		r := &results[i]
		*r = result{Node: n["node"], IP: n["ip"]}
		id, node := n.String("connectionId"), n.String("node")
		if !slices.Contains(all, id) || !managed(id) {
			r.Error = "Connection not found"
			continue
		}
		// The address that was sent is never used. It could be that of anyone,
		// who would then get the password of the connection.
		at := slices.IndexFunc(known, func(h host) bool { return h.Connection == id && h.Node == node })
		if at < 0 {
			r.Error = "Unknown node for this connection"
			continue
		}
		bridges, problem := s.apply(c.Context(), c.SSH, known[at])
		r.Bridges, r.Error, r.Success = &bridges, problem, problem == ""
		if r.Success {
			done++
		}
	}
	a.forget(c.Caller.Tenant)
	// Node puts this back on every connection of the tenant, so only someone
	// who manages all of them may set it.
	var failed error
	if done > 0 && !slices.ContainsFunc(all, func(id string) bool { return !managed(id) }) {
		failed = settings.Set(c.Context(), c.DB, desired, c.Caller.Tenant, s)
	}
	if err := record(c, results, done, s.Collector); err != nil {
		c.Log.Error("cannot write the audit row of an sFlow setup", "error", err)
	}
	if failed != nil {
		return failed
	}

	answer, code := map[string]any{"success": done > 0, "configured": done, "total": len(results), "results": results}, http.StatusOK
	if done == 0 {
		answer["error"], code = results[0].Error, http.StatusBadGateway
	}
	return c.JSON(code, answer)
}

func record(c *api.Call, results []result, done int, collector string) error {
	e := audit.Entry{Action: "update", Category: "nodes", ResourceType: "sflow", ResourceName: "sFlow -> " + collector}
	perNode := make([]map[string]any, len(results))
	var problems []string
	for i, r := range results {
		perNode[i] = map[string]any{"success": r.Success, "bridges": 0}
		if r.Node != nil {
			perNode[i]["node"] = r.Node
		}
		if r.Bridges != nil {
			perNode[i]["bridges"] = *r.Bridges
		}
		if !r.Success {
			perNode[i]["error"] = r.Error
			name := "undefined"
			if r.Node != nil {
				name = loose.Text(r.Node)
			}
			problems = append(problems, name+": "+r.Error)
		}
	}
	if len(problems) > 0 {
		e.Status, e.Error = audit.Failure, strings.Join(problems, "; ")
	}
	e.Details = map[string]any{"collectorTarget": collector, "nodes": len(results), "configured": done, "perNode": perNode}
	_, err := c.Audit.Record(c.Context(), e)
	return err
}

var (
	bracketed    = regexp.MustCompile(`^\[([^\]]+)\](?::[0-9]+)?$`)
	setLine      = regexp.MustCompile(`SFLOW_OK:`)
	failedLine   = regexp.MustCompile(`SFLOW_FAILED:(\S+)`)
	unresolved   = regexp.MustCompile(`(?m)^SFLOW_UNRESOLVED\s*$`)
	withoutRoute = regexp.MustCompile(`(?m)^SFLOW_ROUTE:[ \t\r]*$`)
)

// host is the part of the collector's address that a node must resolve.
func (s samples) host() string {
	if m := bracketed.FindStringSubmatch(s.Collector); m != nil {
		return m[1]
	}
	if strings.Count(s.Collector, ":") == 1 {
		name, _, _ := strings.Cut(s.Collector, ":")
		return name
	}
	return s.Collector
}

// command sets the samples on every bridge of a node, and then says whether
// the node can reach the collector: Open vSwitch does not tell when it cannot.
// The agent is the address that ProxCenter knows the node by. Open vSwitch
// wants both addresses in double quotes, inside those of the shell.
func (s samples) command(agent string) string {
	from := ""
	if _, err := netip.ParseAddr(agent); err == nil {
		from = " agent=" + nodessh.Quote(`"`+agent+`"`)
	}
	return "for br in $(" + nodessh.AsRoot("ovs-vsctl list-br") + "); do " +
		nodessh.AsRoot("ovs-vsctl -- --id=@s create sflow target="+nodessh.Quote(`"`+s.Collector+`"`)+from+" header=128 "+
			"sampling="+strconv.Itoa(s.Sampling)+" polling="+strconv.Itoa(s.Polling)+" -- set Bridge $br sflow=@s") + " " +
		`&& echo "SFLOW_OK:$br" || echo "SFLOW_FAILED:$br"; done; ` +
		"addr=$(getent ahosts " + nodessh.Quote(s.host()) + " | awk 'NR==1{print $1}'); " +
		`if [ -z "$addr" ]; then echo "SFLOW_UNRESOLVED"; ` +
		`else echo "SFLOW_ROUTE:$(ip route get "$addr" 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -1)"; fi`
}

// apply sets the samples on a node. It returns how many bridges have them now,
// and what is wrong.
func (s samples) apply(ctx context.Context, ssh *nodessh.Runner, h host) (bridges int, problem string) {
	r, err := ssh.Run(ctx, h.Connection, h.target(), nodessh.Command{Op: nodessh.OpSFlowSetup, Line: s.command(h.IP)})
	if err != nil {
		return 0, "the command could not be sent"
	}
	bridges = len(setLine.FindAllString(r.Output, -1))
	var failed []string
	for _, m := range failedLine.FindAllStringSubmatch(r.Output, -1) {
		failed = append(failed, m[1])
	}
	switch {
	case !r.Success && bridges == 0:
		if r.Error == "" {
			return 0, "command failed"
		}
		return 0, r.Error
	case len(failed) > 0:
		return bridges, "sFlow could not be set on " + strings.Join(failed, ", ")
	case bridges == 0:
		return 0, noBridge
	case unresolved.MatchString(r.Output):
		return bridges, "sFlow is set, but this node cannot resolve the collector " + s.host() + ", so Open vSwitch sends nothing; use an IP address the node can reach"
	case withoutRoute.MatchString(r.Output):
		return bridges, "sFlow is set, but this node has no route to the collector " + s.host() + ", so Open vSwitch sends nothing"
	}
	return bridges, ""
}
