package vdcnet

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// reach says whether one node gets an answer from one transport address.
type reach struct {
	VDC            string `json:"vdcId"`
	Name           string `json:"vdcName"`
	Connection     string `json:"connectionId"`
	ConnectionName string `json:"connectionName"`
	Node           string `json:"node"`
	Peer           string `json:"peer"`
	State          string `json:"state"` // reachable, unreachable or unavailable
	Message        string `json:"message,omitempty"`
}

// testReach lets the nodes of each member ping the transport addresses of the
// other members over SSH. An answer proves that the network between them routes,
// not that it lets VXLAN through.
func testReach(c *api.Call) error {
	w, id := reads(c), c.Param("id")
	var (
		name  string
		count int
	)
	err := c.DB.QueryRow(w.ctx, `SELECT name, (SELECT count(*) FROM tenant_network_members WHERE tenant_network_id = t.id) FROM tenant_networks t WHERE id = $1`, id).Scan(&name, &count)
	if errors.Is(err, pgx.ErrNoRows) {
		return problem("Tenant network: not found: " + id)
	}
	if err != nil {
		return err
	}
	if count < 2 {
		return problemf(`Tenant network: "%s" needs at least two member vDCs to test reachability.`, name)
	}
	members, err := w.zoned(`tenant_network_members m JOIN vdcs v ON v.id = m.vdc_id WHERE m.tenant_network_id = $1 ORDER BY m.created_at, m.id`, id)
	if err != nil {
		return err
	}
	results := []reach{}
	for _, v := range members {
		peers, err := w.otherPeers(v.id)
		if err != nil {
			return err
		}
		var (
			nodes   []string
			label   string
			enabled bool
		)
		if err := c.DB.QueryRow(w.ctx, `SELECT ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = $1 ORDER BY node_name), name, "sshEnabled" FROM "Connection" WHERE id = $2`, v.id, v.connection).Scan(&nodes, &label, &enabled); err != nil {
			return err
		}
		if len(peers) == 0 {
			continue
		}
		found := make([][]reach, len(nodes))
		var work sync.WaitGroup
		for i, node := range nodes {
			work.Go(func() {
				answers, message := map[string]string{}, "SSH is not enabled on this connection"
				if enabled {
					answers, message = w.ping(v.connection, node, peers)
				}
				for _, peer := range peers {
					r := reach{VDC: v.id, Name: v.name, Connection: v.connection, ConnectionName: label, Node: node, Peer: peer, State: answers[peer]}
					if r.State == "" {
						r.State, r.Message = "unavailable", message
					}
					found[i] = append(found[i], r)
				}
			})
		}
		work.Wait()
		for _, list := range found {
			results = append(results, list...)
		}
	}
	return c.JSON(http.StatusOK, data{map[string][]reach{"results": results}})
}

// ping returns the state of each peer a node could check. The message says why
// the others are missing.
func (w networks) ping(connection, node string, peers []string) (answers map[string]string, message string) {
	explain := func(err error) string {
		if text, ok := words(err); ok {
			return text
		}
		w.Log.Error("cannot test the transport network of a vDC", "connection", connection, "node", node, "error", err)
		return "Server error"
	}
	conn, err := w.pve(connection)
	if err != nil {
		return nil, explain(err)
	}
	at, err := w.SSHNodes.Endpoint(w.ctx, nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return nil, explain(err)
	}
	r, err := w.SSH.Run(w.ctx, connection, at.Target, nodessh.Command{Op: nodessh.OpReachability, Line: pingCommand(peers), AsAccount: true,
		Timeout: 10*time.Second + time.Duration(len(peers))*2*time.Second})
	if err != nil {
		return nil, explain(err)
	}
	if !r.Success {
		if r.Error == "" {
			r.Error = "SSH command failed"
		}
		return nil, r.Error
	}
	return readPing(r.Output), "no answer parsed from the node"
}

// pingCommand pings each peer once and prints "<peer> ok" or "<peer> ko".
func pingCommand(peers []string) string {
	quoted := make([]string, len(peers))
	for i, p := range peers {
		quoted[i] = nodessh.Quote(p)
	}
	return "for p in " + strings.Join(quoted, " ") + `; do if ping -c 1 -W 1 -q "$p" >/dev/null 2>&1; then echo "$p ok"; else echo "$p ko"; fi; done`
}

var pingLine = regexp.MustCompile(`^(\S+) (ok|ko)$`)

func readPing(output string) map[string]string {
	answers := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		if m := pingLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			answers[m[1]] = map[string]string{"ok": "reachable", "ko": "unreachable"}[m[2]]
		}
	}
	return answers
}
