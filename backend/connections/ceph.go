package connections

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// noMonitor is what Proxmox says on a node that only uses the storage of Ceph.
var noMonitor = regexp.MustCompile(`binary not installed: \S*ceph-mon|pveceph configuration not initialized`)

// detectCeph reports whether a cluster runs Ceph. known is false when no node
// could be asked. listed is false when even the nodes cannot be listed.
func detectCeph(ctx context.Context, pve *proxmox.Client, conn proxmox.Connection) (has, known, listed bool) {
	order, err := cephNodes(ctx, pve, conn)
	if err != nil {
		return false, false, false
	}
	for _, node := range order {
		status, err := proxmox.Get[any](ctx, pve, conn, "/nodes/"+proxmox.Escape(node)+"/ceph/status")
		if err == nil {
			o, _ := status.(object)
			return loose.Truthy(o["health"]), true, true
		}
		if !noMonitor.MatchString(err.Error()) {
			break
		}
	}
	return false, len(order) > 0, true
}

// findCeph looks for Ceph on a connection again and keeps the answer. A cluster
// that does not answer counts as one without Ceph, as in Node.
func findCeph(c *api.Call) error {
	id := c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return err
	}
	if err := c.NotIaaS(); err != nil {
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
		return bad("Only PVE connections support Ceph")
	}
	token, err := c.Keys.Decrypt(r.Token)
	if err != nil {
		return err
	}
	has, _, _ := detectCeph(c.Context(), c.Proxmox, proxmox.Connection{BaseURL: r.BaseURL, Token: proxmox.Token(token), InsecureTLS: r.InsecureTLS, Trust: r.trust()})
	if has != r.HasCeph {
		if err := c.Tx(func(tx pgx.Tx) error {
			_, err := update(c.Context(), tx, id, object{"hasCeph": has})
			return err
		}); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, data{object{"hasCeph": has}})
}

// cephNodes lists the nodes to ask about Ceph, best first: those that run a
// monitor. Without a list of them, one node is asked.
func cephNodes(ctx context.Context, pve *proxmox.Client, conn proxmox.Connection) ([]string, error) {
	var (
		work     sync.WaitGroup
		versions struct {
			Node map[string]json.RawMessage `json:"node"`
		}
		metadata json.RawMessage
	)
	// A token without the right to read it, or an old Proxmox, gives no list.
	work.Go(func() {
		metadata, _ = pve.PVE(ctx, conn, proxmox.Request{Path: "/cluster/ceph/metadata?scope=versions"})
	})
	answer, err := proxmox.Get[any](ctx, pve, conn, "/nodes")
	work.Wait()
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(metadata, &versions) != nil {
		versions.Node = nil
	}
	var all, online, monitors []string
	rows, _ := answer.([]any)
	for _, r := range rows {
		n, _ := r.(object)
		name, ok := n["node"].(string)
		if !ok {
			continue
		}
		all = append(all, name)
		if n["status"] == "online" {
			online = append(online, name)
		}
	}
	slices.SortStableFunc(online, byNumber)
	for _, name := range online {
		if _, ok := versions.Node[name]; ok {
			monitors = append(monitors, name)
		}
	}
	switch {
	case len(monitors) > 0:
		return monitors, nil
	case len(online) > 0:
		return online[:1], nil
	case len(all) > 0:
		return all[:1], nil
	}
	return nil, nil
}

var digits = regexp.MustCompile(`\d+|\D+`)

// byNumber orders names with the numbers in them as numbers: pve2 before pve10.
func byNumber(a, b string) int {
	x, y := digits.FindAllString(a, -1), digits.FindAllString(b, -1)
	for i := range min(len(x), len(y)) {
		m, errM := strconv.ParseUint(x[i], 10, 64)
		n, errN := strconv.ParseUint(y[i], 10, 64)
		if errM == nil && errN == nil {
			if m != n {
				return map[bool]int{true: -1, false: 1}[m < n]
			}
			continue
		}
		if order := loose.Compare(x[i], y[i]); order != 0 {
			return order
		}
	}
	return len(x) - len(y)
}
