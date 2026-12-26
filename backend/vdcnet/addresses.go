package vdcnet

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type allocation struct {
	ID        string   `json:"id"`
	IP        string   `json:"ip"`
	MAC       string   `json:"mac"`
	VMID      *int     `json:"vmid"`
	Hostname  *string  `json:"hostname"`
	CreatedAt web.Time `json:"createdAt"`
	VM        *guest   `json:"vm"`

	number int
	// Where the guest should be. A shared network has guests on several clusters.
	connection, pool string
}

type guest struct {
	Name   string `json:"name"`
	Node   string `json:"node"`
	Status string `json:"status"`
	Type   string `json:"type"`

	pool string
}

var errNoVNet = api.Refuse(http.StatusNotFound, "VNet not found")

// allocations finds a network with a subnet, and the addresses it handed out.
func (w networks) allocations(at place, ref string) (*vnet, []allocation, error) {
	n, err := w.find(at.vdc, ref)
	if err != nil {
		return nil, nil, err
	}
	if n == nil || n.Subnet == nil {
		return nil, nil, errNoVNet
	}
	if n.pool == nil {
		n.pool = &n.Subnet.ID
	}
	rows, err := w.DB.Query(w.ctx, `SELECT a.id, a.ip, a.mac, a.vmid, a.hostname, a.created_at, a.ip_int, a.connection_id, v.pve_pool_name
		FROM vdc_ipam_allocations a JOIN vdcs v ON v.id = a.vdc_id WHERE a.subnet_id = $1 ORDER BY a.ip_int`, *n.pool)
	if err != nil {
		return nil, nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (a allocation, err error) {
		return a, row.Scan(&a.ID, &a.IP, &a.MAC, &a.VMID, &a.Hostname, &a.CreatedAt, &a.number, &a.connection, &a.pool)
	})
	return n, list, err
}

func addresses(c *api.Call) error {
	p, err := may(c, "sdn.vnet.view", c.Param("id"), "VNet not found")
	if err != nil {
		return err
	}
	w := reads(c)
	n, list, err := w.allocations(p, c.Param("vnet"))
	if err != nil {
		return err
	}
	guests, err := w.guests(p.connection)
	if err != nil {
		c.Log.Warn("cannot read the guests of a cluster", "connection", p.connection, "error", err)
	}
	unread := err != nil
	attach(list, guests, p.connection)
	s := n.Subnet
	return c.JSON(http.StatusOK, data{struct {
		Connection  string       `json:"connectionId"`
		Subnet      string       `json:"subnetId"`
		CIDR        string       `json:"cidr"`
		Gateway     string       `json:"gateway"`
		Usable      int          `json:"usable"`
		Used        int          `json:"used"`
		Allocations []allocation `json:"allocations"`
		// Unread says that the cluster did not tell its guests, so that nobody takes the
		// addresses for left over.
		Unread bool `json:"guestsUnread,omitempty"`
	}{p.connection, *n.pool, s.CIDR, s.Gateway, usable(s.CIDR, s.Gateway), len(list), list, unread}})
}

// attach shows the guests that have the addresses. A number alone is not
// enough: on this cluster it can belong to a guest of another tenant.
func attach(list []allocation, guests map[int]*guest, connection string) {
	for i, a := range list {
		if a.VMID == nil || a.connection != connection {
			continue
		}
		if g := guests[*a.VMID]; g != nil && g.pool == a.pool {
			list[i].VM = g
		}
	}
}

func (w networks) guests(connection string) (map[int]*guest, error) {
	pve, err := w.cluster(connection)
	if err != nil {
		return nil, err
	}
	rows, err := get[[]struct{ VMID, Name, Node, Status, Type, Pool any }](pve, "/cluster/resources?type=vm")
	out := map[int]*guest{}
	for _, r := range rows {
		or := func(v any, other string) string {
			if v == nil {
				return other
			}
			return loose.Text(v)
		}
		if id, ok := loose.Whole(r.VMID); ok {
			out[id] = &guest{or(r.Name, fmt.Sprintf("vm-%d", id)), or(r.Node, ""), or(r.Status, "unknown"), or(r.Type, "qemu"), or(r.Pool, "")}
		}
	}
	return out, err
}

// nextFree suggests an address for a new guest. It reserves nothing: that
// happens when the guest is made.
func nextFree(c *api.Call) error {
	p, err := may(c, "sdn.vnet.view", c.Param("id"), "VNet not found")
	if err != nil {
		return err
	}
	if target := c.R.URL.Query().Get("targetVdcId"); target != "" {
		if err := vdc.CheckTarget(c, target); err != nil {
			return err
		}
		if target != p.vdc {
			return errNoVNet
		}
	}
	w := reads(c)
	n, list, err := w.allocations(p, c.Param("vnet"))
	if err != nil {
		return err
	}
	s, ok := parseSubnet(n.Subnet.CIDR)
	if !ok {
		return api.Refuse(http.StatusInternalServerError, "Invalid CIDR")
	}
	taken := map[int]bool{}
	for _, a := range list {
		taken[a.number] = true
	}
	kept, err := ipam.Kept(c.Context(), c.DB, *n.pool, p.connection, nil)
	if err != nil {
		return err
	}
	for ip := range kept {
		taken[int(ip)] = true
	}
	if err := w.configured(p, n.PVEName, taken); err != nil {
		c.Log.Warn("cannot read the addresses guests were given in Proxmox", "vdc", p.vdc, "error", err)
		return errNoAddress
	}
	for _, other := range append([]string{n.Subnet.Gateway}, n.Subnet.NameServers...) {
		if ip, ok := ipNumber(other); ok {
			taken[ip] = true
		}
	}
	for ip := s.first; ip <= s.last; ip++ {
		if !taken[ip] {
			return c.JSON(http.StatusOK, data{struct {
				IP          string   `json:"ip"`
				CIDR        string   `json:"cidr"`
				Prefix      int      `json:"prefix"`
				Gateway     string   `json:"gateway"`
				NameServers []string `json:"dnsServers"`
				MAC         string   `json:"suggestedMac"`
			}{ipText(ip), n.Subnet.CIDR, s.prefix, n.Subnet.Gateway, n.Subnet.NameServers, randomMAC()}})
		}
	}
	return api.Refuse(http.StatusConflict, "Subnet is full")
}

// randomMAC returns an address in the range of Proxmox.
func randomMAC() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b) // never fails
	return fmt.Sprintf("BC:24:11:%02X:%02X:%02X", b[0], b[1], b[2])
}

// configured adds the addresses that the guests of a vDC have on a network
// according to Proxmox: a guest made there is not in our list.
func (w networks) configured(at place, name string, taken map[int]bool) error {
	var pool string
	if err := w.DB.QueryRow(w.ctx, `SELECT pve_pool_name FROM vdcs WHERE id = $1`, at.vdc).Scan(&pool); err != nil {
		return err
	}
	pve, err := w.cluster(at.connection)
	if err != nil {
		return err
	}
	found, err := get[*struct {
		Members []struct{ Type, Node, VMID any }
	}](pve, "/pools/"+proxmox.Escape(pool))
	if err != nil || found == nil {
		return err
	}
	var (
		work   sync.WaitGroup
		mu     sync.Mutex
		slots  = make(chan struct{}, 10)
		failed error
	)
	for _, m := range found.Members {
		vmid, isNumber := loose.Whole(m.VMID)
		node, isNode := m.Node.(string)
		if m.Type != "qemu" || !isNumber || !isNode {
			continue
		}
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			config, err := get[map[string]any](pve, fmt.Sprintf("/nodes/%s/qemu/%d/config", proxmox.Escape(node), vmid))
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = errors.Join(failed, err)
			}
			for _, ip := range addressesOn(config, name) {
				taken[ip] = true
			}
		})
	}
	work.Wait()
	return failed
}

var cardKey = regexp.MustCompile(`^net(\d+)$`)

// addressesOn returns the fixed addresses cloud-init gives a guest on a network.
func addressesOn(config map[string]any, name string) []int {
	var out []int
	for key, v := range config {
		m := cardKey.FindStringSubmatch(key)
		if m == nil || option(loose.Text(v), "bridge", true) != name {
			continue
		}
		ip, _, _ := strings.Cut(option(loose.Text(config["ipconfig"+m[1]]), "ip", false), "/")
		if n, ok := ipNumber(ip); ok {
			out = append(out, n)
		}
	}
	return out
}

// option returns a value of a list such as "virtio=...,bridge=vmbr0". When a
// name comes twice, the last or the first value counts.
func option(list, name string, last bool) string {
	found := ""
	for _, part := range strings.Split(list, ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok || strings.TrimSpace(key) != name {
			continue
		}
		found = strings.TrimSpace(value)
		if !last {
			break
		}
	}
	return found
}
