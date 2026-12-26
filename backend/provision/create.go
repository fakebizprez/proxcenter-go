package provision

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/clusters"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

var (
	backupVolume = regexp.MustCompile(`^[^:]+:(?:.*/)?backup/`)
	backupFile   = regexp.MustCompile(`(?:^|[:/])vzdump-`)
	boxTemplate  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*:vztmpl/[^/]+$`)
	namesMedia   = regexp.MustCompile(`(?:^|,)media=`)
	cardMAC      = regexp.MustCompile(`(?:^|=)((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})`)
)

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

func create(c *api.Call) error {
	id, kind, node := c.Param("id"), c.Param("type"), c.Param("node")
	if kind != "qemu" && kind != "lxc" {
		return bad("Type must be 'qemu' or 'lxc'")
	}
	pools, err := clusters.PoolsFor(c, "vm.create", id)
	if err != nil {
		return err
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	if !loose.Truthy(body["vmid"]) {
		return bad("vmid is required")
	}
	g := guest{conn, kind, node, text(body["vmid"])}
	if err := tenant.CheckGuestPath(kind, node, g.vmid); err != nil {
		return err
	}
	vmid, err := strconv.Atoi(g.vmid)
	if err != nil {
		return bad("Invalid vmid")
	}
	if err := clusters.CheckTags(c, conn, nil, body["tags"]); err != nil {
		return err
	}
	if pools != nil {
		if err := inPool(body, pools); err != nil {
			return err
		}
	}
	if err := onlyNew(kind, body); err != nil {
		return err
	}
	if c.Caller.Tenant != authz.DefaultTenant {
		rights, err := CardRights(body, nil, nil)
		if err != nil {
			return err
		}
		for _, right := range rights {
			if err := c.Can(right, authz.VM(id, node, kind, g.vmid)); err != nil {
				return err
			}
		}
	}
	if err := c.Tenants.CheckVMID(c.Context(), c.Clusters(), c.Caller.Tenant, vmid); err != nil {
		return err
	}
	// "cdrom" is another name for ide2, and the checks below read ide2.
	if disc, there := body["cdrom"]; kind == "qemu" && there {
		if body.Has("ide2") {
			return bad("cdrom and ide2 cannot both be set")
		}
		line := text(disc)
		if !namesMedia.MatchString(line) {
			line += ",media=cdrom"
		}
		body["ide2"] = line
		delete(body, "cdrom")
	}
	mine, err := cluster(c, id)
	if err != nil {
		return err
	}
	more := &growth{}
	if mine != nil {
		if more, err = checkDrives(c, mine, kind, g.vmid, body); err != nil {
			return err
		}
	}
	if err := checkVolumes(c, conn, kind, g.vmid, body, nil); err != nil {
		return err
	}
	if kind == "qemu" && body.Has("cicustom") {
		if err := CheckUserData(c, id, body["cicustom"]); err != nil {
			return err
		}
	}
	var hold quota.Hold
	defer hold.Release()
	if err := g.forDatacenter(c, body, more, &hold); err != nil {
		return err
	}
	if err := checkNetworks(c, id, body); err != nil {
		return err
	}

	var leases []lease
	if kind == "qemu" {
		leases, err = g.addresses(c, body, vmid)
	} else {
		err = walls.CheckBox(c.Context(), c.Kit, g.walled(), nil, body)
	}
	if err != nil {
		return err
	}
	wall, err := walls.Expect(c.Context(), c.Kit, g.walled(), body, nil)
	if err != nil {
		giveBack(c, leases)
		return err
	}
	raw, err := post(c, conn, nodePath(node, "/"+kind), map[string]any(body))
	hold.Settle(c.Kit, conn, node, taskOf(raw), err)
	if err != nil {
		if !proxmox.MaybeDone(err) {
			giveBack(c, leases)
		}
		wall.Failed(c.Context(), err)
		return err
	}
	wall.After(c.R, taskOf(raw))
	what := "Container"
	if kind == "qemu" {
		what = "VM"
	}
	ips := []string{}
	for _, l := range leases {
		ips = append(ips, l.ip)
	}
	return c.JSON(http.StatusOK, struct {
		Data    json.RawMessage `json:"data"`
		Message string          `json:"message"`
		IPs     []string        `json:"allocatedIps"`
	}{raw, what + " creation started", ips})
}

// inPool puts a new guest in a pool of the caller, who would not see it in
// another one.
func inPool(body loose.Object, pools tenant.Set) error {
	pool, _ := body["pool"].(string)
	switch pool = strings.TrimSpace(pool); {
	case pool != "" && !pools.Has(pool):
		return forbidden("Resource pool outside your scope")
	case pool != "":
	case len(pools) == 1:
		body["pool"] = pools.Sorted()[0]
	default:
		return bad("A resource pool within your scope is required")
	}
	return nil
}

// onlyNew refuses a creation that restores a backup: the restore route has
// checks of its own.
func onlyNew(kind string, body loose.Object) error {
	from := text(body["ostemplate"])
	set := slices.Contains([]string{"1", "true", "yes", "on"}, strings.ToLower(strings.TrimSpace(text(body["restore"]))))
	if text(body["archive"]) != "" || kind == "lxc" && (set || backupVolume.MatchString(from) || backupFile.MatchString(from)) {
		return forbidden("Restoring from a backup must go through the restore endpoint.")
	}
	if kind == "lxc" && body["ostemplate"] != nil && !boxTemplate.MatchString(from) {
		return bad("ostemplate: expected a container template (storage:vztmpl/file).")
	}
	return nil
}

// forDatacenter holds a new guest to the rules and the limits of the caller's
// virtual datacenter, if it has one there.
func (g guest) forDatacenter(c *api.Call, body loose.Object, more *growth, hold *quota.Hold) error {
	d, err := quota.Of(c.Context(), c.DB, c.Caller.Tenant, g.conn.ID, g.node)
	if d == nil || err != nil {
		return err
	}
	if g.kind == "qemu" {
		if !d.AllowBlank {
			return forbidden("This vDC does not allow blank VMs: deploy from the template catalogue.")
		}
		if err := chooseCPU(c, g.conn, g.node, d.CPU, body); err != nil {
			return err
		}
	} else {
		// The root of a privileged container is the root of the node.
		if body.Has("unprivileged") && text(body["unprivileged"]) != "1" {
			return forbidden("Tenants may only create unprivileged containers.")
		}
		body["unprivileged"] = 1
	}
	if err := more.measure(c, g.conn, g.node); err != nil {
		return err
	}
	if g.kind == "qemu" {
		if err := gpu.RefuseCards(c, g.conn, g.node, body, nil, nil); err != nil {
			return err
		}
	}
	if err := CheckNode(c, g.conn, g.node); err != nil {
		return err
	}
	if err := keepFirewall(body, nil, nil); err != nil {
		return err
	}
	body["pool"] = d.Pool
	vcpus, err := processors(c, d, g.conn, g.node, g.kind, body)
	if err != nil {
		return err
	}
	return d.Reserve(c, g.conn, g.node, g.vmid, quota.Amount{
		VCPUs: vcpus, Memory: Memory(body), Storage: more.all, ByStorage: more.on, VMs: 1,
	}, hold)
}

// chooseCPU gives a machine that names no processor the usual one of the
// datacenter, and refuses one that its policy does not allow.
func chooseCPU(c *api.Call, conn proxmox.Connection, node string, policy quota.CPU, body loose.Object) error {
	may := CPUsOf(c, conn, node, policy)
	if text(body["cpu"]) == "" {
		usual, err := may.Standard()
		if err != nil {
			return err
		}
		if usual != "" {
			body["cpu"] = usual
		}
	}
	return may.Check(body, "")
}

// lease is an address that this request took.
type lease struct{ subnet, ip string }

func giveBack(c *api.Call, leases []lease) {
	for _, l := range leases {
		if err := ipam.Release(c.Context(), c.DB, l.subnet, l.ip); err != nil {
			c.Log.Error("cannot release an address", "subnet", l.subnet, "ip", l.ip, "error", err)
		}
	}
}

// addresses gives an address to each card on a network whose addresses are
// managed here, and writes it for cloud-init. A card for which the request
// brings one gets that, and one that asks for DHCP gets none.
func (g guest) addresses(c *api.Call, body loose.Object, vmid int) (leases []lease, err error) {
	defer func() {
		if err != nil {
			giveBack(c, leases)
		}
	}()
	pool := g.pool(c)
	var dns []string
	for _, key := range pveform.Keys(body) {
		if !isCard(key) {
			continue
		}
		config := "ipconfig" + key[3:]
		given, _ := body[config].(string)
		want := ipam.StaticIP(given)
		if strings.TrimSpace(given) != "" && want == "" {
			continue
		}
		line := text(body[key])
		subnet, err := ipam.ByBridge(c.Context(), c.DB, g.conn.ID, bridgeOf(line))
		if err != nil {
			return leases, err
		}
		if subnet == nil {
			continue
		}
		mac := ""
		if m := cardMAC.FindStringSubmatch(line); m != nil {
			mac = strings.ToUpper(m[1])
		} else {
			// Its row is found by the address of the card, so Proxmox must not
			// choose that.
			mac = ipam.NewMAC()
			head, rest, more := strings.Cut(line, ",")
			model, _, _ := strings.Cut(head, "=")
			if line = model + "=" + mac; more {
				line += "," + rest
			}
			body[key] = line
		}
		host := "vm-" + g.vmid
		if loose.Truthy(body["name"]) {
			host = text(body["name"])
		}
		ip, created, err := pool.Reserve(c.Context(), subnet, ipam.Card{MAC: mac, VMID: &vmid, Host: &host, Want: want})
		var taken *ipam.Taken
		switch {
		case errors.As(err, &taken):
			return leases, api.Refuse(http.StatusConflict, fmt.Sprintf("IP %s of %s cannot be reserved in subnet %s: outside the subnet, the gateway, or already in use", taken.IP, config, subnet.CIDR))
		case errors.Is(err, ipam.ErrFull):
			return leases, api.Refuse(http.StatusInternalServerError, "Subnet "+subnet.CIDR+" is full — no free IP available")
		case err != nil:
			return leases, err
		}
		if created {
			leases = append(leases, lease{subnet.ID, ip})
		}
		if want == "" {
			body[config] = subnet.Config(ip)
		}
		if len(dns) == 0 {
			dns = subnet.DNS
		}
	}
	if len(dns) > 0 && !loose.Truthy(body["nameserver"]) {
		body["nameserver"] = strings.Join(dns, " ")
	}
	return leases, nil
}
