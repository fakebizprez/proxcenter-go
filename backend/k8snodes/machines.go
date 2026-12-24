package k8snodes

import (
	"context"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Machine is a guest with what its configuration tells about the system in it.
type Machine struct {
	Guest
	UUID string       // in lower case, or ""
	IPs  []netip.Addr // the fixed ones
}

const (
	mostMachines = 1000
	short        = 6 * time.Second
)

// Machines reads the configurations of the guests that the caller's tenant has,
// on the connections of the view. The caller may still not be allowed to view one:
// see May. capped is set when there are more than it reads, and failed counts the
// configurations it could not read.
func (v View) Machines(c *api.Call) (found []Machine, capped bool, failed int) {
	conns, lists := make([]proxmox.Connection, len(v.Connections)), make([][]Guest, len(v.Connections))
	k8sfind.Each(len(v.Connections), 8, func(i int) {
		ctx, cancel := context.WithTimeout(c.Context(), short)
		defer cancel()
		conn, err := c.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), v.Connections[i].ID)
		if err != nil {
			return
		}
		rows, err := proxmox.Get[[]tenant.Row](ctx, c.Kit.Proxmox, conn, "/cluster/resources?type=vm")
		if err != nil {
			return
		}
		conns[i] = conn
		for _, r := range rows {
			if g, ok := guestOf(v.Connections[i], r); ok && v.has(g) {
				if r["name"] == nil {
					g.Name = g.Type + "/" + g.id()
				}
				lists[i] = append(lists[i], g)
			}
		}
	})
	type task struct {
		conn  proxmox.Connection
		guest Guest
	}
	var tasks []task
	for i, guests := range lists {
		for _, g := range guests {
			tasks = append(tasks, task{conns[i], g})
		}
	}
	if capped = len(tasks) > mostMachines; capped {
		tasks = tasks[:mostMachines]
	}
	all := make([]*Machine, len(tasks))
	k8sfind.Each(len(tasks), 8, func(i int) {
		ctx, cancel := context.WithTimeout(c.Context(), short)
		defer cancel()
		g := tasks[i].guest
		config, err := proxmox.Get[map[string]any](ctx, c.Kit.Proxmox, tasks[i].conn, "/nodes/"+url.PathEscape(g.Node)+"/"+g.Type+"/"+g.id()+"/config")
		if err == nil {
			all[i] = &Machine{g, uuidOf(config), addresses(config, g.Type)}
		}
	})
	for _, m := range all {
		if m != nil {
			found = append(found, *m)
		} else {
			failed++
		}
	}
	return found, capped, failed
}

var (
	inSMBIOS = regexp.MustCompile(`uuid=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})`)
	card     = regexp.MustCompile(`^net([0-9]+)$`)
)

func uuidOf(config map[string]any) string {
	line, _ := config["smbios1"].(string)
	if m := inSMBIOS.FindStringSubmatch(strings.ToLower(line)); m != nil {
		return m[1]
	}
	return ""
}

// addresses returns the fixed addresses of the network cards. Those of a virtual
// machine are in its cloud-init lines.
func addresses(config map[string]any, kind string) (out []netip.Addr) {
	for key, value := range config {
		m := card.FindStringSubmatch(key)
		if m == nil {
			continue
		}
		if kind != "lxc" {
			value = config["ipconfig"+m[1]]
		}
		line, _ := value.(string)
		for part := range strings.SplitSeq(line, ",") {
			if ip, ok := strings.CutPrefix(part, "ip="); ok {
				ip, _, _ = strings.Cut(ip, "/")
				if a, err := netip.ParseAddr(ip); err == nil && !slices.Contains(out, a) {
					out = append(out, a)
				}
				break
			}
		}
	}
	return out
}
