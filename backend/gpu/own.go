package gpu

import (
	"cmp"
	"errors"
	"net/http"
	"regexp"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// datacenter is a virtual datacenter that may use cards. Its tenant takes one
// for a guest or gives one back. The server picks the card, and the tenant
// learns no node, card or mapping of the provider.
type datacenter struct {
	*lines
	connection string
}

func ownDatacenter(c *api.Call, change bool) (datacenter, error) {
	var d datacenter
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return d, err
	}
	var id, owner, pool string
	err := c.DB.QueryRow(c.Context(), `SELECT id, tenant_id, connection_id, pve_pool_name FROM vdcs WHERE id = $1 AND enabled IS NOT FALSE`, c.Param("id")).Scan(&id, &owner, &d.connection, &pool)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, errNotFound
	}
	if err != nil {
		return d, err
	}
	if c.Caller.Tenant == authz.DefaultTenant && change || c.Caller.Tenant != authz.DefaultTenant && c.Caller.Tenant != owner {
		return d, errNotFound
	}
	if d.lines, err = readLines(c, id, pool); err == nil && len(d.list) == 0 {
		err = errNotFound
	}
	return d, err
}

func showOwn(c *api.Call) error {
	d, err := ownDatacenter(c, false)
	if err != nil {
		return err
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	conn, err := open(c, d.connection)
	if err != nil {
		c.Log.Warn("cannot read the cards of a virtual datacenter", "vdc", d.vdc, "error", err)
		return errRefused
	}
	type (
		card struct {
			Slot     string  `json:"hostpci"`
			Kind     string  `json:"kind"`
			Name     string  `json:"modelName"`
			Profile  *string `json:"profileName"`
			Line     *string `json:"entryId"`
			Pending  bool    `json:"pendingStart"`
			Leaving  bool    `json:"pendingRemoval"`
			Load     any     `json:"load"` // only the orchestrator measures it
			Licensed *bool   `json:"licensed"`
		}
		vm struct {
			VMID   string `json:"vmid"`
			Name   string `json:"name"`
			Status string `json:"status"`
			Cards  []card `json:"gpus"`
		}
		entry struct {
			ID      string `json:"id"`
			Kind    string `json:"kind"`
			Name    string `json:"modelName"`
			Profile string `json:"profileName"`
			Memory  *int   `json:"fbMemory"`
			Count   int    `json:"count"`
			Used    int    `json:"used"`
			Over    bool   `json:"overCommitted"`
		}
	)
	inv := Read(c.Context(), c.Kit, conn)
	used, entries, vms := d.used(inv, ""), []entry{}, []vm{}
	for _, l := range d.list {
		entries = append(entries, entry{ID: l.ID, Kind: l.Kind, Name: l.Name, Profile: l.Profile, Count: l.Count, Used: used[l.ID], Over: used[l.ID] > l.Count})
	}
	held := d.cards(inv)
	slices.SortStableFunc(held, func(a, b Held) int {
		return cmp.Or(cmp.Compare(number(a.VMID), number(b.VMID)), cmp.Compare(number(a.Slot[7:]), number(b.Slot[7:])))
	})
	for _, h := range held {
		if h.Template || !h.may(g, "vm.view", d.connection) {
			continue
		}
		if len(vms) == 0 || vms[len(vms)-1].VMID != h.VMID {
			vms = append(vms, vm{VMID: h.VMID, Name: h.Name, Status: h.Status})
		}
		one := card{Slot: h.Slot, Kind: "whole", Name: orElse(h.Card.Name, ""), Leaving: h.Leaving}
		if h.Mdev != nil {
			one.Kind = "vgpu"
		}
		if l := d.line(need{h.Card.Model(), h.Mdev != nil}); l != nil {
			one.Line = &l.ID
		}
		last := &vms[len(vms)-1]
		last.Cards = append(last.Cards, one)
	}
	return c.JSON(http.StatusOK, data{struct {
		Entries   []entry `json:"entries"`
		VMs       []vm    `json:"vms"`
		Measured  bool    `json:"measured"`
		Generated string  `json:"generatedAt"`
	}{entries, vms, false, isoTime(inv.Read)}})
}

var lineForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

var errNoGuest = code(http.StatusNotFound, "vm_not_found")

func actOwn(c *api.Call) error {
	d, err := ownDatacenter(c, true)
	if err != nil {
		return err
	}
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return errBody
	}
	vmid, entry, slot := loose.Text(o["vmid"]), o.String("entryId"), o.String("hostpci")
	taking := o["action"] == "attach" && lineForm.MatchString(entry)
	if !vmidForm.MatchString(vmid) || !taking && !(o["action"] == "release" && slotForm.MatchString(slot)) {
		return errBody
	}
	unlock, err := LockDatacenter(c, d.vdc)
	if err != nil {
		return err
	}
	defer unlock()
	conn, node, err := d.find(c, vmid)
	if err != nil {
		return err
	}
	if !taking {
		return d.giveBack(c, conn, node, vmid, slot)
	}
	unlockCards, err := quota.Lock(c.Context(), clusterKey(d.connection))
	if err != nil {
		return err
	}
	defer unlockCards()
	return d.takeOne(c, conn, node, vmid, entry)
}

// find returns the node of a guest of the pool whose hardware the caller may
// change.
func (d datacenter) find(c *api.Call, vmid string) (proxmox.Connection, string, error) {
	refused := func(err error) error {
		c.Log.Error("cannot read the pool of a virtual datacenter", "vdc", d.vdc, "error", err)
		return errRefused
	}
	conn, err := open(c, d.connection)
	if err != nil {
		return conn, "", refused(err)
	}
	pool, err := proxmox.Get[*struct{ Members []tenant.Row }](c.Context(), c.Proxmox, conn, "/pools/"+proxmox.Escape(d.pool))
	if err != nil {
		return conn, "", refused(err)
	}
	if pool != nil {
		for _, m := range pool.Members {
			template, _ := loose.Numeric(m["template"])
			if node := loose.Text(m["node"]); m["type"] == "qemu" && loose.Text(m["vmid"]) == vmid && template == 0 && node != "" {
				return conn, node, c.Can("vm.config.hardware", authz.VM(d.connection, node, "qemu", vmid))
			}
		}
	}
	return conn, "", errNoGuest
}

type result struct {
	Slot    string `json:"hostpci"`
	Pending bool   `json:"pendingStart"`
}

func (d datacenter) takeOne(c *api.Call, conn proxmox.Connection, node, vmid, entry string) error {
	inv := Read(c.Context(), c.Kit, conn)
	at := slices.IndexFunc(d.list, func(l line) bool { return l.ID == entry })
	if at < 0 {
		return code(http.StatusNotFound, "entry_not_found")
	}
	l := d.list[at]
	if l.Kind == "vgpu" && d.unclear(inv, l.Model) {
		return errUnclear
	}
	if used := d.used(inv, "")[l.ID]; used >= l.Count {
		return exhausted(used, l.Count)
	}
	noRoom := code(http.StatusConflict, "no_room_here")
	// Whatever could not be read may be a card that someone has.
	if !inv.Complete() || !inv.Known(node) {
		return noRoom
	}
	rows, err := pendingRows(c.Context(), c.Kit, conn, node, vmid)
	if err != nil {
		return errRefused
	}
	now := afterStart(rows).values
	if nextSlot(now) == "" {
		return errNoSlot
	}
	if l.Kind != "whole" {
		return noRoom // nobody knows which part has that name
	}
	for i := range inv.Cards {
		card := &inv.Cards[i]
		if card.Node != node || !card.IsGPU() || card.Model() != l.Model || card.Splits() ||
			slices.ContainsFunc(inv.Held, func(h Held) bool { return h.Card == card }) {
			continue
		}
		out, err := give(c, conn, card, vmid, now, "", func() error { return nil })
		if err != nil {
			return errRefused
		}
		d.record(c, "create", vmid, out.Slot, l.Kind)
		return c.JSON(http.StatusOK, data{result{out.Slot, out.Pending}})
	}
	return noRoom
}

func (d datacenter) giveBack(c *api.Call, conn proxmox.Connection, node, vmid, slot string) error {
	inv := Read(c.Context(), c.Kit, conn)
	if inv.Failed != nil || inv.Unmapped != nil || !inv.Known(node) {
		return errRefused
	}
	held := d.cards(inv)
	at := slices.IndexFunc(held, func(h Held) bool { return h.VMID == vmid && h.Card.Node == node && h.Slot == slot })
	if at < 0 {
		if inv.Partial != nil {
			return errRefused
		}
		return errNoGuest
	}
	rows, err := pendingRows(c.Context(), c.Kit, conn, node, vmid)
	if err != nil {
		return errRefused
	}
	now := afterStart(rows)
	if now.leaving[slot] {
		return c.JSON(http.StatusOK, data{result{slot, true}})
	}
	if now.values[slot] == nil {
		return errNoGuest
	}
	pending, err := take(c, conn, node, vmid, slot, now.values)
	if errors.Is(err, errByAddress) {
		return code(http.StatusConflict, "contact_provider")
	}
	if err != nil {
		return err
	}
	kind := "whole"
	if held[at].Mdev != nil {
		kind = "vgpu"
	}
	d.record(c, "delete", vmid, slot, kind)
	return c.JSON(http.StatusOK, data{result{slot, pending}})
}

// record writes what was done. The change is made by then, so a failure here
// does not fail the request.
func (d datacenter) record(c *api.Call, action, vmid, slot, kind string) {
	_, err := c.Audit.Record(c.Context(), audit.Entry{Action: action, Category: "vms", ResourceType: "gpu", ResourceID: vmid,
		Details: map[string]any{"vdcId": d.vdc, "vmid": vmid, "hostpci": slot, "kind": kind, "profileName": nil}})
	if err != nil {
		c.Log.Error("cannot record a change of cards", "vdc", d.vdc, "vmid", vmid, "error", err)
	}
}
