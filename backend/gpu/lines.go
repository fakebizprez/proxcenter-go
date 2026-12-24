package gpu

import (
	"maps"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
)

// line says how many cards of a model a virtual datacenter may use, whole or
// in parts.
type line struct {
	ID, Kind, Model, Name, Profile string
	Count                          int
}

// lines is the quota of a virtual datacenter.
type lines struct {
	vdc, pool string
	list      []line
}

// need is one card, or a part of one, that a guest has or will have.
type need struct {
	model string
	part  bool
}

// coming holds the cards that clones and restored guests will have. The cluster
// shows them only when their task has ended. The key is the virtual datacenter.
var coming quota.Ledger[[]need]

func readLines(c *api.Call, vdc, pool string) (*lines, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, kind, model_key, model_name, profile_name, count FROM vdc_gpu_quotas WHERE vdc_id = $1 ORDER BY kind, model_key, profile_name`, vdc)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[line])
	return &lines{vdc, pool, list}, err
}

// linesOf returns the quota of the virtual datacenter that has a pool, or nil
// when there is none.
func linesOf(c *api.Call, connection, pool string) (*lines, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2`, connection, pool)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	l, err := readLines(c, ids[0], pool)
	if err != nil || len(l.list) == 0 {
		return nil, err
	}
	return l, nil
}

// line returns the line a card counts for, or nil. No line matches a part,
// because nobody can name its profile.
func (l *lines) line(n need) *line {
	at := slices.IndexFunc(l.list, func(e line) bool { return !n.part && e.Kind == "whole" && e.Model == n.model })
	if at < 0 {
		return nil
	}
	return &l.list[at]
}

// cards returns the cards that guests of the pool have.
func (l *lines) cards(inv *Inventory) []Held {
	var out []Held
	for _, h := range inv.Held {
		if h.Card.IsGPU() && orElse(h.Pool, "") == l.pool {
			out = append(out, h)
		}
	}
	return out
}

// used counts the cards per line, with those of guests that are still being
// made. Templates do not count, nor does the guest without.
func (l *lines) used(inv *Inventory, without string) map[string]int {
	out, listed := map[string]int{}, map[string]bool{}
	count := func(n need) {
		if e := l.line(n); e != nil {
			out[e.ID]++
		}
	}
	for _, h := range l.cards(inv) {
		if h.VMID == without {
			continue
		}
		listed[h.VMID] = true
		if !h.Template {
			count(need{h.Card.Model(), h.Mdev != nil})
		}
	}
	for _, e := range coming.List(l.vdc) {
		if !listed[e.VMID] {
			for _, n := range e.Uses {
				count(n)
			}
		}
	}
	return out
}

// Used counts the cards per line of a virtual datacenter.
func Used(c *api.Call, inv *Inventory, vdc, pool string) (map[string]int, error) {
	l, err := readLines(c, vdc, pool)
	if err != nil {
		return nil, err
	}
	return l.used(inv, ""), nil
}

// unclear reports whether guests of the pool have parts of cards of a model,
// which count for no line.
func (l *lines) unclear(inv *Inventory, model string) bool {
	return slices.ContainsFunc(l.cards(inv), func(h Held) bool { return h.Mdev != nil && !h.Template && h.Card.Model() == model })
}

func exhausted(used, count int) error {
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "quota_exhausted", "used": used, "count": count}}
}

// admit refuses needs that do not fit.
func (l *lines) admit(inv *Inventory, needs []need, without string) error {
	used := l.used(inv, without)
	if slices.ContainsFunc(needs, func(n need) bool { return n.part }) {
		return errUnclear
	}
	for _, n := range needs {
		e := l.line(n)
		if e == nil {
			return exhausted(0, 0)
		}
		if used[e.ID] >= e.Count {
			return exhausted(used[e.ID], e.Count)
		}
		used[e.ID]++
	}
	return nil
}

// needsOf returns the cards that a configuration names. A mapping counts for
// any node, because the guest may start there, and an address for this one.
func (i *Inventory) needsOf(node string, config map[string]any) []need {
	var out []need
	for _, r := range refs(config) {
		for n := range i.Cards {
			d := &i.Cards[n]
			if !d.IsGPU() || r.mapping != "" && !slices.Contains(d.Mappings, r.mapping) ||
				r.mapping == "" && (d.Node != node || !slices.ContainsFunc(r.functions, func(f function) bool { return f.on(d) })) {
				continue
			}
			out = append(out, need{d.Model(), r.mdev != ""})
			break
		}
	}
	return out
}

// HostPCI returns the lines of a configuration that hand devices to a guest.
func HostPCI(config map[string]any) map[string]any {
	out := map[string]any{}
	for key, v := range config {
		if hostpci.MatchString(key) {
			out[key] = v
		}
	}
	return out
}

// Admit checks whether a new guest with these device lines fits the quota of a
// virtual datacenter, and counts its cards until release is called. Hold the
// lock of LockDatacenter from here until Proxmox has the request. replaced is
// the guest that a restore overwrites, or "".
func Admit(c *api.Call, conn proxmox.Connection, vdc, pool, node, vmid string, devices map[string]any, replaced string) (release func(), err error) {
	none := func() {}
	if len(devices) == 0 {
		return none, nil
	}
	inv := Read(c.Context(), c.Kit, conn)
	if !inv.CardsKnown() {
		return none, errUnclear
	}
	needs := inv.needsOf(node, devices)
	if len(needs) == 0 {
		return none, nil
	}
	if !inv.Complete() {
		return none, errUnclear
	}
	l, err := readLines(c, vdc, pool)
	if err != nil {
		return none, err
	}
	if err := l.admit(inv, needs, replaced); err != nil {
		return none, err
	}
	return coming.Add(vdc, vmid, needs), nil
}

// LockDatacenter keeps others from giving cards to guests of a virtual
// datacenter until unlock is called.
func LockDatacenter(c *api.Call, vdc string) (unlock func(), err error) {
	return quota.Lock(c.Context(), vdc)
}

// RefuseCards refuses a change by a tenant that would give a guest a graphics
// card: only the page of its datacenter does that. written are the new lines
// and previous the ones they replace. held has every value a line has now or
// will have: a line with a card may only be deleted.
func RefuseCards(c *api.Call, conn proxmox.Connection, node string, written, previous map[string]any, held map[string][]any) error {
	written = HostPCI(written)
	if len(written) == 0 {
		return nil
	}
	inv := Read(c.Context(), c.Kit, conn)
	if inv.Failed != nil || inv.Unmapped != nil || !inv.Known(node) {
		return errUnclear
	}
	const (
		other = iota
		maybe
		gpu
	)
	judge := func(v any) int {
		for _, r := range refs(map[string]any{"hostpci0": v}) {
			for n := range inv.Cards {
				d := &inv.Cards[n]
				if d.IsGPU() && (r.mapping != "" && slices.Contains(d.Mappings, r.mapping) ||
					r.mapping == "" && d.Node == node && slices.ContainsFunc(r.functions, func(f function) bool { return f.on(d) })) {
					return gpu
				}
			}
			if r.mapping != "" && !inv.CardsKnown() {
				return maybe
			}
		}
		return other
	}
	unclear := false
	for _, slot := range slices.Sorted(maps.Keys(written)) {
		values := held[slot]
		if !sameDevice(written[slot], previous[slot]) {
			values = append(values[:len(values):len(values)], written[slot])
		}
		for _, v := range values {
			switch judge(v) {
			case gpu:
				return code(http.StatusConflict, "gpu_via_my_vdc")
			case maybe:
				unclear = true
			}
		}
	}
	if unclear {
		return errUnclear
	}
	return nil
}

// sameDevice reports whether two values name the same device, so that only
// options differ.
func sameDevice(a, b any) bool {
	x, y := refs(map[string]any{"hostpci0": a}), refs(map[string]any{"hostpci0": b})
	return len(x) == len(y) && (len(x) == 0 || x[0].mapping == y[0].mapping && x[0].mdev == y[0].mdev && slices.Equal(x[0].functions, y[0].functions))
}

// HeldDevices returns every value that the device lines of a guest have now or
// will have after its next start.
func HeldDevices(c *api.Call, conn proxmox.Connection, node, vmid string) (map[string][]any, error) {
	rows, err := pendingRows(c.Context(), c.Kit, conn, node, vmid)
	if err != nil {
		c.Log.Warn("cannot read the devices of a guest", "connection", conn.ID, "vmid", vmid, "error", err)
		return nil, errUnclear
	}
	out := map[string][]any{}
	for _, r := range rows {
		key, _ := r["key"].(string)
		if !hostpci.MatchString(key) {
			continue
		}
		for _, v := range []any{r["value"], r["pending"]} {
			if v != nil && loose.Text(v) != "" {
				out[key] = append(out[key], v)
			}
		}
	}
	return out, nil
}
