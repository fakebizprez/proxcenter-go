// Package vdcgpu has the graphics cards of virtual datacenters: how many cards
// of which model a vDC may use, which of its guests could get one, and the
// hours its guests had one.
//
// Attaching a card is still a route of Node. It holds a lock and a list of
// guests being made that live in the memory of Node, together with the routes
// that clone and restore guests.
//
// Intended differences from Node:
//
//   - The license check is gone.
//   - Without the closed orchestrator nobody knows which virtual cards a card
//     can split into, so none are offered and their profiles have no name.
//   - The cards of a cluster are read each time. Node keeps them for a minute.
//   - Guests that Node is still making do not count until Proxmox lists them.
package vdcgpu

import (
	"cmp"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Path("/api/v1/vdcs/{id}/gpu/candidates", map[string]api.Route{"GET": {Do: candidates}})
	k.Path("/api/v1/vdcs/{id}/gpu/hours", map[string]api.Route{"GET": {Do: hours}})
	k.Path("/api/v1/vdcs/{id}/gpu/quota", map[string]api.Route{
		"GET": {Do: readQuota, Token: "vdc-gpu-quota-get"},
		"PUT": {Do: saveQuota, Token: "vdc-gpu-quota-update", Audit: &audit.Route{Category: "settings", ResourceType: "vdc", ResourceParam: "id"}},
	})
}

type data struct {
	Data any `json:"data"`
}

var (
	errNotFound = api.Refuse(http.StatusNotFound, "not_found")
	errBody     = api.Refuse(http.StatusBadRequest, "invalid_body")
)

type place struct{ id, tenant, connection, pool string }

const findPlace = `SELECT id, tenant_id, connection_id, pve_pool_name FROM vdcs v WHERE id = $1`

func find(c *api.Call, query string) (place, error) {
	var p place
	err := c.DB.QueryRow(c.Context(), query, c.Param("id")).Scan(&p.id, &p.tenant, &p.connection, &p.pool)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, errNotFound
	}
	return p, err
}

// own finds the vDC for its tenant or the provider, when it may use cards. What
// it shows is then limited to the guests the user may see.
func own(c *api.Call) (place, authz.Grants, error) {
	g, err := c.Grants()
	if err != nil {
		return place{}, g, err
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return place{}, g, err
	}
	p, err := find(c, findPlace+` AND enabled IS NOT FALSE AND EXISTS (SELECT FROM vdc_gpu_quotas WHERE vdc_id = v.id)`)
	if err == nil && c.Caller.Tenant != authz.DefaultTenant && c.Caller.Tenant != p.tenant {
		err = errNotFound
	}
	return p, g, err
}

// candidates lists the VMs of the vDC whose hardware the user may change.
func candidates(c *api.Call) error {
	p, g, err := own(c)
	if err != nil {
		return err
	}
	refused := func(err error) error {
		c.Log.Warn("cannot read the pool of a vDC", "vdc", p.id, "error", err)
		return api.Refuse(http.StatusBadGateway, "pve_refused")
	}
	conn, err := c.Loader.PVE(c.Context(), proxmox.System(authz.DefaultTenant), p.connection)
	if err != nil {
		return refused(err)
	}
	pool, err := proxmox.Get[*struct{ Members []tenant.Row }](c.Context(), c.Proxmox, conn, "/pools/"+proxmox.Escape(p.pool))
	if err != nil {
		return refused(err)
	}
	type vm struct {
		VMID   string `json:"vmid"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	out := []vm{}
	if pool != nil {
		for _, m := range pool.Members {
			if template, _ := loose.Numeric(m["template"]); m["type"] != "qemu" || m["vmid"] == nil || template != 0 {
				continue
			}
			m["pool"] = p.pool
			if tenant.CanGuest(g, "vm.config.hardware", p.connection, loose.Text(m["node"]), m) {
				out = append(out, vm{loose.Text(m["vmid"]), loose.Text(m["name"]), loose.Text(m["status"])})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b vm) int { return cmp.Compare(number(a.VMID), number(b.VMID)) })
	return c.JSON(http.StatusOK, data{out})
}

func number(s string) float64 { n, _ := loose.Numeric(s); return n }

var monthForm = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`)

// monthOf reads a month such as "2026-02". The current one is the default.
func monthOf(text string, given bool, now time.Time) (month string, from time.Time, ok bool) {
	if !given {
		text = now.UTC().Format("2006-01")
	}
	if !monthForm.MatchString(text) {
		return text, from, false
	}
	from, err := time.Parse("2006-01", text)
	return text, from, err == nil
}

type usedHours struct {
	Running  float64 `json:"runningHours"`
	Reserved float64 `json:"reservedHours"`
}

type seconds struct{ running, reserved int }

func (s *seconds) add(o seconds) { s.running += o.running; s.reserved += o.reserved }

func (s seconds) hours() usedHours {
	return usedHours{loose.Round(float64(s.running)/3600, 2), loose.Round(float64(s.reserved)/3600, 2)}
}

type usageRow struct {
	vmid               int
	name, device, card string
	virtual            bool
	seconds
}

type (
	vmHours struct {
		VMID  string `json:"vmid"`
		Name  string `json:"vmName"`
		Label string `json:"label"`
		usedHours
	}
	cardHours struct {
		Label string `json:"label"`
		usedHours
	}
	report struct {
		Month    string      `json:"month"`
		Totals   usedHours   `json:"totals"`
		VMs      []vmHours   `json:"byVm"`
		Profiles []cardHours `json:"byProfile"`
	}
)

func hours(c *api.Call) error {
	p, g, err := own(c)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	month, from, ok := monthOf(q.Get("month"), q.Has("month"), time.Now())
	if !ok {
		return errBody
	}
	rows, err := c.DB.Query(c.Context(), `SELECT vmid, vm_name, device_key, model_name, mdev IS NOT NULL AND mdev <> '', running_seconds, reserved_seconds
		FROM gpu_usage_hours WHERE vdc_id = $1 AND hour >= $2 AND hour < $3 ORDER BY hour, id`, p.id, from, from.AddDate(0, 1, 0))
	if err != nil {
		return err
	}
	used, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r usageRow, err error) {
		return r, row.Scan(&r.vmid, &r.name, &r.device, &r.card, &r.virtual, &r.running, &r.reserved)
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{sum(month, visible(g, p, used))})
}

// visible keeps the hours of the guests the user may see. As in Node, a guest
// that moved is judged by the node of its first row.
func visible(g authz.Grants, p place, rows []usageRow) []usageRow {
	may := map[int]bool{}
	return slices.DeleteFunc(rows, func(r usageRow) bool {
		if _, known := may[r.vmid]; !known {
			node := ""
			if parts := strings.Split(r.device, ":"); len(parts) > 1 {
				node = parts[1]
			}
			may[r.vmid] = tenant.CanGuest(g, "vm.view", p.connection, node, tenant.Row{"type": "qemu", "vmid": strconv.Itoa(r.vmid), "pool": p.pool})
		}
		return !may[r.vmid]
	})
}

// sum adds up the hours per guest and card, and per card. The rows are in the
// order of time, and a guest goes by its last name.
func sum(month string, rows []usageRow) report {
	type line struct {
		vmid  int
		label string
	}
	var (
		total seconds
		names = map[int]string{}
		lines = map[line]*seconds{}
		cards = map[string]*seconds{}
	)
	for _, r := range rows {
		label := r.card
		if r.virtual {
			label = "vGPU " + label
		}
		names[r.vmid] = r.name
		at := line{r.vmid, label}
		if lines[at] == nil {
			lines[at] = &seconds{}
		}
		if cards[label] == nil {
			cards[label] = &seconds{}
		}
		lines[at].add(r.seconds)
		cards[label].add(r.seconds)
		total.add(r.seconds)
	}
	out := report{Month: month, Totals: total.hours(), VMs: []vmHours{}, Profiles: []cardHours{}}
	for _, at := range sortedKeys(lines, func(a, b line) int { return cmp.Or(a.vmid-b.vmid, cmp.Compare(a.label, b.label)) }) {
		out.VMs = append(out.VMs, vmHours{strconv.Itoa(at.vmid), names[at.vmid], at.label, lines[at].hours()})
	}
	for _, label := range sortedKeys(cards, cmp.Compare[string]) {
		out.Profiles = append(out.Profiles, cardHours{label, cards[label].hours()})
	}
	return out
}

// sortedKeys puts the longest running first.
func sortedKeys[K comparable](m map[K]*seconds, then func(a, b K) int) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b K) int { return cmp.Or(m[b].running-m[a].running, then(a, b)) })
	return keys
}

// entry says how many cards of a model a vDC may use, whole or split.
type entry struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"` // whole or vgpu
	Model   string `json:"modelKey"`
	Name    string `json:"modelName"`
	Profile string `json:"profileName"`
	Count   int    `json:"count"`
	Held    int    `json:"held"`
	Over    bool   `json:"overCommitted"`
}

type quotaView struct {
	Entries  []entry    `json:"entries"`
	Offers   []offer    `json:"offers"`
	Capacity []capacity `json:"capacity"`
	Readable bool       `json:"readable"`
}

// managed finds a vDC for an administrator of the provider.
func managed(c *api.Call, permission string) (place, error) {
	if c.Caller.Tenant != authz.DefaultTenant {
		return place{}, errNotFound
	}
	if c.Caller.Kind == principal.Session {
		if err := c.CanGlobally(permission); err != nil {
			return place{}, err
		}
		return find(c, findPlace)
	}
	p, err := find(c, findPlace)
	if err != nil {
		return p, err
	}
	visible, err := c.Tokens.Visible(c.Context(), c.Caller)
	if err != nil {
		return p, err
	}
	if !visible[p.connection] {
		return p, errNotFound
	}
	return p, c.Can(permission, authz.Connection(p.connection))
}

func readQuota(c *api.Call) error {
	p, err := managed(c, "admin.settings.view")
	if err != nil {
		return err
	}
	return answerQuota(c, p)
}

func answerQuota(c *api.Call, p place) error {
	rows, err := c.DB.Query(c.Context(), `SELECT id, kind, model_key, model_name, profile_name, count FROM vdc_gpu_quotas WHERE vdc_id = $1 ORDER BY kind, model_key, profile_name`, p.id)
	if err != nil {
		return err
	}
	view := quotaView{Offers: []offer{}, Capacity: []capacity{}}
	view.Entries, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (e entry, err error) {
		return e, row.Scan(&e.ID, &e.Kind, &e.Model, &e.Name, &e.Profile, &e.Count)
	})
	if err != nil {
		return err
	}
	conn, err := c.Loader.PVE(c.Context(), proxmox.System(authz.DefaultTenant), p.connection)
	if err != nil {
		c.Log.Warn("cannot read the cards of a cluster", "connection", p.connection, "error", err)
	} else {
		cards, held := inventory(c, conn)
		view.Readable = true
		view.Offers, view.Capacity = offers(cards, held), capacities(cards)
		for i := range view.Entries {
			e := &view.Entries[i]
			e.Held = heldBy(*e, p.pool, held)
			e.Over = e.Held > e.Count
		}
	}
	return c.JSON(http.StatusOK, data{view})
}

var (
	modelForm   = regexp.MustCompile(`^0x[0-9a-f]{4}:0x[0-9a-f]{4}$`)
	profileForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// parseEntries checks a quota. Two lines about the same thing are refused.
func parseEntries(v any) ([]entry, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > 32 {
		return nil, false
	}
	out := make([]entry, 0, len(list))
	seen := map[entry]bool{}
	for _, item := range list {
		fields, _ := item.(map[string]any)
		o := loose.Object(fields)
		e := entry{Kind: o.String("kind"), Model: o.String("modelKey"), Name: strings.TrimSpace(o.String("modelName")), Profile: o.String("profileName")}
		_, hasProfile := o["profileName"].(string)
		count, isWhole := loose.Integer(o["count"])
		e.Count = count
		switch {
		case !hasProfile || !modelForm.MatchString(e.Model) || e.Name == "" || len([]rune(e.Name)) > 120 || !isWhole || count < 1 || count > 64,
			e.Kind != "whole" && e.Kind != "vgpu",
			e.Kind == "whole" && e.Profile != "",
			e.Kind == "vgpu" && !profileForm.MatchString(e.Profile):
			return nil, false
		}
		about := entry{Kind: e.Kind, Model: e.Model, Profile: e.Profile}
		if seen[about] {
			return nil, false
		}
		seen[about] = true
		out = append(out, e)
	}
	return out, true
}

func saveQuota(c *api.Call) error {
	p, err := managed(c, "admin.settings.vdcs")
	if err != nil {
		return err
	}
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return errBody
	}
	entries, ok := parseEntries(o["entries"])
	if !ok {
		return errBody
	}
	err = c.Tx(func(tx pgx.Tx) error {
		// The lock makes one of two changes at the same time wait.
		if _, err := tx.Exec(c.Context(), `SELECT FROM vdcs WHERE id = $1 FOR UPDATE`, p.id); err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM vdc_gpu_quotas WHERE vdc_id = $1`, p.id); err != nil {
			return err
		}
		for _, e := range entries {
			if _, err := tx.Exec(c.Context(), `INSERT INTO vdc_gpu_quotas (id, vdc_id, kind, model_key, model_name, profile_name, count, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, now())`,
				ids.CUID(), p.id, e.Kind, e.Model, e.Name, e.Profile, e.Count); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return answerQuota(c, p)
}
