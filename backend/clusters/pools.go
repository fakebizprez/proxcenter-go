package clusters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var (
	poolForm    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*(?:/[A-Za-z0-9._-]+){0,2}$`)
	vmidForm    = regexp.MustCompile(`^[1-9][0-9]{2,8}$`)
	storageForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
)

// isPool reports whether a name is one Proxmox takes for a pool: a letter first,
// and up to three levels since release 8.1.
func isPool(name string) bool {
	return poolForm.MatchString(name) && !slices.ContainsFunc(strings.Split(name, "/"), func(s string) bool { return s == "." || s == ".." })
}

func listPools(c *api.Call) error {
	id := c.Param("id")
	mine, err := reach(c, view, authz.Connection(id))
	if err != nil {
		return err
	}
	k, err := load(c)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	rows, _, err := k.rows("/pools")
	if err != nil {
		return err
	}
	pools := []row{}
	for _, p := range rows {
		if mine == nil || mine.Has(text(p["poolid"])) {
			pools = append(pools, p)
		}
	}
	scope, masked := infra.Mask()
	if masked {
		pools = scope.On(id).ViewPools(pools)
	}

	if q := c.R.URL.Query(); q.Has("poolid") {
		name := q.Get("poolid")
		at := slices.IndexFunc(pools, func(p row) bool { return p["poolid"] == name })
		if !isPool(name) || at < 0 {
			return api.Refuse(http.StatusNotFound, "Pool not found")
		}
		members, err := k.members(name)
		if err != nil {
			return err
		}
		guests, storages := sortMembers(members)
		return c.JSON(http.StatusOK, data{row{"poolid": name, "comment": or(pools[at]["comment"], nil), "guests": guests, "storages": storages}})
	}
	out := []row{}
	for _, p := range pools {
		out = append(out, row{"poolid": p["poolid"], "comment": or(p["comment"], nil)})
	}
	// restricted tells the wizards that a new guest has to go into one of these.
	return c.JSON(http.StatusOK, row{"data": out, "restricted": mine != nil || masked})
}

// members reads what is in a pool. Proxmox VE 8.0 has no filter on its list and
// answers at an address of the pool.
func (k cluster) members(pool string) ([]row, error) {
	rows, _, err := k.rows("/pools?" + proxmox.Form{{"poolid", pool}}.Encode())
	if s := (*proxmox.StatusError)(nil); err != nil && (!errors.As(err, &s) || s.Status != http.StatusBadRequest && s.Status != http.StatusNotImplemented) {
		return nil, err
	}
	for _, p := range rows {
		if p["poolid"] == pool {
			if members, ok := objects(p["members"]); ok {
				return members, nil
			}
			break
		}
	}
	if strings.Contains(pool, "/") {
		return nil, nil
	}
	v, err := k.get("/pools/" + proxmox.Escape(pool))
	if err != nil {
		return nil, err
	}
	p, _ := v.(row)
	members, _ := objects(p["members"])
	return members, nil
}

type poolStorage struct {
	Storage string   `json:"storage"`
	Type    any      `json:"type"`
	Shared  bool     `json:"shared"`
	Nodes   []string `json:"nodes"`
}

// sortMembers returns the guests of a pool, and each storage once with the nodes
// it is on.
func sortMembers(members []row) (guests []row, storages []*poolStorage) {
	guests, storages = []row{}, []*poolStorage{}
	for _, m := range members {
		if isGuest(m) {
			var vmid any
			if n, ok := loose.Numeric(m["vmid"]); ok {
				vmid = n
			}
			g := row{"vmid": vmid, "type": m["type"], "name": or(m["name"], nil), "status": or(m["status"], nil), "template": loose.Truthy(m["template"])}
			if node, ok := m["node"]; ok {
				g["node"] = node
			}
			guests = append(guests, g)
			continue
		}
		name := loose.Text(m["storage"])
		if m["type"] != "storage" || name == "" {
			continue
		}
		at := slices.IndexFunc(storages, func(s *poolStorage) bool { return s.Storage == name })
		if at < 0 {
			at = len(storages)
			storages = append(storages, &poolStorage{Storage: name, Type: or(m["plugintype"], nil), Shared: loose.Truthy(m["shared"]), Nodes: []string{}})
		}
		if node := text(m["node"]); node != "" && !slices.Contains(storages[at].Nodes, node) {
			storages[at].Nodes = append(storages[at].Nodes, node)
		}
	}
	slices.SortStableFunc(guests, func(a, b row) int {
		x, _ := a["vmid"].(float64)
		y, _ := b["vmid"].(float64)
		return int(x - y)
	})
	slices.SortStableFunc(storages, func(a, b *poolStorage) int { return loose.Compare(a.Storage, b.Storage) })
	return guests, storages
}

// poolWrite does the checks every change of a pool begins with.
func poolWrite(c *api.Call, pool any) (cluster, string, error) {
	if err := c.NotIaaS(); err != nil {
		return cluster{}, "", err
	}
	if err := c.Can(manage, authz.Connection(c.Param("id"))); err != nil {
		return cluster{}, "", err
	}
	name := text(pool)
	if !isPool(name) {
		return cluster{}, "", api.Refuse(http.StatusBadRequest, "Invalid pool id")
	}
	k, err := load(c)
	k.ctx = context.WithoutCancel(k.ctx) // a change goes on when the caller leaves
	return k, name, err
}

// writePool changes or deletes a pool. Proxmox VE 8.0 answers 501 to the
// newer form, having done nothing, and wants the pool in the address.
func (k cluster) writePool(method, pool string, fields proxmox.Form) error {
	r := proxmox.Request{Method: method, Path: "/pools", Body: append(proxmox.Form{{"poolid", pool}}, fields...)}
	if method == http.MethodDelete {
		r.Path, r.Body = r.Path+"?"+proxmox.Form{{"poolid", pool}}.Encode(), nil
	}
	_, err := k.Proxmox.PVE(k.ctx, k.conn, r)
	if s := (*proxmox.StatusError)(nil); !errors.As(err, &s) || s.Status != http.StatusNotImplemented || strings.Contains(pool, "/") {
		return err
	}
	r.Path = "/pools/" + proxmox.Escape(pool)
	if method != http.MethodDelete {
		r.Body = fields
	}
	_, err = k.Proxmox.PVE(k.ctx, k.conn, r)
	return err
}

// recorded writes the audit row of a change of a pool and turns a failure into
// the answer.
func (k cluster) recorded(action, pool string, details row, failure error) error {
	entry := audit.Entry{Action: action, Category: "connections", ResourceType: "pool", ResourceID: k.id + ":" + pool, ResourceName: pool, Details: details}
	details["connectionId"] = k.id
	if failure != nil {
		entry.Status, entry.Error = "failure", failure.Error()
	}
	if _, err := k.Audit.Record(k.ctx, entry); err != nil {
		k.Log.Error("a change of a pool has no audit row", "connection", k.id, "pool", pool, "action", action, "error", err)
	}
	if failure == nil {
		return nil
	}
	return api.Refuse(refusalStatus(failure), reason(failure, " "))
}

// refusalStatus passes on a refusal of Proxmox and hides its own failures behind
// 500.
func refusalStatus(err error) int {
	if s := (*proxmox.StatusError)(nil); errors.As(err, &s) && s.Status >= 400 && s.Status < 500 {
		return s.Status
	}
	return http.StatusInternalServerError
}

var refusalForm = regexp.MustCompile(`(?s)^PVE [0-9]+ [^:]*: (.*)$`)

// reason is what Proxmox said, without the address and the JSON around it. The
// texts for the fields of the request are joined with between.
func reason(err error, between string) string {
	return said(err, func(fields [][2]string) string {
		texts := []string{}
		for _, f := range fields {
			texts = append(texts, f[1])
		}
		return strings.Join(texts, between)
	})
}

// reasonByField is reason with the name of each field.
func reasonByField(err error) string {
	return said(err, func(fields [][2]string) string {
		texts := []string{}
		for _, f := range fields {
			texts = append(texts, f[0]+": "+f[1])
		}
		return strings.Join(texts, " ")
	})
}

func said(err error, join func([][2]string) string) string {
	raw := err.Error()
	m := refusalForm.FindStringSubmatch(raw)
	if m == nil {
		return raw
	}
	var body struct {
		Message string          `json:"message"`
		Errors  json.RawMessage `json:"errors"`
	}
	if json.Unmarshal([]byte(m[1]), &body) != nil {
		return raw
	}
	var parts []string
	for _, part := range []string{body.Message, join(inOrder(body.Errors))} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	if said := strings.TrimSpace(strings.Join(parts, " ")); said != "" {
		return said
	}
	return raw
}

// inOrder returns the keys and texts of a JSON object in the order they were
// sent.
func inOrder(object json.RawMessage) (pairs [][2]string) {
	d := json.NewDecoder(bytes.NewReader(object))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	for d.More() {
		var v any
		key, err := d.Token()
		if err != nil || d.Decode(&v) != nil {
			return pairs
		}
		pairs = append(pairs, [2]string{text(key), loose.Text(v)})
	}
	return pairs
}

// readBody reads a body, and takes one that is not an object for an empty one.
func readBody(c *api.Call) loose.Object {
	body, err := loose.ReadOr(c.R.Body)
	if err != nil {
		return loose.Object{}
	}
	return body
}

func createPool(c *api.Call) error {
	body := readBody(c)
	k, pool, err := poolWrite(c, body["poolid"])
	if err != nil {
		return err
	}
	comment := strings.TrimSpace(body.String("comment"))
	form := proxmox.Form{{"poolid", pool}}
	if comment != "" {
		form.Add("comment", comment)
	}
	_, err = c.Proxmox.PVE(k.ctx, k.conn, proxmox.Request{Method: http.MethodPost, Path: "/pools", Body: form})
	if err := k.recorded("pool.create", pool, row{"comment": comment}, err); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, data{row{"poolid": pool, "comment": or(comment, nil)}})
}

func changePool(c *api.Call) error {
	body := readBody(c)
	k, pool, err := poolWrite(c, body["poolid"])
	if err != nil {
		return err
	}
	if body.Has("vms") || body.Has("storage") {
		return k.changeMembers(pool, body)
	}
	comment, ok := body["comment"].(string)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "Missing comment")
	}
	comment = strings.TrimSpace(comment)
	err = k.writePool(http.MethodPut, pool, proxmox.Form{{"comment", comment}})
	if err := k.recorded("pool.update", pool, row{"comment": comment}, err); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{row{"poolid": pool, "comment": or(comment, nil)}})
}

// names reads a list of names once each, all of one form. ok is false when it is
// no list.
func names(body loose.Object, key string, form *regexp.Regexp) (out []string, valid, ok bool) {
	out = []string{}
	if !body.Has(key) {
		return out, true, true
	}
	values, ok := body[key].(list)
	valid = true
	for _, v := range values {
		name := strings.TrimSpace(loose.Text(v))
		valid = valid && form.MatchString(name)
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out, valid, ok
}

// changeMembers adds guests and storages to a pool, moves guests into it, or
// takes members out.
func (k cluster) changeMembers(pool string, body loose.Object) error {
	vms, vmsValid, vmsOK := names(body, "vms", vmidForm)
	storages, storagesValid, storagesOK := names(body, "storage", storageForm)
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	switch {
	case !vmsOK || !storagesOK:
		return bad("vms and storage must be arrays")
	case len(vms) == 0 && len(storages) == 0:
		return bad("Nothing to add or remove")
	case !vmsValid:
		return bad("Invalid guest id")
	case !storagesValid:
		return bad("Invalid storage id")
	}
	remove := body["delete"] == true
	move := body["allowMove"] == true && !remove
	if err := k.keepVDCs(pool, vms, move); err != nil {
		return err
	}
	var form proxmox.Form
	if len(vms) > 0 {
		form.Add("vms", strings.Join(vms, ","))
	}
	if len(storages) > 0 {
		form.Add("storage", strings.Join(storages, ","))
	}
	if remove {
		form.Add("delete", "1")
	}
	if move {
		form.Add("allow-move", "1")
	}
	what := "add"
	if remove {
		what = "remove"
	}
	err := k.writePool(http.MethodPut, pool, form)
	if err := k.recorded("pool.update", pool, row{"members": what, "vms": vms, "storage": storages, "allowMove": move}, err); err != nil {
		return err
	}
	ids := []int{}
	for _, vm := range vms {
		n, _ := strconv.Atoi(vm)
		ids = append(ids, n)
	}
	return k.JSON(http.StatusOK, data{row{"poolid": pool, "vms": ids, "storage": storages, "delete": remove}})
}

// keepVDCs refuses a change to the members of a pool that belongs to a virtual
// datacenter, and a move of a guest out of one.
func (k cluster) keepVDCs(pool string, vms []string, move bool) error {
	conflict := func(message, code string) error {
		return &api.Refusal{Status: http.StatusConflict, Body: row{"error": message, "code": code}}
	}
	if owned, err := k.ofVDC(pool); err != nil {
		return err
	} else if owned {
		return conflict("Pool belongs to a vDC", "POOL_OWNED_BY_VDC")
	}
	if !move || len(vms) == 0 {
		return nil
	}
	rows, ok, err := k.rows("/cluster/resources?type=vm")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the cluster returned no guest list")
	}
	var from []string
	for _, r := range rows {
		if p := text(r["pool"]); p != "" && p != pool && slices.Contains(vms, loose.Text(r["vmid"])) {
			from = append(from, p)
		}
	}
	owned, err := k.ofVDC(from...)
	if err != nil {
		return err
	}
	if owned {
		return conflict("A guest belongs to a vDC pool", "GUEST_IN_VDC_POOL")
	}
	return nil
}

// ofVDC reports whether one of the pools belongs to a virtual datacenter.
func (k cluster) ofVDC(pools ...string) (owned bool, err error) {
	if slices.ContainsFunc(pools, func(p string) bool { return strings.HasPrefix(p, "vdc-") }) {
		return true, nil
	}
	if len(pools) == 0 {
		return false, nil
	}
	err = k.DB.QueryRow(k.ctx, `SELECT EXISTS (SELECT 1 FROM vdcs WHERE connection_id = $1 AND pve_pool_name = ANY($2))`, k.id, pools).Scan(&owned)
	return owned, err
}

func deletePool(c *api.Call) error {
	k, pool, err := poolWrite(c, c.R.URL.Query().Get("poolid"))
	if err != nil {
		return err
	}
	// Deleting the virtual datacenter deletes its pool.
	var vdc string
	err = c.DB.QueryRow(k.ctx, `SELECT name FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2 LIMIT 1`, k.id, pool).Scan(&vdc)
	if err == nil {
		return &api.Refusal{Status: http.StatusConflict, Body: row{"error": "Pool belongs to a vDC", "code": "POOL_OWNED_BY_VDC", "vdc": vdc}}
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	err = k.writePool(http.MethodDelete, pool, nil)
	if err := k.recorded("pool.delete", pool, row{}, err); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{row{"success": true}})
}
