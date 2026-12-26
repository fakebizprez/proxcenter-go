package balancers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// platform is what the provider says about balancers on one cluster.
type platform struct {
	Connection string   `json:"connectionId"`
	Offered    bool     `json:"offered"`
	Nodes      []string `json:"nodes"`
	Storage    string   `json:"storage"`  // for disks
	Images     string   `json:"images"`   // for the image that the template is made from
	Snippets   string   `json:"snippets"` // for the file of its first start
	Pool       string   `json:"pool"`
	First      int      `json:"firstNumber"`
	Most       int      `json:"most"` // balancers of a vDC, unless it has a limit of its own
	Network    outward  `json:"network"`
	Proxy      string   `json:"aptProxy"`

	Paused bool `json:"-"`
}

// outward is a network of the provider with a way into the internet. The template is made
// on it. Without an address the machine asks for one.
type outward struct {
	Bridge  string       `json:"bridge"`
	VLAN    int          `json:"vlan"`
	Address netip.Prefix `json:"address"`
	Gateway netip.Addr   `json:"gateway"`
	DNS     []netip.Addr `json:"dns"`
}

const (
	usualPool    = "pxc-balancers"
	usualFirst   = 9000
	usualMost    = 3
	mostOfAll    = 100 // balancers of a vDC
	lowestVMID   = 100
	highestVMID  = 999999000
	highestVLAN  = 4094
	mostDNS      = 3
	mostTemplate = 20
)

var (
	// A pool that begins with vdc- is that of a vDC, or will be one: vdcadmin names them so.
	poolForm    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	bridgeForm  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	storageForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,99}$`)
	proxyForm   = regexp.MustCompile(`^http://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?/?$`)
)

func refuse(status int, code, text string) error {
	return &api.Refusal{Status: status, Body: object{"error": text, "code": code}}
}

var (
	errPaused    = refuse(http.StatusConflict, "BALANCERS_PAUSED", "Balancers rest on this cluster since the configuration was imported. Compare the rows with the machines first, and let them go on")
	errNoCluster = refuse(http.StatusNotFound, "NOT_FOUND", "The provider has no such cluster")
	errFirewall  = refuse(http.StatusConflict, "CLUSTER_FIREWALL_OFF", "The firewall of the cluster is off, so nothing would hold the machines of balancers back. Switch it on in Proxmox first. ProxCenter does not do that by itself")
)

// fits says what is wrong with the settings, without asking the cluster.
func (p *platform) fits() error {
	n := p.Network
	fixed := n.Address.IsValid()
	inside := func(a netip.Addr) bool { return a.Is4() && n.Address.Contains(a) }
	for _, rule := range []struct {
		ok          bool
		field, text string
	}{
		{len(p.Nodes) > 0, "nodes", "Name the nodes that the machines may stand on"},
		{!twice(p.Nodes, func(s string) string { return s }), "nodes", "A node is named twice"},
		{poolForm.MatchString(p.Pool), "pool", "Name a resource pool of the provider, with letters, digits, dots, lines and underscores"},
		{!strings.HasPrefix(p.Pool, "vdc-"), "pool", "Pools that begin with vdc- belong to virtual datacenters. A tenant would see the machines there"},
		{p.First >= lowestVMID && p.First <= highestVMID, "firstNumber", "The first number for machines is between 100 and 999999000"},
		{p.Most >= 0 && p.Most <= mostOfAll, "most", "A virtual datacenter may have up to 100 balancers"},
		{bridgeForm.MatchString(n.Bridge), "network.bridge", "Name a bridge or a VNet with a way into the internet"},
		{n.VLAN >= 0 && n.VLAN <= highestVLAN, "network.vlan", "A VLAN is a number from 1 to 4094, or 0 for none"},
		{!fixed || inside(n.Address.Addr()) && inside(n.Gateway) && n.Address.Addr() != n.Gateway, "network.address", "Write an address as 10.0.0.5/24, with a gateway in the same network. Without an address the machine asks for one"},
		{fixed || !n.Gateway.IsValid(), "network.gateway", "A gateway needs an address too"},
		{!fixed || len(n.DNS) > 0, "network.dns", "A machine with a fixed address needs a name server"},
		{len(n.DNS) <= mostDNS && !slices.ContainsFunc(n.DNS, func(a netip.Addr) bool { return !a.Is4() || a.IsUnspecified() }), "network.dns", "Name up to three name servers by their IPv4 addresses"},
		{p.Proxy == "" || proxyForm.MatchString(p.Proxy), "aptProxy", "Write a proxy as http://proxy.example.com:3128, without a name or a password"},
	} {
		if !rule.ok {
			return wrong(rule.field, rule.text)
		}
	}
	for field, name := range map[string]string{"storage": p.Storage, "images": p.Images, "snippets": p.Snippets} {
		if !storageForm.MatchString(name) {
			return wrong(field, "Name a storage")
		}
	}
	return nil
}

// store is a storage as the cluster has it.
type store struct {
	Storage, Type, Content, Nodes, Path string
	Shared, Disable                     any
}

func (s store) has(content string) bool {
	return slices.Contains(strings.Split(s.Content, ","), content)
}

// storesOf reads the storages of a cluster by their names.
func storesOf(ctx context.Context, k *api.Kit, conn proxmox.Connection) (map[string]store, error) {
	all, err := proxmox.Get[[]store](ctx, k.Proxmox, conn, "/storage")
	if err != nil {
		return nil, err
	}
	out := map[string]store{}
	for _, s := range all {
		out[s.Storage] = s
	}
	return out, nil
}

// stands asks the cluster whether it has what the settings name.
func (p *platform) stands(ctx context.Context, k *api.Kit, conn proxmox.Connection) error {
	nodes, err := proxmox.Get[[]struct{ Node string }](ctx, k.Proxmox, conn, "/nodes")
	if err != nil {
		return err
	}
	for _, name := range p.Nodes {
		if !slices.ContainsFunc(nodes, func(n struct{ Node string }) bool { return n.Node == name }) {
			return wrong("nodes", "The cluster has no node “"+name+"”")
		}
	}
	stores, err := storesOf(ctx, k, conn)
	if err != nil {
		return err
	}
	for _, need := range []struct{ field, name, content, what string }{
		{"storage", p.Storage, "images", "disks"}, {"images", p.Images, "import", "images to import"}, {"snippets", p.Snippets, "snippets", "snippets"},
	} {
		s, there := stores[need.name]
		switch {
		case !there || isOn(s.Disable):
			return wrong(need.field, "The cluster has no storage “"+need.name+"” that is on")
		case !s.has(need.content):
			return wrong(need.field, "The storage “"+need.name+"” does not take "+need.what)
		case need.field == "snippets" && s.Path == "":
			return wrong(need.field, "The storage “"+need.name+"” is no folder on the nodes, so ProxCenter cannot write there")
		}
		for _, node := range p.Nodes {
			if s.Nodes != "" && !slices.Contains(strings.Split(s.Nodes, ","), node) {
				return wrong(need.field, "The node “"+node+"” does not have the storage “"+need.name+"”")
			}
		}
	}
	return nil
}

// apart refuses what belongs to a tenant.
func (p *platform) apart(ctx context.Context, db authz.Querier) error {
	var pool, network bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2),
			EXISTS (SELECT FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE v.connection_id = $1 AND n.pve_name = $3)`, p.Connection, p.Pool, p.Network.Bridge).Scan(&pool, &network); err != nil {
		return err
	}
	switch {
	case pool:
		return wrong("pool", "This is the pool of a virtual datacenter. A tenant would see the machines there")
	case network:
		return wrong("network.bridge", "This is the network of a virtual datacenter. Name one of the provider")
	}
	return nil
}

// firewallOn asks whether the firewall of a cluster is on.
func firewallOn(ctx context.Context, k *api.Kit, conn proxmox.Connection) (bool, error) {
	options, err := proxmox.Get[object](ctx, k.Proxmox, conn, "/cluster/firewall/options")
	return isOn(options["enable"]), err
}

// The states of a template.
const (
	making = "making"
	ready  = "ready"
	old    = "old"
)

// template is a machine that others are cloned from.
type template struct {
	ID       string            `json:"id"`
	Node     string            `json:"node"`
	VMID     int               `json:"vmid"`
	Name     string            `json:"name"`
	Ours     bool              `json:"ours"`
	Shared   bool              `json:"shared"`
	State    string            `json:"state"`
	Versions map[string]string `json:"versions"`
	MadeAt   *web.Time         `json:"madeAt"`

	connection, run, uuid string
}

// templatesOf reads the templates that the rest of a query leaves, the newest first.
func templatesOf(ctx context.Context, db authz.Querier, rest string, args ...any) ([]template, error) {
	rows, err := db.Query(ctx, `SELECT id, connection_id, node, vmid, name, ours, shared, state, versions, made_at, run_id, uuid FROM balancer_templates `+rest+` ORDER BY made_at DESC NULLS LAST, created_at DESC, id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the templates of balancers: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (t template, err error) {
		var at *time.Time
		if err = row.Scan(&t.ID, &t.connection, &t.Node, &t.VMID, &t.Name, &t.Ours, &t.Shared, &t.State, &t.Versions, &at, &t.run, &t.uuid); at != nil {
			t.MadeAt = &web.Time{Time: *at}
		}
		return t, err
	})
}

// templateFor finds the template that a machine on a node is cloned from: one that the
// provider named, or else the newest of ours.
func templateFor(all []template, node string) (template, bool) {
	for _, ours := range []bool{false, true} {
		if i := slices.IndexFunc(all, func(t template) bool { return t.Ours == ours && t.State == ready && (t.Node == node || t.Shared) }); i >= 0 {
			return all[i], true
		}
	}
	return template{}, false
}

// why says why nobody can make a balancer on the cluster now, or "" when somebody can.
func (p *platform) why(all []template) string {
	switch {
	case p.Paused:
		return "Balancers rest since the configuration was imported"
	case !p.Offered:
		return "Balancers are not offered"
	}
	var missing []string
	for _, node := range p.Nodes {
		if _, there := templateFor(all, node); !there {
			missing = append(missing, node)
		}
	}
	if len(missing) > 0 {
		return "There is no template for " + strings.Join(missing, ", ")
	}
	return ""
}

const platformColumns = `connection_id, offered, nodes, storage, images, snippets, pool, first_number, most, network, apt_proxy, paused`

func (p *platform) scan(row pgx.Row) error {
	return row.Scan(&p.Connection, &p.Offered, &p.Nodes, &p.Storage, &p.Images, &p.Snippets, &p.Pool, &p.First, &p.Most, &p.Network, &p.Proxy, &p.Paused)
}

// platformOf reads the settings of a cluster. set is false when there are none.
func platformOf(ctx context.Context, db authz.Querier, connection string) (p platform, set bool, err error) {
	err = p.scan(db.QueryRow(ctx, `SELECT `+platformColumns+` FROM balancer_platforms WHERE connection_id = $1`, connection))
	if errors.Is(err, pgx.ErrNoRows) {
		return platform{Connection: connection, Nodes: []string{}, Pool: usualPool, First: usualFirst, Most: usualMost, Network: outward{DNS: []netip.Addr{}}}, false, nil
	}
	return p, err == nil, err
}

type limit struct {
	ID     string `json:"vdcId"`
	Name   string `json:"vdc"`
	Tenant string `json:"tenant"`
	Most   int    `json:"most"`
}

// shownPlatform is a cluster in the list of the provider.
type shownPlatform struct {
	platform
	Name      string     `json:"connection"`
	Set       bool       `json:"set"`
	Paused    bool       `json:"paused"`
	Ready     bool       `json:"ready"`
	Why       string     `json:"why"`
	Balancers int        `json:"balancers"`
	Templates []template `json:"templates"`
	Limits    []limit    `json:"limits"`
}

func (s *shownPlatform) read(ctx context.Context, db authz.Querier) (err error) {
	if s.platform, s.Set, err = platformOf(ctx, db, s.Connection); err != nil {
		return err
	}
	if s.Templates, err = templatesOf(ctx, db, `WHERE connection_id = $1`, s.Connection); err != nil {
		return err
	}
	rows, err := db.Query(ctx, `SELECT v.id, v.name, t.name, l.most FROM balancer_limits l JOIN vdcs v ON v.id = l.vdc_id JOIN tenants t ON t.id = v.tenant_id WHERE v.connection_id = $1 ORDER BY v.name, v.id`, s.Connection)
	if err != nil {
		return err
	}
	if s.Limits, err = pgx.CollectRows(rows, pgx.RowToStructByPos[limit]); err != nil {
		return err
	}
	if s.Templates == nil {
		s.Templates = []template{}
	}
	if s.Limits == nil {
		s.Limits = []limit{}
	}
	s.Paused, s.Why = s.platform.Paused, s.platform.why(s.Templates)
	s.Ready = s.Why == ""
	return db.QueryRow(ctx, `SELECT count(*) FROM balancers b JOIN vdcs v ON v.id = b.vdc_id WHERE v.connection_id = $1`, s.Connection).Scan(&s.Balancers)
}

func listPlatforms(c *api.Call) error {
	rows, err := c.DB.Query(c.Context(), `SELECT c.id, c.name FROM "Connection" c JOIN provider_connections p ON p.connection_id = c.id WHERE c.type = 'pve' ORDER BY c.name, c.id`)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s shownPlatform, err error) {
		return s, row.Scan(&s.Connection, &s.Name)
	})
	if err != nil {
		return err
	}
	for i := range out {
		if err := out[i].read(c.Context(), c.DB); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, data{append([]shownPlatform{}, out...)})
}

// read reads the body of a request. A field that it does not know is a mistake.
func read(c *api.Call, to any) error {
	return understand(json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 1<<20)), to)
}

func understand(d *json.Decoder, to any) error {
	d.DisallowUnknownFields()
	if err := d.Decode(to); err != nil {
		return wrong("", "The request cannot be read: "+err.Error())
	}
	return nil
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func putPlatform(c *api.Call) error {
	var in struct {
		platform
		Own []int `json:"ownTemplates"`
	}
	if err := read(c, &in); err != nil {
		return err
	}
	p, id, ctx := in.platform, c.Param("connection"), c.Context()
	if p.Connection != "" && p.Connection != id {
		return wrong("connectionId", "The settings are those of another cluster")
	}
	p.Connection, p.Pool = id, strings.TrimSpace(p.Pool)
	if p.Network.DNS == nil {
		p.Network.DNS = []netip.Addr{}
	}
	var name string
	err := c.DB.QueryRow(ctx, `SELECT c.name FROM "Connection" c JOIN provider_connections p ON p.connection_id = c.id WHERE c.type = 'pve' AND c.id = $1`, id).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNoCluster
	}
	if err != nil {
		return err
	}
	if err := p.fits(); err != nil {
		return err
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	if err := p.stands(ctx, c.Kit, conn); err != nil {
		return err
	}
	own, err := ownTemplates(ctx, c.Kit, conn, p, in.Own)
	if err != nil {
		return err
	}
	if p.Offered {
		if on, err := firewallOn(ctx, c.Kit, conn); err != nil {
			return err
		} else if !on {
			return errFirewall
		}
	}
	if err := c.Tx(func(tx pgx.Tx) error { return p.save(ctx, c, tx, name, own) }); err != nil {
		return err
	}
	out := shownPlatform{platform: platform{Connection: id}, Name: name}
	if err := out.read(ctx, c.DB); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{out})
}

func (p *platform) save(ctx context.Context, c *api.Call, tx pgx.Tx, name string, own []template) error {
	if err := p.apart(ctx, tx); err != nil {
		return err
	}
	var paused bool
	var pool string
	err := tx.QueryRow(ctx, `SELECT paused, pool FROM balancer_platforms WHERE connection_id = $1 FOR UPDATE`, p.Connection).Scan(&paused, &pool)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if paused {
		return errPaused
	}
	if pool != "" && pool != p.Pool {
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM balancer_templates WHERE connection_id = $1 AND ours) OR EXISTS (SELECT FROM balancer_machines WHERE connection_id = $1)`, p.Connection).Scan(&used); err != nil {
			return err
		}
		if used {
			return refuse(http.StatusConflict, "IN_USE", "The pool “"+pool+"” still has machines or a template of balancers, so it stays")
		}
	}
	network, err := json.Marshal(p.Network)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO balancer_platforms (`+platformColumns+`, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, false, $12, $12)
		ON CONFLICT (connection_id) DO UPDATE SET offered = excluded.offered, nodes = excluded.nodes, storage = excluded.storage, images = excluded.images, snippets = excluded.snippets, pool = excluded.pool,
			first_number = excluded.first_number, most = excluded.most, network = excluded.network, apt_proxy = excluded.apt_proxy, updated_at = excluded.updated_at`,
		p.Connection, p.Offered, p.Nodes, p.Storage, p.Images, p.Snippets, p.Pool, p.First, p.Most, network, p.Proxy, now()); err != nil {
		return err
	}
	numbers := []int{}
	for _, t := range own {
		numbers = append(numbers, t.VMID)
		if _, err := tx.Exec(ctx, `INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, uuid, shared, state, created_at) SELECT $1, $2, $3, $4, $5, false, $6, $7, 'ready', $8
			WHERE NOT EXISTS (SELECT FROM balancer_templates WHERE connection_id = $2 AND vmid = $4 AND NOT ours AND uuid = $6)`, ids.UUID(), p.Connection, t.Node, t.VMID, t.Name, t.uuid, t.Shared, now()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM balancer_templates WHERE connection_id = $1 AND NOT ours AND NOT vmid = ANY($2)`, p.Connection, numbers); err != nil {
		return err
	}
	_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "balancer", ResourceType: "balancer_platform", ResourceID: p.Connection, ResourceName: name,
		Details: object{"offered": p.Offered, "nodes": p.Nodes, "storage": p.Storage, "images": p.Images, "snippets": p.Snippets, "pool": p.Pool, "firstNumber": p.First, "most": p.Most, "network": p.Network, "aptProxy": p.Proxy, "ownTemplates": numbers}})
	return err
}

// ownTemplates looks at the templates that the provider made and names. Nothing of them is
// ever changed.
func ownTemplates(ctx context.Context, k *api.Kit, conn proxmox.Connection, p platform, numbers []int) (out []template, err error) {
	if len(numbers) == 0 {
		return nil, nil
	}
	no := func(vmid int, text string) error {
		return wrong("ownTemplates", fmt.Sprintf("The template %d cannot be used: %s", vmid, text))
	}
	if len(numbers) > mostTemplate {
		return nil, wrong("ownTemplates", "Name up to 20 templates")
	}
	all, err := proxmox.Get[[]member](ctx, k.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	stores, err := storesOf(ctx, k, conn)
	if err != nil {
		return nil, err
	}
	for _, vmid := range numbers {
		i := slices.IndexFunc(all, func(m member) bool { return m.VMID == vmid })
		if i < 0 || all[i].Type != "qemu" || all[i].Template != 1 {
			return nil, no(vmid, "there is no machine with this number that is a template")
		}
		m := all[i]
		var tenants bool
		if err := k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2)`, conn.ID, m.Pool).Scan(&tenants); err != nil {
			return nil, err
		}
		if tenants {
			return nil, no(vmid, "it belongs to a virtual datacenter, so its tenant could change it")
		}
		config, err := proxmox.Get[object](ctx, k.Proxmox, conn, fmt.Sprintf("/nodes/%s/qemu/%d/config", proxmox.Escape(m.Node), vmid))
		if err != nil {
			return nil, err
		}
		if !agentOn(config) {
			return nil, no(vmid, "its guest agent is not switched on, and there is no other way into the machines")
		}
		if !hasDrive(config) {
			return nil, no(vmid, "it has no drive for cloud-init, which gives each machine its address")
		}
		if marked.Identity(config) == "" {
			return nil, no(vmid, "it has no identifier (smbios1), so nobody could tell it from another machine with its number")
		}
		shared := sharedDisks(config, stores)
		if !shared && !slices.Contains(p.Nodes, m.Node) {
			return nil, no(vmid, "it is on “"+m.Node+"”, which is none of the nodes, and its disk is not on a shared storage")
		}
		out = append(out, template{Node: m.Node, VMID: vmid, Name: m.Name, Shared: shared, uuid: marked.Identity(config)})
	}
	return out, nil
}

// setLimit says how many balancers one virtual datacenter may have.
func setLimit(c *api.Call) error {
	var in struct {
		Most json.RawMessage `json:"most"`
	}
	if err := read(c, &in); err != nil {
		return err
	}
	var most *int
	if in.Most == nil || json.Unmarshal(in.Most, &most) != nil || most != nil && (*most < 0 || *most > mostOfAll) {
		return wrong("most", "Say how many balancers it may have, up to 100, or null for the number of its cluster")
	}
	id, ctx := c.Param("vdc"), c.Context()
	if err := c.Tx(func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `SELECT name FROM vdcs WHERE id = $1 FOR KEY SHARE`, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(http.StatusNotFound, "NOT_FOUND", "There is no such virtual datacenter")
		}
		if err != nil {
			return err
		}
		if most == nil {
			_, err = tx.Exec(ctx, `DELETE FROM balancer_limits WHERE vdc_id = $1`, id)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO balancer_limits (vdc_id, most, updated_at) VALUES ($1, $2, $3) ON CONFLICT (vdc_id) DO UPDATE SET most = excluded.most, updated_at = excluded.updated_at`, id, *most, now())
		}
		if err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "balancer", ResourceType: "balancer_limit", ResourceID: id, ResourceName: name, Details: object{"most": most}})
		return err
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{object{"vdcId": id, "most": most}})
}
