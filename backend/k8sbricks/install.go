package k8sbricks

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/k8spolicies"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type csiOptions struct {
	Storages []string `json:"storages"`
	// Default is the storage whose class volumes get that name none.
	Default string `json:"defaultStorage,omitempty"`
	// Make makes it so even when the cluster has a default class.
	Make  bool   `json:"makeDefault,omitempty"`
	Token *token `json:"pastedToken,omitempty"`
}

// token is one that an administrator made by hand.
type token struct {
	ID     string `json:"tokenId"`
	Secret string `json:"secret"`
}

type metallbOptions struct {
	Range   string `json:"range"`
	CIDR    string `json:"cidr"`
	Gateway string `json:"gateway,omitempty"`
}

type kyvernoOptions struct {
	Replicas int      `json:"replicas"`
	Mirror   string   `json:"mirror,omitempty"`
	Excluded []string `json:"excluded"`
}

// guest is the virtual machine behind a node.
type guest struct {
	Node string `json:"node"`
	Host string `json:"pveNode"`
	VMID int    `json:"vmid"`
}

type plan struct {
	Op         string           `json:"op"` // install or uninstall
	Brick      string           `json:"brick"`
	CSI        *csiOptions      `json:"csi,omitempty"` // without the token
	Connection string           `json:"connection,omitempty"`
	Guests     []guest          `json:"guests,omitempty"`
	MetalLB    *metallbOptions  `json:"metallb,omitempty"`
	Kyverno    *kyvernoOptions  `json:"kyverno,omitempty"`
	Databases  *DatabaseOptions `json:"databases,omitempty"`
}

func bad(code string) error { return api.Refuse(http.StatusBadRequest, code) }

func conflict(code string) error { return api.Refuse(http.StatusConflict, code) }

// refuse answers a code with what helps to repair it.
func refuse(status int, code string, more map[string]any) error {
	body := map[string]any{"error": code}
	for k, v := range more {
		body[k] = v
	}
	return &api.Refusal{Status: status, Body: body}
}

var (
	storageForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,99}$`)
	tokenForm   = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9_-]+$`)
)

// addresses is the range that MetalLB is to hand out, "" for a brick without one.
func (p *plan) addresses() string {
	switch {
	case p.MetalLB != nil:
		return p.MetalLB.Range
	case p.Databases != nil:
		return p.Databases.Range
	}
	return ""
}

const mostExcluded = 50

// read reads the options of a brick into a plan. ok is false when they are not as
// they should be.
func (p *plan) read(raw json.RawMessage) (ok bool) {
	if raw = bytes.TrimSpace(raw); len(raw) == 0 || raw[0] != '{' {
		return false
	}
	switch p.Brick {
	case "csi":
		o := &csiOptions{}
		if json.Unmarshal(raw, o) != nil || slices.ContainsFunc(o.Storages, func(s string) bool { return !storageForm.MatchString(s) }) {
			return false
		}
		slices.Sort(o.Storages)
		o.Storages = slices.Compact(o.Storages)
		if t := o.Token; t != nil && (!tokenForm.MatchString(t.ID) || t.Secret == "" || len(t.Secret) > 200) {
			return false
		}
		p.CSI = o
		return o.Default == "" || slices.Contains(o.Storages, o.Default)
	case "metallb":
		o := &metallbOptions{}
		p.MetalLB = o
		return json.Unmarshal(raw, o) == nil && o.Range != "" && len(o.Range) <= 100 && o.CIDR != "" && len(o.CIDR) <= 40 && len(o.Gateway) <= 40
	case "kyverno":
		o := &kyvernoOptions{}
		p.Kyverno = o
		if json.Unmarshal(raw, o) != nil || o.Excluded == nil || len(o.Excluded) > mostExcluded || slices.ContainsFunc(o.Excluded, func(s string) bool { return !k8s.ValidNamespace(s) }) {
			return false
		}
		return (o.Replicas == 1 || o.Replicas == 3) && (o.Mirror == "" || k8spolicies.ValidRegistry(o.Mirror))
	case "databases":
		o := &DatabaseOptions{}
		p.Databases = o
		return json.Unmarshal(raw, o) == nil && o.formed()
	}
	return false
}

// Request is what someone asks to install.
type Request struct {
	Brick   string          `json:"brick"`
	Options json.RawMessage `json:"options"`
	// Guests are the numbers of the machines that the caller confirmed: the ones
	// behind the nodes that are only known by their name.
	Guests []int `json:"guests"`
	// Also is part of the transaction that stores the run. It may be nil.
	Also func(pgx.Tx) error `json:"-"`
}

func install(c *api.Call) error {
	var in Request
	if err := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 1<<20)).Decode(&in); err != nil {
		return bad("invalid_request")
	}
	id, err := Install(c, c.Param("id"), in)
	if err != nil {
		return err
	}
	return k8sruns.Started(c, id)
}

// Install begins to install a brick, or to give it other options, and returns the
// run that does it.
func Install(c *api.Call, cluster string, in Request) (run string, err error) {
	if err := k8s.Can(c, k8s.Manage, cluster); err != nil {
		return "", err
	}
	p := plan{Op: "install", Brick: in.Brick}
	if !p.read(in.Options) {
		return "", bad("invalid_request")
	}
	cl, err := k8s.Load(c, cluster)
	if err != nil {
		return "", err
	}
	// Its addresses and the databases on it are the provider's.
	if p.Databases != nil && cl.Tenant != authz.DefaultTenant {
		return "", api.Refuse(http.StatusForbidden, "provider_only")
	}
	infra, err := c.Infra()
	if err != nil {
		return "", err
	}
	_, vdc := infra.Mask()
	if vdc && p.CSI != nil {
		return "", api.Refuse(http.StatusForbidden, "vdc_tenant")
	}
	// The members of a project read what is in its namespaces, and the token of the
	// driver would be there.
	var taken bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM k8s_project_namespaces WHERE cluster_id = $1 AND namespace = $2)`, cl.ID, addOns[p.Brick].Namespace).Scan(&taken); err != nil {
		return "", err
	}
	if taken {
		return "", conflict("namespace_in_project")
	}
	if text := p.addresses(); text != "" {
		if _, what := parseRange(text); what != "" {
			return "", refuse(http.StatusBadRequest, "invalid_range", map[string]any{"reason": what})
		}
	}
	bricks, err := k8sinfra.Bricks(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return "", err
	}
	d, err := detect(c, cl, bricks)
	if err != nil {
		return "", errUnreachable
	}
	if map[string]k8sinfra.Presence{"csi": d.CSI, "metallb": d.MetalLB, "kyverno": d.Kyverno, "databases": d.Databases}[p.Brick] == "foreign" {
		return "", conflict("present_foreign")
	}
	var secret any
	switch {
	case p.CSI != nil:
		err = checkCSI(c, cl, d, &p, in.Guests)
		if p.CSI.Token != nil {
			secret = p.CSI.Token
			p.CSI.Token = &token{ID: p.CSI.Token.ID}
		}
	case p.MetalLB != nil:
		err = checkMetalLB(c, cl, d, bricks, &p, vdc)
	case p.Databases != nil:
		var wrong []error
		if wrong, err = databaseProblems(c, cl, d, bricks, p.Databases); err == nil && len(wrong) > 0 {
			err = wrong[0]
		}
	default:
		err = checkKyverno(c, cl, d, &p)
	}
	if err != nil {
		return "", err
	}
	return start(c, cl, p, secret, in.Also)
}

func checkCSI(c *api.Call, cl *k8s.Cluster, d *k8sinfra.Detection, p *plan, confirmed []int) error {
	if len(p.CSI.Storages) == 0 {
		return bad("no_storages")
	}
	links, err := linksOf(c, cl, d)
	if err != nil {
		return err
	}
	if len(links) == 0 {
		return conflict("no_nodes")
	}
	var unlinked, connections []string
	var unsure []guest
	for _, l := range links {
		if l.How == "none" || l.Connection == "" || l.Host == "" || l.VMID == 0 || l.Type != "qemu" {
			unlinked = append(unlinked, l.Node)
			continue
		}
		if !slices.Contains(connections, l.Connection) {
			connections = append(connections, l.Connection)
		}
		g := guest{l.Node, l.Host, l.VMID}
		p.Guests = append(p.Guests, g)
		// Whoever writes to the cluster can give a node the name of any guest.
		if l.How != "recorded" && !slices.Contains(confirmed, l.VMID) {
			unsure = append(unsure, g)
		}
	}
	if len(unlinked) > 0 {
		return refuse(http.StatusConflict, "nodes_unlinked", map[string]any{"nodes": unlinked})
	}
	if len(connections) > 1 {
		return conflict("several_connections")
	}
	p.Connection = connections[0]
	if p.CSI.Token == nil && c.Can("connection.manage", authz.Connection(p.Connection)) != nil {
		return api.Refuse(http.StatusForbidden, "connection_manage_required")
	}
	if len(unsure) > 0 {
		return refuse(http.StatusConflict, "guests_unconfirmed", map[string]any{"guests": unsure})
	}
	conn, err := c.PVE(p.Connection)
	if err != nil {
		return err
	}
	offered := map[string]bool{}
	seen := map[string]bool{}
	for _, g := range p.Guests {
		if seen[g.Host] {
			continue
		}
		seen[g.Host] = true
		all, err := proxmox.Get[[]struct{ Storage string }](c.Context(), c.Proxmox, conn, "/nodes/"+url.PathEscape(g.Host)+"/storage?content=images&enabled=1")
		if err != nil {
			return err
		}
		for _, s := range all {
			offered[s.Storage] = true
		}
	}
	if unknown := slices.DeleteFunc(slices.Clone(p.CSI.Storages), func(s string) bool { return offered[s] }); len(unknown) > 0 {
		return refuse(http.StatusBadRequest, "invalid_storage", map[string]any{"storages": unknown})
	}
	// Without its rights on a storage, the driver could not even detach a volume.
	var held []string
	for _, v := range d.Volumes {
		if !slices.Contains(p.CSI.Storages, v.Storage) && !slices.Contains(held, v.Storage) {
			held = append(held, v.Storage)
		}
	}
	if len(held) > 0 {
		return refuse(http.StatusConflict, "storage_in_use", map[string]any{"storages": held})
	}
	return nil
}

func checkMetalLB(c *api.Call, cl *k8s.Cluster, d *k8sinfra.Detection, bricks []k8sinfra.Brick, p *plan, vdc bool) error {
	if d.ServiceLB {
		return conflict("servicelb")
	}
	if d.OtherBalancer != nil {
		return refuse(http.StatusConflict, "other_lb", map[string]any{"lb": *d.OtherBalancer})
	}
	o := p.MetalLB
	span, _ := parseRange(o.Range)
	if o.Gateway == "" { // known from an earlier installation
		for _, b := range bricks {
			var before metallbOptions
			if b.Brick == "metallb" && json.Unmarshal(b.Options, &before) == nil {
				o.Gateway = before.Gateway
			}
		}
	}
	reserved := reservedIn(cl, d, o.Gateway)
	if other, ok := rangeOf(bricks, "databases"); ok && other.meets(span) {
		return errRangeInUse
	}
	if vdc {
		rows, err := c.DB.Query(c.Context(), `SELECT s.cidr, coalesce(s.gateway, '') FROM vdc_subnets s JOIN vdc_vnets n ON n.id = s.vnet_id JOIN vdcs v ON v.id = n.vdc_id WHERE v.tenant_id = $1`, c.Caller.Tenant)
		if err != nil {
			return err
		}
		type subnet struct{ CIDR, Gateway string }
		subnets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[subnet])
		if err != nil {
			return err
		}
		inside := false
		for _, s := range subnets {
			what, _ := span.fits(s.CIDR, nil)
			inside = inside || what == ""
			reserved = append(reserved, s.Gateway)
		}
		if !inside {
			return bad("outside_vdc")
		}
	}
	return span.refused(o.CIDR, reserved)
}

// reservedIn returns the addresses that MetalLB may not hand out in a cluster: those
// of its nodes, of the API server and of the gateway.
func reservedIn(cl *k8s.Cluster, d *k8sinfra.Detection, gateway string) []string {
	out := []string{gateway}
	for _, n := range d.Nodes {
		if n.Address != nil {
			out = append(out, *n.Address)
		}
	}
	if u, err := url.Parse(cl.Server); err == nil {
		out = append(out, u.Hostname())
	}
	return out
}

var errRangeInUse = refuse(http.StatusBadRequest, "range_conflict", map[string]any{"reason": "in_use"})

// refused says why a range cannot be used in a network.
func (s Span) refused(cidr string, reserved []string) error {
	what, address := s.fits(cidr, reserved)
	if what == "" {
		return nil
	}
	more := map[string]any{"reason": what}
	if address != "" {
		more["address"] = address
	}
	return refuse(http.StatusBadRequest, "range_conflict", more)
}

func checkKyverno(c *api.Call, cl *k8s.Cluster, d *k8sinfra.Detection, p *plan) error {
	if d.Gatekeeper { // two programs would judge the same requests
		return conflict("gatekeeper")
	}
	s, err := k8spolicies.Load(c.Context(), c.DB, &cl.Row)
	if err == nil && s.FailClosed && p.Kyverno.Replicas < 3 {
		return conflict("fail_closed_needs_replicas")
	}
	return err
}

// uninstall begins to take a brick away.
func uninstall(c *api.Call) error {
	name := c.R.URL.Query().Get("brick")
	if addOns[name] == nil {
		return bad("invalid_request")
	}
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	bricks, err := k8sinfra.Bricks(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(bricks, func(b k8sinfra.Brick) bool { return b.Brick == name }) {
		return api.Refuse(http.StatusNotFound, "not_installed")
	}
	if name == "csi" {
		d, err := detect(c, cl, bricks)
		if err != nil {
			return errUnreachable // its volumes are not known
		}
		if len(d.Volumes) > 0 {
			return refuse(http.StatusConflict, "volumes_exist", map[string]any{"volumes": d.Volumes})
		}
	}
	if name == "metallb" && slices.ContainsFunc(bricks, func(b k8sinfra.Brick) bool { return b.Brick == "databases" }) {
		return conflict("needed_by_databases")
	}
	if name == "databases" {
		if err := notNeeded(c, cl); err != nil {
			return err
		}
	}
	id, err := start(c, cl, plan{Op: "uninstall", Brick: name}, nil, nil)
	if err != nil {
		return err
	}
	return k8sruns.Started(c, id)
}

var steps = map[string][]k8sruns.Step{
	"install csi":     {{Key: "identity", Title: "Give the driver a user in Proxmox"}, {Key: "labels", Title: "Tell the nodes where they run"}, {Key: "chart", Title: "Install the driver"}, {Key: "wait", Title: "Wait until it runs"}, {Key: "finish", Title: "Set the default storage class"}},
	"install metallb": {{Key: "chart", Title: "Install MetalLB"}, {Key: "wait", Title: "Wait until it runs"}, {Key: "pool", Title: "Give it the addresses"}},
	"install kyverno": {{Key: "chart", Title: "Install Kyverno"}, {Key: "wait", Title: "Wait until it runs"}, {Key: "policies", Title: "Write the policies"}},
	"install databases": {{Key: "certificates", Title: "Make the certificates of the backup plugin"}, {Key: "chart", Title: "Install the operator"}, {Key: "wait", Title: "Wait until it runs"},
		{Key: "plugin", Title: "Install the backup plugin"}, {Key: "plugged", Title: "Wait until the plugin runs"}, {Key: "addresses", Title: "Give MetalLB the addresses"}},
	"uninstall csi":       {{Key: "remove", Title: "Uninstall the driver"}, {Key: "forget", Title: "Remove its user from Proxmox"}},
	"uninstall metallb":   {{Key: "remove", Title: "Uninstall MetalLB"}},
	"uninstall kyverno":   {{Key: "unrule", Title: "Take away the policies of ProxCenter"}, {Key: "remove", Title: "Uninstall Kyverno"}, {Key: "sweep", Title: "Take away what it leaves behind"}},
	"uninstall databases": {{Key: "unplug", Title: "Uninstall the backup plugin"}, {Key: "remove", Title: "Uninstall the operator"}, {Key: "clear", Title: "Take away its addresses and certificates"}},
}

func start(c *api.Call, cl *k8s.Cluster, p plan, secret any, also func(pgx.Tx) error) (string, error) {
	var options any
	switch {
	case p.CSI != nil:
		options = csiOptions{Storages: p.CSI.Storages, Default: p.CSI.Default, Make: p.CSI.Make}
	case p.MetalLB != nil:
		options = p.MetalLB
	case p.Kyverno != nil:
		options = p.Kyverno
	case p.Databases != nil:
		options = p.Databases
	}
	id, a := ids.UUID(), addOns[p.Brick]
	title := "Install " + a.title
	if p.Op == "uninstall" {
		title = "Uninstall " + a.title
	}
	_, err := k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: id, Kind: "addon", Title: title, Target: cl.Name, Lock: "addon:" + cl.ID + "/" + p.Brick, Cluster: cl.ID, Plan: p, Secret: secret, Steps: steps[p.Op+" "+p.Brick]},
		func(tx pgx.Tx) error {
			if also != nil {
				if err := also(tx); err != nil {
					return err
				}
			}
			if p.Op == "uninstall" {
				_, err := tx.Exec(c.Context(), `UPDATE k8s_infra_bricks SET status = 'uninstalling', operation_id = $3, run_id = $3, error = NULL, updated_by = $4, updated_at = $5 WHERE cluster_id = $1 AND brick = $2`,
					cl.ID, p.Brick, id, k8s.By(c), time.Now().UTC())
				return err
			}
			_, err := tx.Exec(c.Context(), `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, run_id, operation_id, brick, status, options, updated_by, updated_at) VALUES ($1, $2, $3, $4, $4, $5, 'installing', $6, $7, $8)
				ON CONFLICT (cluster_id, brick) DO UPDATE SET status = 'installing', options = excluded.options, run_id = excluded.run_id, operation_id = excluded.operation_id, error = NULL, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
				ids.CUID(), cl.Tenant, cl.ID, id, p.Brick, options, k8s.By(c), time.Now().UTC())
			return err
		})
	if err != nil {
		return "", err
	}
	return id, k8s.Record(c, audit.Entry{Action: p.Op, ResourceType: "kubernetesInfraBrick", ResourceID: cl.ID, ResourceName: cl.Name, Details: map[string]any{"brick": p.Brick, "options": options, "run": id}})
}

// ended notes in the row of the brick how its run went.
func ended(r *k8sruns.Run, status string) {
	var p plan
	err := r.Plan(&p)
	if err == nil {
		switch {
		case status == k8sruns.Done && p.Op == "uninstall":
			_, err = r.DB.Exec(r.Late(), `DELETE FROM k8s_infra_bricks WHERE run_id = $1`, r.ID)
		case status == k8sruns.Done:
			_, err = r.DB.Exec(r.Late(), `UPDATE k8s_infra_bricks SET status = 'installed', version = $2, error = NULL, updated_at = now() WHERE run_id = $1`, r.ID, addOns[p.Brick].version)
		default:
			_, err = r.DB.Exec(r.Late(), `UPDATE k8s_infra_bricks SET status = 'failed', error = (SELECT error FROM k8s_runs WHERE id = $1), updated_at = now() WHERE run_id = $1`, r.ID)
		}
	}
	if err != nil {
		r.Log.Error("cannot store how the run of an add-on ended", "run", r.ID, "error", err)
	}
}

func may(c *api.Call, v *k8sruns.View, _ bool) error {
	if v.Cluster == nil {
		return k8s.Denied(k8s.Manage)
	}
	return k8s.Can(c, k8s.Manage, *v.Cluster)
}
