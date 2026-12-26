package databases

import (
	"context"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// view is a database as its tenant reads it. It is filled field by field, and has no
// field for anything of the cluster.
type view struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Platform     string    `json:"platform"`
	State        string    `json:"state"`
	Problem      string    `json:"problem"`
	Version      string    `json:"version"`
	Newer        string    `json:"newer"` // a newer image of the same version
	Size         Size      `json:"size"`  // that was asked for last
	StorageGB    int       `json:"storageGb"`
	Instances    int       `json:"instances"`
	Has          *fits     `json:"has"`
	Serving      *int      `json:"serving"` // null while nobody can look
	Host         string    `json:"host"`
	Port         int       `json:"port"`
	User         string    `json:"user"`
	Database     string    `json:"database"`
	CA           string    `json:"ca"`
	Allowed      letIn     `json:"allowed"`
	DiskPercent  *int      `json:"diskPercent,omitempty"`
	Backups      backedUp  `json:"backups"`
	RestoredFrom *restored `json:"restoredFrom"`
	DeletedAt    *web.Time `json:"deletedAt"` // when its deletion began in the cluster. From then on nobody works with it
	KeptUntil    *web.Time `json:"keptUntil"`
	CreatedAt    web.Time  `json:"createdAt"`
	ReadyAt      *web.Time `json:"readyAt"` // for the first time. Before that there is no password, and mostly nothing to keep
	Work         *workedOn `json:"work"`
}

// fits is what a database has: the last size and number of instances that found room. A
// newer one that found none is given up with the next change.
type fits struct {
	Size      Size `json:"size"`
	Instances int  `json:"instances"`
}

// letIn is who may connect, with what the ids stand for.
type letIn struct {
	Addresses []letAddress `json:"addresses"`
	Networks  []letNetwork `json:"networks"`
	Shared    bool         `json:"shared"`
	Leaving   bool         `json:"leaving"` // what was taken off the list may still get through
}

type letAddress struct {
	ID      string `json:"id"`
	Address string `json:"address"`
}

type letNetwork struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	CIDR string `json:"cidr"`
}

type backedUp struct {
	From    *web.Time `json:"from"`
	Last    *web.Time `json:"last"`
	Problem string    `json:"problem"`
}

type restored struct {
	Database string    `json:"database"`
	Name     string    `json:"name"`
	At       *web.Time `json:"at"`
}

// workedOn is a work with our words only. What the cluster said is for the provider.
type workedOn struct {
	Kind   string     `json:"kind"` // its name in works
	Title  string     `json:"title"`
	Status string     `json:"status"`
	GoesOn bool       `json:"canContinue"`
	Steps  []stepDone `json:"steps"`
}

type stepDone struct {
	Title  string `json:"title"`
	Status string `json:"status"`
}

func at(t *time.Time) *web.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	return &web.Time{Time: *t}
}

// names are what the ids in the choices of databases stand for.
type names struct {
	addresses map[string]netip.Addr
	networks  map[string]letNetwork
	databases map[string]string
}

func namesFor(ctx context.Context, k *api.Kit, vdc string, all []*database) (n names, err error) {
	var ips, nets, from []string
	for _, d := range all {
		ips, nets, from = append(ips, d.Allowed.Addresses...), append(nets, d.Allowed.Networks...), append(from, d.Source)
	}
	if n.addresses, err = addresses(ctx, k.DB, vdc, ips, ""); err != nil {
		return n, err
	}
	n.networks, n.databases = map[string]letNetwork{}, map[string]string{}
	rows, err := k.DB.Query(ctx, `SELECT n.id, coalesce(nullif(n.display_name, ''), n.pve_name), coalesce(s.cidr, '') FROM vdc_vnets n LEFT JOIN vdc_subnets s ON s.vnet_id = n.id WHERE n.vdc_id = $1 AND n.id = ANY($2)`, vdc, nets)
	if err != nil {
		return n, err
	}
	var one letNetwork
	if _, err := pgx.ForEachRow(rows, []any{&one.ID, &one.Name, &one.CIDR}, func() error { n.networks[one.ID] = one; return nil }); err != nil {
		return n, err
	}
	if rows, err = k.DB.Query(ctx, `SELECT id, name FROM databases WHERE vdc_id = $1 AND id = ANY($2)`, vdc, from); err != nil {
		return n, err
	}
	var id, name string
	_, err = pgx.ForEachRow(rows, []any{&id, &name}, func() error { n.databases[id] = name; return nil })
	return n, err
}

// views returns databases of one virtual datacenter as their tenant reads them.
func views(ctx context.Context, k *api.Kit, vdc string, all []*database) ([]view, error) {
	n, err := namesFor(ctx, k, vdc, all)
	if err != nil {
		return nil, err
	}
	out := make([]view, 0, len(all))
	for _, d := range all {
		v, _, err := d.view(ctx, k, n, false)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// view returns a database as its tenant reads it, and its last work with the lines when
// they are asked for.
func (d *database) view(ctx context.Context, k *api.Kit, n names, lines bool) (view, *k8sruns.View, error) {
	w, err := workOf(ctx, k, d, lines)
	if err != nil {
		return view{}, nil, err
	}
	var s *sight
	if d.Kept == nil {
		// A look from before the end of the work would show what was then.
		var since time.Time
		if w != nil && w.Finished != nil {
			since = *w.Finished
		}
		if s, err = look(ctx, k, d.Cluster, since); err != nil {
			return view{}, nil, err
		}
	}
	state, problem, has := d.stateOf(s, w)
	v := view{ID: d.ID, Name: d.Name, Platform: d.Platform, State: state, Problem: problem, Version: versionOf(d.Image), Newer: newer(d.Image), Size: d.Size, StorageGB: d.StorageGB, Instances: d.Instances,
		Host: d.Address, Port: databasePort, User: user, Database: user, CA: d.CA, DeletedAt: at(d.Deleted), KeptUntil: at(d.Kept), CreatedAt: web.Time{Time: d.Created}, ReadyAt: at(d.Ready),
		Allowed: letIn{Addresses: []letAddress{}, Networks: []letNetwork{}, Shared: d.Allowed.Shared, Leaving: !d.Leaving.empty()}}
	for _, id := range d.Allowed.Addresses {
		if a, ok := n.addresses[id]; ok {
			v.Allowed.Addresses = append(v.Allowed.Addresses, letAddress{id, a.String()})
		}
	}
	for _, id := range d.Allowed.Networks {
		if one, ok := n.networks[id]; ok {
			v.Allowed.Networks = append(v.Allowed.Networks, one)
		}
	}
	if d.Source != "" {
		v.RestoredFrom = &restored{d.Source, n.databases[d.Source], at(d.SourceAt)}
	}
	if d.Kept != nil || s.err == nil {
		v.Serving = new(int)
	}
	if d.HasRoom || d.FittedInstances > 0 {
		v.Has = &fits{}
		v.Has.Size, v.Has.Instances = d.has()
	}
	if has != nil {
		v.Serving = &has.serving
		if has.disk >= 0 {
			v.DiskPercent = &has.disk
		}
	}
	v.Backups = d.backedUp(has)
	if w != nil {
		v.Work = &workedOn{Kind: d.Work, Title: w.Title, Status: w.Status, GoesOn: w.CanGoOn, Steps: []stepDone{}}
		for _, s := range w.Steps {
			v.Work.Steps = append(v.Work.Steps, stepDone{s.Title, s.Status})
		}
	}
	return v, w, nil
}

// backedUp says how far one can go back, and what is wrong with the backups.
func (d *database) backedUp(has *seen) backedUp {
	if d.Kept != nil {
		return backedUp{From: at(d.From), Last: at(d.To)}
	}
	if has == nil {
		return backedUp{}
	}
	b := backedUp{From: at(&has.from), Last: at(&has.last)}
	switch {
	case has.failed.After(has.last):
		b.Problem = "The last backup failed"
	case !has.logFails.IsZero():
		b.Problem = "The log does not reach the backups since " + has.logFails.UTC().Format("2 January 2006 15:04") + " UTC. What is written since then cannot be restored"
	case has.last.IsZero():
		b.Problem = "Not protected yet: the first backup is not done"
	}
	return b
}

// offer is a platform as a tenant may use it. It has no name of anything behind it.
type offer struct {
	Platform  string      `json:"platform"`
	Name      string      `json:"name"`
	Ready     bool        `json:"ready"` // one can make databases on it
	Versions  []string    `json:"versions"`
	Sizes     []offerSize `json:"sizes"`
	Instances []int       `json:"instances"`
	Days      int         `json:"days"`
	KeepDays  int         `json:"keepDays"`
	Limits    grant       `json:"limits"`
	Used      grant       `json:"used"`
	Allow     offerLets   `json:"allow"`
	// For one GiB in an hour. It is left out when the tenant or the caller sees no costs, or
	// there is no price, as that of a size.
	StoragePrice *float64 `json:"storagePrice,omitempty"`
	Currency     string   `json:"currency,omitempty"`
}

type offerSize struct {
	Size
	Price *float64 `json:"price,omitempty"` // of one instance in an hour
}

type offerLets struct {
	Addresses bool `json:"addresses"`
	Networks  bool `json:"networks"`
	Shared    bool `json:"shared"`
}

// offers returns what a virtual datacenter may order. paid has the prices that the caller
// reads.
func offers(ctx context.Context, k *api.Kit, vdc string, paid prices) ([]offer, error) {
	rows, err := k.DB.Query(ctx, `SELECT `+platformColumns+`, g.databases, g.vcpus, g.memory_mb, g.storage_gb, EXISTS (SELECT FROM k8s_infra_bricks b WHERE b.cluster_id = p.cluster_id AND b.brick = 'databases' AND b.status = 'installed')
		FROM database_platforms p JOIN database_grants g ON g.platform_id = p.id WHERE g.vdc_id = $1 ORDER BY p.name`, vdc)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (o offer, err error) {
		var p platform
		err = row.Scan(append(p.fields(), &o.Limits.Databases, &o.Limits.VCPUs, &o.Limits.MemoryMB, &o.Limits.StorageGB, &o.Ready)...)
		o.Platform, o.Name, o.Versions, o.Instances, o.Days, o.KeepDays = p.ID, p.Name, p.Versions, p.Instances, p.Days, p.KeepDays
		o.Sizes = make([]offerSize, len(p.Sizes))
		for i, s := range p.Sizes {
			o.Sizes[i].Size = s
		}
		o.Allow = offerLets{p.Lets.Addresses, p.Lets.Networks, len(p.Lets.Shared) > 0}
		return o, err
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Used, err = usedBy(ctx, k.DB, out[i].Platform, vdc); err != nil {
			return nil, err
		}
		out[i].priced(paid)
	}
	return append([]offer{}, out...), nil
}
