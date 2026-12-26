package databases

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// Size is what one instance of a database has.
type Size struct {
	Name     string `json:"name"`
	VCPUs    int    `json:"vcpus"`
	MemoryMB int    `json:"memoryMb"`
}

// lets says what a tenant may choose to let in, because the network of the provider
// brings the address of the machine to the database.
type lets struct {
	Addresses bool     `json:"addresses"` // public addresses of the virtual datacenter
	Networks  bool     `json:"networks"`  // its networks
	Shared    []string `json:"shared"`    // the addresses that many machines are translated to
}

// platform is a cluster that serves databases, as the provider sets it.
type platform struct {
	ID           string                    `json:"id"`
	Cluster      string                    `json:"cluster"`
	Name         string                    `json:"name"`
	StorageClass string                    `json:"storageClass"`
	Addresses    k8sbricks.DatabaseOptions `json:"addresses"`
	Target       string                    `json:"target"`
	Versions     []string                  `json:"versions"`
	Instances    []int                     `json:"instances"`
	Sizes        []Size                    `json:"sizes"`
	Days         int                       `json:"days"`
	KeepDays     int                       `json:"keepDays"`
	Lets         lets                      `json:"allow"`
}

const (
	mostSizes, mostShared   = 20, 64
	usualDays, usualKept    = 7, 14
	mostDays, mostKept      = 90, 365
	leastMemory, mostMemory = 512, 1 << 20
	mostVCPUs               = 128
)

var (
	nameForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$`)
	sizeForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
)

// check brings what the provider typed into order, or says what is wrong with it.
func (p *platform) check() error {
	p.Name = strings.TrimSpace(p.Name)
	p.Days, p.KeepDays = cmp.Or(p.Days, usualDays), cmp.Or(p.KeepDays, usualKept)
	slices.Sort(p.Versions)
	slices.Sort(p.Instances)
	p.Versions, p.Instances = slices.Compact(p.Versions), slices.Compact(p.Instances)
	names := map[string]bool{}
	for _, s := range p.Sizes {
		if !sizeForm.MatchString(s.Name) || names[s.Name] || s.VCPUs < 1 || s.VCPUs > mostVCPUs || s.MemoryMB < leastMemory || s.MemoryMB > mostMemory {
			return wrong("sizes", "A size needs a name of its own in small letters, 1 to 128 processors and at least 512 MiB")
		}
		names[s.Name] = true
	}
	shared := []string{}
	for _, text := range p.Lets.Shared {
		a, err := netip.ParseAddr(strings.TrimSpace(text))
		if err != nil || !a.Is4() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return wrong("allow", text+" is no IPv4 address of a machine")
		}
		shared = append(shared, a.String())
	}
	slices.Sort(shared)
	p.Lets.Shared = slices.Compact(shared)
	for _, rule := range []struct {
		ok          bool
		field, text string
	}{
		{nameForm.MatchString(p.Name), "name", "A platform needs a name of up to 63 letters, digits, spaces, dots, lines and underscores"},
		{p.Cluster != "", "cluster", "Name a cluster"},
		{k8s.ValidObject(p.StorageClass), "storageClass", "Name a storage class of the cluster"},
		{p.Target != "", "target", "Name a bucket"},
		{len(p.Versions) > 0 && !slices.ContainsFunc(p.Versions, func(v string) bool { return images[v] == "" }), "versions", "Offer some of the versions " + strings.Join(versions(), ", ")},
		{len(p.Instances) > 0 && !slices.ContainsFunc(p.Instances, func(n int) bool { return n != 1 && n != 3 }), "instances", "Offer one instance, three, or both"},
		{len(p.Sizes) > 0 && len(p.Sizes) <= mostSizes, "sizes", "Offer 1 to 20 sizes"},
		{len(p.Lets.Shared) <= mostShared, "allow", "Up to 64 shared addresses"},
		{p.Days >= 1 && p.Days <= mostDays, "days", "One can go back 1 to 90 days"},
		{p.KeepDays >= 1 && p.KeepDays <= mostKept, "keepDays", "Backups of a deleted database stay 1 to 365 days"},
	} {
		if !rule.ok {
			return wrong(rule.field, rule.text)
		}
	}
	return nil
}

func readPlatform(c *api.Call) (*platform, error) {
	p := &platform{}
	if err := c.DecodeStrict(p); err != nil {
		return nil, err
	}
	return p, p.check()
}

const platformColumns = `p.id, p.cluster_id, p.name, p.storage_class, p.pool, p.target_id, p.versions, p.instances, p.days, p.keep_days, p.lets_addresses, p.lets_networks, p.nat_addresses,
	coalesce((SELECT json_agg(json_build_object('name', s.name, 'vcpus', s.vcpus, 'memoryMb', s.memory_mb) ORDER BY s.vcpus, s.memory_mb, s.name) FROM database_sizes s WHERE s.platform_id = p.id), '[]')`

func (p *platform) fields() []any {
	return []any{&p.ID, &p.Cluster, &p.Name, &p.StorageClass, &p.Addresses.Pool, &p.Target, &p.Versions, &p.Instances, &p.Days, &p.KeepDays, &p.Lets.Addresses, &p.Lets.Networks, &p.Lets.Shared, &p.Sizes}
}

// pool is the pool of MetalLB from which databases get their addresses.
func (p *platform) pool() string { return cmp.Or(p.Addresses.Pool, k8sbricks.DatabasePool) }

var errNoPlatform = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such platform", nil)

// find returns a platform. lock is "" or " FOR UPDATE OF p".
func find(ctx context.Context, db k8s.Querier, id, lock string) (*platform, error) {
	p := &platform{}
	err := db.QueryRow(ctx, `SELECT `+platformColumns+` FROM database_platforms p WHERE p.id = $1`+lock, id).Scan(p.fields()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoPlatform
	}
	return p, err
}

// store writes a platform with its sizes. The caller has locked its cluster.
func (p *platform) store(ctx context.Context, tx pgx.Tx, by string) error {
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `INSERT INTO database_platforms (id, cluster_id, name, storage_class, pool, target_id, versions, instances, days, keep_days, lets_addresses, lets_networks, nat_addresses, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, nullif($14, ''), $15, $15)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, storage_class = excluded.storage_class, pool = excluded.pool, target_id = excluded.target_id, versions = excluded.versions, instances = excluded.instances, days = excluded.days,
			keep_days = excluded.keep_days, lets_addresses = excluded.lets_addresses, lets_networks = excluded.lets_networks, nat_addresses = excluded.nat_addresses, updated_at = excluded.updated_at`,
		p.ID, p.Cluster, p.Name, p.StorageClass, p.Addresses.Pool, p.Target, p.Versions, p.Instances, p.Days, p.KeepDays, p.Lets.Addresses, p.Lets.Networks, p.Lets.Shared, by, now); err != nil {
		return taken(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM database_sizes WHERE platform_id = $1`, p.ID); err != nil {
		return err
	}
	for _, s := range p.Sizes {
		if _, err := tx.Exec(ctx, `INSERT INTO database_sizes (platform_id, name, vcpus, memory_mb) VALUES ($1, $2, $3, $4)`, p.ID, s.Name, s.VCPUs, s.MemoryMB); err != nil {
			return err
		}
	}
	return nil
}

func taken(err error) error {
	var e *pgconn.PgError
	if !errors.As(err, &e) || e.Code != "23505" {
		return err
	}
	if e.ConstraintName == "database_platforms_cluster_id_key" {
		return refuse(http.StatusConflict, "CLUSTER_TAKEN", "This cluster is a platform already", nil)
	}
	return refuse(http.StatusConflict, "NAME_TAKEN", "Another platform has this name", nil)
}

// alone locks the cluster of a platform and makes sure that nobody else is in it. A
// project that is being made waits for this, or this for it.
func (p *platform) alone(ctx context.Context, tx pgx.Tx) error {
	tag, err := tx.Exec(ctx, `SELECT FROM kubernetes_clusters WHERE id = $1 AND tenant_id = $2 FOR UPDATE`, p.Cluster, authz.DefaultTenant)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return k8s.ErrNoCluster
	}
	// Only a statement of its own sees what was stored while the first one waited.
	var projects []string
	if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT name FROM k8s_projects WHERE cluster_id = $1 ORDER BY name)`, p.Cluster).Scan(&projects); err != nil {
		return err
	}
	if len(projects) > 0 {
		return refuse(http.StatusConflict, "HAS_PROJECTS", hasProjects(projects), nil)
	}
	return nil
}

func hasProjects(names []string) string {
	return "The cluster has projects: " + strings.Join(names, ", ") + ". Their pods would stand beside the databases."
}

// install begins to put what databases need into the cluster, and stores what belongs
// to it in the same transaction. When all of it is there, it only stores.
func (p *platform) install(c *api.Call, store func(pgx.Tx) error) error {
	options, err := json.Marshal(p.Addresses)
	if err != nil {
		return err
	}
	var there bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM k8s_infra_bricks WHERE cluster_id = $1 AND brick = 'databases' AND status = 'installed' AND version = $2 AND options = $3::jsonb)`,
		p.Cluster, k8sbricks.Versions()["databases"], options).Scan(&there); err != nil {
		return err
	}
	if there {
		return c.Tx(store)
	}
	_, err = k8sbricks.Install(c, p.Cluster, k8sbricks.Request{Brick: "databases", Options: options, Also: store})
	return err
}

func createPlatform(c *api.Call) error {
	p, err := readPlatform(c)
	if err != nil {
		return err
	}
	p.ID = ids.CUID()
	if err := p.fit(c); err != nil {
		return err
	}
	if err := p.install(c, func(tx pgx.Tx) error {
		if err := p.alone(c.Context(), tx); err != nil {
			return err
		}
		return p.store(c.Context(), tx, c.Caller.UserID)
	}); err != nil {
		return err
	}
	return answer(c, http.StatusAccepted, p.ID)
}

// fit refuses a platform with everything that is wrong with it.
func (p *platform) fit(c *api.Call) error {
	report, err := p.look(c)
	if err != nil {
		return err
	}
	if len(report.Problems) > 0 {
		return refuse(http.StatusConflict, "NOT_FIT", "This cluster cannot serve databases like this: "+report.Problems[0].Text, map[string]any{"check": report})
	}
	return nil
}

func checkPlatform(c *api.Call) error {
	p, err := readPlatform(c)
	if err != nil {
		return err
	}
	report, err := p.look(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{report})
}

func changePlatform(c *api.Call) error {
	p, err := readPlatform(c)
	if err != nil {
		return err
	}
	was, err := find(c.Context(), c.DB, c.Param("id"), "")
	if err != nil {
		return err
	}
	if p.ID = was.ID; p.Cluster != was.Cluster {
		return wrong("cluster", "A platform stays on its cluster. Make another one")
	}
	if err := p.fit(c); err != nil {
		return err
	}
	// No tenant chooses a network in between.
	if err := vdcnet.Alone(c.Context(), c.Kit, func() error {
		return p.install(c, func(tx pgx.Tx) error {
			was, err := find(c.Context(), tx, p.ID, " FOR UPDATE OF p")
			if err != nil {
				return err
			}
			if err := p.follows(c.Context(), tx, was); err != nil {
				return err
			}
			return p.store(c.Context(), tx, "")
		})
	}); err != nil {
		return err
	}
	return answer(c, http.StatusAccepted, p.ID)
}

// follows refuses a change that the databases which are there would not get.
func (p *platform) follows(ctx context.Context, tx pgx.Tx, was *platform) error {
	var there, addresses, networks, shared []string
	if err := tx.QueryRow(ctx, `SELECT array_agg(name ORDER BY name), array_agg(name ORDER BY name) FILTER (WHERE kept_until IS NULL AND allowed_addresses <> '{}'),
			array_agg(name ORDER BY name) FILTER (WHERE kept_until IS NULL AND allowed_networks <> '{}'), array_agg(name ORDER BY name) FILTER (WHERE kept_until IS NULL AND (allowed_shared OR leaving_shared))
		FROM databases WHERE platform_id = $1`, p.ID).Scan(&there, &addresses, &networks, &shared); err != nil {
		return err
	}
	for _, rule := range []struct {
		changed bool
		by      []string
		text    string
	}{
		{p.Target != was.Target, there, "The backups of databases are in the bucket of this platform"},
		{p.Addresses.Pool != was.Addresses.Pool, there, "Databases have addresses from the pool of this platform"},
		{was.Lets.Addresses && !p.Lets.Addresses, addresses, "Databases let in public addresses"},
		{was.Lets.Networks && !p.Lets.Networks, networks, "Databases let in networks"},
		{!slices.Equal(was.Lets.Shared, p.Lets.Shared), shared, "Databases let in the shared addresses as they are"},
	} {
		if rule.changed && len(rule.by) > 0 {
			return refuse(http.StatusConflict, "IN_USE", rule.text+": "+strings.Join(rule.by, ", "), map[string]any{"databases": rule.by})
		}
	}
	return p.apart(ctx, tx)
}

// apart makes sure that no shared address is inside a network that a database lets in:
// everybody behind it would get through.
func (p *platform) apart(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT unnest(allowed_networks || leaving_networks) FROM databases WHERE platform_id = $1 AND kept_until IS NULL`, p.ID)
	if err != nil {
		return err
	}
	let, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	all, err := subnets(ctx, tx, "")
	if err != nil {
		return err
	}
	for _, s := range all {
		if !slices.Contains(let, s.Network) {
			continue
		}
		for _, text := range p.Lets.Shared {
			if a, err := netip.ParseAddr(text); err == nil && s.CIDR.Contains(a) {
				return refuse(http.StatusConflict, "SHARED_IN_NETWORK", text+" is in a network that a database lets in, so everybody behind it would get through", nil)
			}
		}
	}
	return nil
}

func removePlatform(c *api.Call) error {
	var spaces []space
	var p *platform
	if err := c.Tx(func(tx pgx.Tx) (err error) {
		if p, err = find(c.Context(), tx, c.Param("id"), " FOR UPDATE OF p"); err != nil {
			return err
		}
		// Whoever makes a database locks its grant, so none is made in between.
		if _, err := tx.Exec(c.Context(), `SELECT FROM database_grants WHERE platform_id = $1 FOR UPDATE`, p.ID); err != nil {
			return err
		}
		if err := unused(c.Context(), tx, p.ID, ""); err != nil {
			return err
		}
		if spaces, err = takeSpaces(c.Context(), tx, p.ID, ""); err != nil {
			return err
		}
		_, err = tx.Exec(c.Context(), `DELETE FROM database_platforms WHERE id = $1`, p.ID)
		return err
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]any{"left": sweep(c, spaces)}})
}

// shown is a platform as the provider reads it.
type shown struct {
	platform
	ClusterName string          `json:"clusterName"`
	TargetName  string          `json:"targetName"`
	AddOn       json.RawMessage `json:"addOn"` // what databases need in the cluster, or null
	Databases   int             `json:"databases"`
	Kept        int             `json:"kept"`
	Grants      json.RawMessage `json:"grants"`
	Check       *report         `json:"check,omitempty"`
}

func platforms(ctx context.Context, db k8s.Querier, id string) ([]shown, error) {
	rows, err := db.Query(ctx, `SELECT `+platformColumns+`, k.name, t.name,
		(SELECT json_build_object('status', b.status, 'version', b.version, 'problem', coalesce(b.error, ''), 'run', b.run_id) FROM k8s_infra_bricks b WHERE b.cluster_id = p.cluster_id AND b.brick = 'databases'),
		(SELECT b.options FROM k8s_infra_bricks b WHERE b.cluster_id = p.cluster_id AND b.brick = 'databases'),
		(SELECT count(*) FROM databases d WHERE d.platform_id = p.id AND d.kept_until IS NULL), (SELECT count(*) FROM databases d WHERE d.platform_id = p.id AND d.kept_until IS NOT NULL),
		coalesce((SELECT json_agg(json_build_object('vdcId', g.vdc_id, 'vdcName', v.name, 'tenantId', v.tenant_id, 'tenantName', n.name, 'databases', g.databases, 'vcpus', g.vcpus, 'memoryMb', g.memory_mb, 'storageGb', g.storage_gb,
				'used', (SELECT json_build_object('databases', count(*), 'vcpus', coalesce(sum(d.vcpus * d.instances), 0), 'memoryMb', coalesce(sum(d.memory_mb * d.instances), 0), 'storageGb', coalesce(sum(d.storage_gb * d.instances), 0))
					FROM databases d WHERE d.platform_id = p.id AND d.vdc_id = g.vdc_id AND d.kept_until IS NULL)) ORDER BY n.name, v.name, v.id)
			FROM database_grants g JOIN vdcs v ON v.id = g.vdc_id JOIN tenants n ON n.id = v.tenant_id WHERE g.platform_id = p.id), '[]')
		FROM database_platforms p JOIN kubernetes_clusters k ON k.id = p.cluster_id JOIN backup_targets t ON t.id = p.target_id WHERE $1 IN ('', p.id) ORDER BY p.name`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (s shown, err error) {
		var options json.RawMessage
		if err := row.Scan(append(s.fields(), &s.ClusterName, &s.TargetName, &s.AddOn, &options, &s.Databases, &s.Kept, &s.Grants)...); err != nil {
			return s, err
		}
		if len(options) > 0 {
			err = json.Unmarshal(options, &s.Addresses)
		}
		return s, err
	})
}

func listPlatforms(c *api.Call) error {
	all, err := platforms(c.Context(), c.DB, "")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{append([]shown{}, all...)})
}

func one(c *api.Call, id string) (shown, error) {
	all, err := platforms(c.Context(), c.DB, id)
	if err == nil && len(all) == 0 {
		err = errNoPlatform
	}
	if err != nil {
		return shown{}, err
	}
	return all[0], nil
}

func answer(c *api.Call, status int, id string) error {
	p, err := one(c, id)
	if err != nil {
		return err
	}
	return c.JSON(status, data{p})
}

// showPlatform shows a platform with what is wrong with it now.
func showPlatform(c *api.Call) error {
	p, err := one(c, c.Param("id"))
	if err != nil {
		return err
	}
	found, err := p.look(c)
	if err != nil {
		return err
	}
	p.Check = &found
	return c.JSON(http.StatusOK, data{p})
}
