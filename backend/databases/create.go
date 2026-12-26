package databases

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

const (
	user           = "app" // and the name of the database inside
	passwordLength = 32

	leastStorage, mostStorage = 5, 16384 // GiB. PostgreSQL needs some for its log alone
	mostLetIn                 = 50       // addresses and networks each
)

// calledForm is what the name of a database looks like. People type it to delete one.
var calledForm = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,38}[a-z0-9])?$`)

// wanted is what a tenant orders.
type wanted struct {
	Platform  string  `json:"platform"`
	Name      string  `json:"name"`
	Version   string  `json:"version"`
	Size      string  `json:"size"`
	StorageGB int     `json:"storageGb"`
	Instances int     `json:"instances"`
	Allowed   allowed `json:"allowed"`
	From      *origin `json:"from"` // the backup that it begins with
}

// check says what is wrong with an order, whatever the platform offers.
func (w *wanted) check() error {
	if !calledForm.MatchString(w.Name) {
		return wrong("name", "A database needs a name of up to 40 small letters, digits and hyphens, with a letter in front")
	}
	if w.StorageGB < leastStorage || w.StorageGB > mostStorage {
		return wrong("storageGb", "A database has 5 to 16384 GiB of storage")
	}
	return w.Allowed.check()
}

// check brings a choice into order.
func (a *allowed) check() error {
	for _, list := range []*[]string{&a.Addresses, &a.Networks} {
		if len(*list) > mostLetIn {
			return wrong("allowed", "Up to 50 addresses and 50 networks")
		}
		*list = append([]string{}, *list...)
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return nil
}

// alone runs f, and keeps others from getting a network or choosing a range meanwhile
// when the choice has ranges. The transaction that stores the choice must begin inside.
func (a allowed) alone(c *api.Call, f func() error) error {
	if len(a.Networks)+len(a.Addresses) == 0 {
		return f()
	}
	return vdcnet.Alone(c.Context(), c.Kit, f)
}

// offered returns a platform that a virtual datacenter may use, and locks it and the
// virtual datacenter, so that both stay as they are until a database is stored. A
// platform that it may not use gets the answer of one that does not exist.
func offered(ctx context.Context, tx pgx.Tx, platform string, v vdc.Place) (*platform, error) {
	p, err := find(ctx, tx, platform, " FOR SHARE OF p")
	if err == errNoPlatform {
		return nil, errNoOffer
	}
	if err != nil {
		return nil, err
	}
	var tenant string
	if err := tx.QueryRow(ctx, `SELECT tenant_id FROM vdcs WHERE id = $1 FOR KEY SHARE`, v.ID).Scan(&tenant); errors.Is(err, pgx.ErrNoRows) || err == nil && tenant != v.Tenant {
		return nil, errNoVDC
	} else if err != nil {
		return nil, err
	}
	var granted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM database_grants WHERE platform_id = $1 AND vdc_id = $2)`, p.ID, v.ID).Scan(&granted); err != nil {
		return nil, err
	}
	if !granted {
		return nil, errNoOffer
	}
	return p, nil
}

// open refuses while the cluster of a platform lacks what databases need.
func (p *platform) open(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM k8s_infra_bricks WHERE cluster_id = $1 AND brick = 'databases' AND status = 'installed')`, p.Cluster).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return refuse(http.StatusConflict, "NOT_READY", "Databases cannot be made here at the moment. Ask the provider", nil)
	}
	return nil
}

func (p *platform) size(name string) (Size, error) {
	i := slices.IndexFunc(p.Sizes, func(s Size) bool { return s.Name == name })
	if i < 0 {
		return Size{}, wrong("size", "There is no such size")
	}
	return p.Sizes[i], nil
}

func (p *platform) counts(instances int) error {
	if !slices.Contains(p.Instances, instances) {
		return wrong("instances", "A database cannot have this number of instances here")
	}
	return nil
}

// make fills the row of a new database with what the platform offers. One that is
// restored has the version of its source, also when that is not offered any more.
func (p *platform) make(w *wanted, d *database) (err error) {
	if w.From == nil && !slices.Contains(p.Versions, w.Version) {
		return wrong("version", "This version is not offered")
	}
	if err := p.counts(w.Instances); err != nil {
		return err
	}
	d.Cluster, d.Class, d.Image, d.Instances, d.StorageGB, d.Allowed = p.Cluster, p.StorageClass, images[w.Version], w.Instances, w.StorageGB, w.Allowed
	d.Size, err = p.size(w.Size)
	return err
}

func createDatabase(c *api.Call, v vdc.Place) (*database, error) {
	var w wanted
	if err := read(c, &w); err != nil {
		return nil, err
	}
	if err := w.check(); err != nil {
		return nil, err
	}
	p, err := find(c.Context(), c.DB, w.Platform, "")
	if err == errNoPlatform {
		return nil, errNoOffer
	}
	if err != nil {
		return nil, err
	}
	work := "create"
	if w.From != nil {
		if err := w.restores(c, v); err != nil {
			return nil, err
		}
		work = "restore"
	}
	d := &database{ID: ids.CUID(), VDC: v.ID, Tenant: v.Tenant, Platform: p.ID, Cluster: p.Cluster, Name: w.Name, Object: "db-" + random(12), Created: time.Now().UTC()}
	if err := w.Allowed.alone(c, func() error {
		return begin(c, d, work, func(tx pgx.Tx) error {
			ctx := c.Context()
			p, err := offered(ctx, tx, d.Platform, v)
			if err != nil {
				return err
			}
			if err := p.open(ctx, tx); err != nil {
				return err
			}
			if w.From != nil {
				if err := w.begins(ctx, tx, d); err != nil {
					return err
				}
			}
			if err := p.make(&w, d); err != nil {
				return err
			}
			from, err := d.Allowed.ranges(ctx, tx, p, d)
			if err != nil {
				return err
			}
			d.Ranges = texts(from)
			if err := reserve(ctx, tx, p.ID, v.ID, need{}, d.needs()); err != nil {
				return err
			}
			return d.insert(ctx, tx, c.Caller.UserID)
		})
	}); err != nil {
		return nil, err
	}
	return showDatabase(c, http.StatusAccepted, inVDC(v.ID), d.ID)
}

// insert stores a new database, and the name of the namespace when it is the first one
// of its virtual datacenter there. The caller has locked the grant.
func (d *database) insert(ctx context.Context, tx pgx.Tx, by string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO database_spaces (platform_id, vdc_id, cluster_id, namespace) VALUES ($1, $2, $3, $4) ON CONFLICT (platform_id, vdc_id) DO NOTHING`, d.Platform, d.VDC, d.Cluster, k8s.DatabaseSpaces+random(10)); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT namespace FROM database_spaces WHERE platform_id = $1 AND vdc_id = $2`, d.Platform, d.VDC).Scan(&d.Namespace); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, object, name, image, size, vcpus, memory_mb, storage_gb, storage_class, instances,
			allowed_addresses, allowed_networks, allowed_shared, ranges, source_id, source_object, source_at, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, nullif($20, ''), nullif($21, ''), $22, nullif($23, ''), $24)`,
		d.ID, d.VDC, d.Tenant, d.Platform, d.Cluster, d.Namespace, d.Object, d.Name, d.Image, d.Size.Name, d.Size.VCPUs, d.Size.MemoryMB, d.StorageGB, d.Class, d.Instances,
		d.Allowed.Addresses, d.Allowed.Networks, d.Allowed.Shared, d.Ranges, d.Source, d.SourceObject, d.SourceAt, by, d.Created)
	var e *pgconn.PgError
	if errors.As(err, &e) && e.ConstraintName == "databases_vdc_id_name_key" {
		return refuse(http.StatusConflict, "NAME_TAKEN", "Another database here has this name", nil)
	}
	return err
}
