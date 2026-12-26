package databases

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// database is a database as our table has it. Its objects in the cluster are always
// made from this, so what was cut off can be done again.
type database struct {
	ID, VDC, Tenant, Platform, Cluster string
	Namespace, Object, UID             string // in the cluster
	Name, Image                        string
	Size                               Size
	StorageGB                          int
	Class                              string
	Instances                          int
	Spread, HasRoom                    bool
	Fitted                             Size // the last size that found room, and the number of instances with it
	FittedInstances                    int
	Address                            string
	Allowed                            allowed
	Leaving                            allowed  // off the list, and maybe not out of the filters yet
	Ranges                             []string // of both, but for the shared addresses: no other tenant gets them
	Source, SourceObject               string   // the database whose backup it began with, and its name in the cluster
	SourceAt                           *time.Time
	Run, Work                          string // the last work on it, and its name in works
	CA, Problem                        string
	Created                            time.Time
	Ready, Deleted, Kept, Purged       *time.Time
	From, To                           *time.Time // one can go back to, once it is kept
	gone                               bool       // the work that takes away its row is over already
}

const databaseColumns = `d.id, d.vdc_id, d.tenant_id, d.platform_id, d.cluster_id, d.namespace, d.object, coalesce(d.uid, ''), d.name, d.image, d.size, d.vcpus, d.memory_mb, d.storage_gb, d.storage_class, d.instances, d.spread, d.has_room, coalesce(d.fits_size, ''), coalesce(d.fits_vcpus, 0), coalesce(d.fits_memory_mb, 0), coalesce(d.fits_instances, 0),
	coalesce(d.address, ''), d.allowed_addresses, d.allowed_networks, d.allowed_shared, d.leaving_addresses, d.leaving_networks, d.leaving_shared, d.ranges, coalesce(d.source_id, ''), coalesce(d.source_object, ''), d.source_at, coalesce(d.run_id, ''), d.work, coalesce(d.ca, ''), d.problem,
	d.created_at, d.ready_at, d.deleted_at, d.kept_until, d.purged_at, d.recover_from, d.recover_to`

func scanDatabase(row pgx.CollectableRow) (*database, error) {
	d := &database{}
	return d, row.Scan(&d.ID, &d.VDC, &d.Tenant, &d.Platform, &d.Cluster, &d.Namespace, &d.Object, &d.UID, &d.Name, &d.Image, &d.Size.Name, &d.Size.VCPUs, &d.Size.MemoryMB, &d.StorageGB, &d.Class, &d.Instances, &d.Spread, &d.HasRoom, &d.Fitted.Name, &d.Fitted.VCPUs, &d.Fitted.MemoryMB, &d.FittedInstances,
		&d.Address, &d.Allowed.Addresses, &d.Allowed.Networks, &d.Allowed.Shared, &d.Leaving.Addresses, &d.Leaving.Networks, &d.Leaving.Shared, &d.Ranges, &d.Source, &d.SourceObject, &d.SourceAt, &d.Run, &d.Work, &d.CA, &d.Problem,
		&d.Created, &d.Ready, &d.Deleted, &d.Kept, &d.Purged, &d.From, &d.To)
}

// errNoDatabase is also the answer for a database of another virtual datacenter.
var errNoDatabase = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such database", nil)

// in is where a request looks for databases: the virtual datacenter or the platform
// that its path names. The column comes from here, and never from a request.
type in struct{ column, id string }

func inVDC(id string) in      { return in{"vdc_id", id} }
func inPlatform(id string) in { return in{"platform_id", id} }

func (w in) all(ctx context.Context, db k8s.Querier) ([]*database, error) {
	rows, err := db.Query(ctx, `SELECT `+databaseColumns+` FROM databases d WHERE d.`+w.column+` = $1 ORDER BY d.name, d.created_at, d.id`, w.id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDatabase)
}

// one returns a database that is there. lock is "" or such as " FOR UPDATE".
func (w in) one(ctx context.Context, db k8s.Querier, id, lock string) (*database, error) {
	rows, err := db.Query(ctx, `SELECT `+databaseColumns+` FROM databases d WHERE d.`+w.column+` = $1 AND d.id = $2`+lock, w.id, id)
	if err != nil {
		return nil, err
	}
	d, err := pgx.CollectExactlyOneRow(rows, scanDatabase)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoDatabase
	}
	return d, err
}

// byID returns a database for the work on it.
func byID(ctx context.Context, db k8s.Querier, id string) (*database, error) {
	return in{"id", id}.one(ctx, db, id, "")
}

// has returns the size and the number of instances that the cluster has: those that found
// room last.
func (d *database) has() (Size, int) {
	if d.HasRoom || d.FittedInstances == 0 {
		return d.Size, d.Instances
	}
	return d.Fitted, d.FittedInstances
}

func (d *database) needs() need { return need{d.Size.VCPUs, d.Size.MemoryMB, d.StorageGB, d.Instances} }

// shape is what the database is in its cluster.
func (d *database) shape(p *platform, from []netip.Prefix, server string) shape {
	return shape{ID: d.ID, Namespace: d.Namespace, Name: d.Object, Image: d.Image, Size: d.Size, StorageGB: d.StorageGB, Class: d.Class, Instances: d.Instances, Spread: d.Spread,
		Pool: p.pool(), Address: d.Address, From: from, Days: p.Days, Server: server, Source: d.SourceObject, SourceAt: d.SourceAt}
}

// random returns n letters and digits that nobody can guess.
func random(n int) string {
	text := ""
	for len(text) < n {
		text += ids.CUID()[1:] // the first letter is always the same
	}
	return text[:n]
}
