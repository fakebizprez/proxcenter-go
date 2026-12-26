package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// DatabasePlatform is a Kubernetes cluster of the provider that serves PostgreSQL
// databases to virtual datacenters, see docs/databases.md.
type DatabasePlatform struct {
	ID        string            `json:"id,omitempty"`
	Name      string            `json:"name"`
	Cluster   string            `json:"cluster"`
	Storage   string            `json:"storageClass"`
	Addresses DatabaseAddresses `json:"addresses"`
	Target    string            `json:"target"`    // the bucket for backups
	Versions  []string          `json:"versions"`  // of PostgreSQL that are offered
	Instances []int             `json:"instances"` // 1, 3 or both
	Sizes     []DatabaseSize    `json:"sizes"`
	Days      int               `json:"days"`     // one can go back so far
	KeepDays  int               `json:"keepDays"` // backups of a deleted database stay
	Allow     struct {
		Addresses bool     `json:"addresses"` // tenants may let in public addresses
		Networks  bool     `json:"networks"`  // and networks of their datacenter
		Shared    []string `json:"shared"`    // and all machines behind these
	} `json:"allow"`

	// What the server adds.
	ClusterName string `json:"clusterName,omitempty"`
	TargetName  string `json:"targetName,omitempty"`
	AddOn       *struct {
		Status  string `json:"status"` // of what databases need in the cluster
		Problem string `json:"problem"`
		Run     string `json:"run"`
	} `json:"addOn,omitempty"`
	Databases int             `json:"databases,omitempty"`
	Kept      int             `json:"kept,omitempty"` // deleted ones whose backups stay
	Grants    []DatabaseGrant `json:"grants,omitempty"`
	Check     *DatabaseCheck  `json:"check,omitempty"` // only when one platform is read
}

// DatabaseAddresses are those that databases get: a range of our MetalLB, or a pool of
// one that somebody else installed.
type DatabaseAddresses struct {
	Range   string `json:"range,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Pool    string `json:"pool,omitempty"`
}

// DatabaseSize is what one instance of a database has.
type DatabaseSize struct {
	Name     string `json:"name"`
	VCPUs    int    `json:"vcpus"`
	MemoryMB int    `json:"memoryMb"`
}

// DatabaseRoom is how much a datacenter may have, or has.
type DatabaseRoom struct {
	Databases int `json:"databases"`
	VCPUs     int `json:"vcpus"`
	MemoryMB  int `json:"memoryMb"`
	StorageGB int `json:"storageGb"`
}

// DatabaseGrant lets a datacenter have databases on a platform.
type DatabaseGrant struct {
	VDC        string `json:"vdcId"`
	VDCName    string `json:"vdcName"`
	TenantName string `json:"tenantName"`
	DatabaseRoom
	Used DatabaseRoom `json:"used"`
}

// DatabaseCheck is what keeps a cluster from serving databases, and what the provider
// should know.
type DatabaseCheck struct {
	Problems []DatabaseFinding `json:"problems"`
	Warnings []DatabaseFinding `json:"warnings"`
	Nodes    int               `json:"nodes"`  // that take pods
	Hosts    int               `json:"hosts"`  // nodes of Proxmox under them, or 0
	Spread   bool              `json:"spread"` // the instances of a database stand on different ones
}

// DatabaseFinding is one of these.
type DatabaseFinding struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// Unfit refuses a platform with everything that is wrong with it.
type Unfit struct{ DatabaseCheck }

func (*Unfit) Error() string { return "This cluster cannot serve databases like this." }

const databasePlatforms = "/api/v1/admin/database-platforms"

func (p DatabasePlatform) path() string { return databasePlatforms + "/" + url.PathEscape(p.ID) }

// DatabasePlatforms lists them.
func (c *Client) DatabasePlatforms(ctx context.Context) ([]DatabasePlatform, error) {
	return read[[]DatabasePlatform](ctx, c, databasePlatforms)
}

// DatabasePlatform reads one with what is wrong with it now.
func (c *Client) DatabasePlatform(ctx context.Context, id string) (DatabasePlatform, error) {
	return read[DatabasePlatform](ctx, c, DatabasePlatform{ID: id}.path())
}

// asked is what the server takes of a platform.
func (p DatabasePlatform) asked() DatabasePlatform {
	return DatabasePlatform{Name: p.Name, Cluster: p.Cluster, Storage: p.Storage, Addresses: p.Addresses, Target: p.Target, Versions: p.Versions, Instances: p.Instances, Sizes: p.Sizes, Days: p.Days, KeepDays: p.KeepDays, Allow: p.Allow}
}

// CheckDatabasePlatform says what would be wrong with a new platform, and changes
// nothing.
func (c *Client) CheckDatabasePlatform(ctx context.Context, p DatabasePlatform) (DatabaseCheck, error) {
	a, err := Send[data[DatabaseCheck]](ctx, c, http.MethodPost, databasePlatforms+"/check", p.asked())
	return a.Data, err
}

// SaveDatabasePlatform makes a platform, or changes the one with its id. The server
// then puts into the cluster what databases need, as a run. When the cluster does not
// fit, the error is an *Unfit. o is for a new one.
func (c *Client) SaveDatabasePlatform(ctx context.Context, o *Once, p DatabasePlatform) (saved DatabasePlatform, err error) {
	var a data[DatabasePlatform]
	if p.ID == "" {
		a, err = SendOnce[data[DatabasePlatform]](ctx, c, o, "the platform “"+p.Name+"”", databasePlatforms, p.asked())
	} else {
		a, err = Send[data[DatabasePlatform]](ctx, c, http.MethodPut, p.path(), p.asked())
	}
	var no *Error
	if errors.As(err, &no) && no.Code == "NOT_FIT" {
		var said struct{ Check DatabaseCheck }
		if json.Unmarshal(no.Body, &said) == nil && len(said.Check.Problems) > 0 {
			err = &Unfit{said.Check}
		}
	}
	return a.Data, err
}

// DeleteDatabasePlatform makes a cluster no platform any more. What was installed
// stays in it. left names what could not be taken away. The server refuses while it
// has databases or their backups.
func (c *Client) DeleteDatabasePlatform(ctx context.Context, p DatabasePlatform) (left []string, err error) {
	return c.sweeps(ctx, p.path())
}

func (c *Client) sweeps(ctx context.Context, path string) (left []string, err error) {
	a, err := Send[data[struct {
		Left []string `json:"left"`
	}]](ctx, c, http.MethodDelete, path, nil)
	return a.Data.Left, err
}

func (p DatabasePlatform) grant(vdc string) string {
	return p.path() + "/grants/" + url.PathEscape(vdc)
}

// GrantDatabases lets a datacenter have databases on a platform, up to some room.
func (c *Client) GrantDatabases(ctx context.Context, p DatabasePlatform, vdc string, most DatabaseRoom) error {
	return c.tell(ctx, http.MethodPut, p.grant(vdc), most)
}

// RevokeDatabases takes that away again. The server refuses while it has some there.
func (c *Client) RevokeDatabases(ctx context.Context, p DatabasePlatform, vdc string) (left []string, err error) {
	return c.sweeps(ctx, p.grant(vdc))
}

// The states of a database that matter for what one can do with it.
const (
	DatabaseKept    = "kept" // deleted, and its backups are there
	DatabaseLost    = "lost" // its object in the cluster is gone, or another one
	DatabaseUnknown = "unknown"
)

// TenantDatabase is a database of a tenant in the list of a platform.
type TenantDatabase struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Owner struct {
		VDC        string `json:"vdcId"`
		VDCName    string `json:"vdcName"`
		TenantName string `json:"tenantName"`
	} `json:"owner"`
	State   string `json:"state"`
	Problem string `json:"problem"`
	// KeptUntil is how long the backups of a deleted one stay. Over says that this time
	// is up. Nothing is deleted by itself.
	KeptUntil *time.Time `json:"keptUntil"`
	Over      bool       `json:"over"`
}

// DatabaseInside is a database as the provider sees it: with its place and the log of
// its last work, and without its password.
type DatabaseInside struct {
	TenantDatabase
	Version   string       `json:"version"`
	Size      DatabaseSize `json:"size"`
	StorageGB int          `json:"storageGb"`
	Instances int          `json:"instances"`
	Serving   int          `json:"serving"`
	Host      string       `json:"host"`
	Port      int          `json:"port"`
	Disk      *int         `json:"diskPercent"`
	Backups   struct {
		From    *time.Time `json:"from"`
		Last    *time.Time `json:"last"`
		Problem string     `json:"problem"`
	} `json:"backups"`
	ClusterName string   `json:"clusterName"`
	Namespace   string   `json:"namespace"`
	Object      string   `json:"object"`
	UID         string   `json:"uid"`
	Run         *KubeRun `json:"run"`
}

func (p DatabasePlatform) database(id string) string {
	return p.path() + "/databases/" + url.PathEscape(id)
}

// TenantDatabases lists all databases of a platform.
func (c *Client) TenantDatabases(ctx context.Context, p DatabasePlatform) ([]TenantDatabase, error) {
	return read[[]TenantDatabase](ctx, c, p.path()+"/databases")
}

// DatabaseInside reads one.
func (c *Client) DatabaseInside(ctx context.Context, p DatabasePlatform, id string) (DatabaseInside, error) {
	return read[DatabaseInside](ctx, c, p.database(id))
}

// DeleteDatabase begins to delete a database after a last backup, or without one. Its
// backups stay for the days of the platform.
func (c *Client) DeleteDatabase(ctx context.Context, p DatabasePlatform, d TenantDatabase, withoutBackup bool) error {
	path := asking(p.database(d.ID), "name", d.Name)
	if withoutBackup {
		path = asking(p.database(d.ID), "name", d.Name, "without", "lastBackup")
	}
	return c.tell(ctx, http.MethodDelete, path, nil)
}

// DeleteDatabaseBackups removes the backups of a deleted database for good. keptUntil
// says that somebody has seen that it is deleted.
func (c *Client) DeleteDatabaseBackups(ctx context.Context, p DatabasePlatform, d TenantDatabase) error {
	if d.KeptUntil == nil {
		return errors.New("this database is not deleted")
	}
	return c.tell(ctx, http.MethodDelete, asking(p.database(d.ID)+"/backups", "name", d.Name, "keptUntil", d.KeptUntil.Format(time.RFC3339Nano)), nil)
}

// SettleDatabase decides about a database that is lost: its object is there again and
// is taken over, or it is gone and only its backups are left. newAddress gives it
// another address, because something else has its own.
func (c *Client) SettleDatabase(ctx context.Context, p DatabasePlatform, d TenantDatabase, found, newAddress bool) error {
	body := map[string]any{"name": d.Name, "as": "gone"}
	if found {
		body = map[string]any{"name": d.Name, "as": "found", "newAddress": newAddress}
	}
	return c.tell(ctx, http.MethodPost, p.database(d.ID)+"/settle", body)
}

// ContinueDatabase goes on with work on a database that stopped.
func (c *Client) ContinueDatabase(ctx context.Context, d DatabaseInside) error {
	return c.tell(ctx, http.MethodPost, "/api/v1/vdcs/"+url.PathEscape(d.Owner.VDC)+"/databases/"+url.PathEscape(d.ID)+"/continue", nil)
}
