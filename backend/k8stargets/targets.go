// Package k8stargets keeps the S3 buckets that Kubernetes backups go to. Ported
// from the k8s/backup-targets routes of legacy/frontend/src/app/api/v1.
//
// Intended differences from Node:
//
//   - A new secret is checked on every change. Node lets a line break into it
//     when an existing target changes, and so into the file Velero reads.
//   - A test that meets an unknown certificate says so. Node calls the server
//     unreachable.
//   - A changed target goes to the Velero of ProxCenter here. Node asks the
//     closed orchestrator to do it.
package k8stargets

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const all = "/api/v1/k8s/backup-targets"
	k.Path(all, map[string]api.Route{
		"GET":  {Do: list},
		"POST": {Do: create, Audit: &audit.Route{Category: "k8s", ResourceType: "backupTarget", ResourceNameBodyField: "name"}},
	})
	k.Path(all+"/test", map[string]api.Route{"POST": {Do: test, Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesBackupTarget", Action: "read"}}})
	one := &audit.Route{Category: "k8s", ResourceType: "backupTarget", ResourceParam: "targetId"}
	k.Path(all+"/{targetId}", map[string]api.Route{"PATCH": {Do: update, Audit: one}, "DELETE": {Do: remove, Audit: one}})
}

// Target is a bucket and the keys to it. Never log it.
type Target struct {
	ID, Name   string
	Endpoint   string // host, or host:port
	Bucket     string
	Region     string // may be empty
	Folder     string // without slashes around it, may be empty
	Insecure   bool   // without TLS
	SkipVerify bool
	AccessKey  string
	Secret     string // only from Find and parse
	CreatedAt  time.Time
	UpdatedAt  time.Time

	sealed   string
	provided bool // by the provider, see OfProvider
}

const columns = `id, name, endpoint, bucket, region, folder, insecure, skip_tls_verify, access_key, secret_key_enc, created_at, updated_at`

func scan(row pgx.CollectableRow) (t Target, err error) {
	err = row.Scan(&t.ID, &t.Name, &t.Endpoint, &t.Bucket, &t.Region, &t.Folder, &t.Insecure, &t.SkipVerify, &t.AccessKey, &t.sealed, &t.CreatedAt, &t.UpdatedAt)
	return t, err
}

// Shown is a target as the API shows it: without its secret.
func (t Target) Shown() map[string]any {
	return map[string]any{"id": t.ID, "name": t.Name, "endpoint": t.Endpoint, "bucket": t.Bucket, "region": t.Region, "folder": t.Folder, "insecure": t.Insecure,
		"skipTlsVerify": t.SkipVerify, "accessKey": t.AccessKey, "createdAt": web.Time{Time: t.CreatedAt}, "updatedAt": web.Time{Time: t.UpdatedAt}}
}

var (
	errGone  = api.Refuse(http.StatusNotFound, "not_found")
	errTaken = api.Refuse(http.StatusConflict, "name_taken")
)

func wrong(field string) error {
	return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{"error": "invalid_target", "field": field}}
}

// Named returns a target without its secret, for whoever shows where the backups
// of a cluster go. The caller must know that the cluster uses it.
func Named(ctx context.Context, db k8s.Querier, id string) (*Target, error) {
	rows, err := db.Query(ctx, `SELECT `+columns+` FROM backup_targets WHERE id = $1`, id)
	if err != nil {
		return nil, err
	}
	t, err := pgx.CollectExactlyOneRow(rows, scan)
	t.sealed = ""
	return &t, err
}

// Find returns a target of the caller's tenant with its secret.
func Find(c *api.Call, db k8s.Querier, id string) (*Target, error) {
	return find(c, db, c.Caller.Tenant, id, "")
}

// OfProvider returns a target of the provider with its secret, for work that a tenant
// has asked for and that goes on in the bucket of the provider. The id must come from
// a row of the server and never from the request. The tenant must see neither the
// target nor the codes of Check.
func OfProvider(c *api.Call, db k8s.Querier, id string) (*Target, error) {
	t, err := find(c, db, authz.DefaultTenant, id, "")
	if err == nil {
		t.provided = true
	}
	return t, err
}

func find(c *api.Call, db k8s.Querier, tenant, id, lock string) (*Target, error) {
	rows, err := db.Query(c.Context(), `SELECT `+columns+` FROM backup_targets WHERE id = $1 AND tenant_id = $2`+lock, id, tenant)
	if err != nil {
		return nil, err
	}
	t, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errGone
	}
	if err == nil {
		t.Secret, err = c.Keys.Decrypt(t.sealed)
	}
	return &t, err
}

var (
	nameRule   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$`)
	hostRule   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$`)
	bucketRule = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	folderRule = regexp.MustCompile(`^[A-Za-z0-9!_.*'()-]+(/[A-Za-z0-9!_.*'()-]+)*$`)
	regionRule = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

func isKey(s string) bool {
	return s != "" && len(utf16.Encode([]rune(s))) <= 256 && !strings.ContainsAny(s, "\r\n")
}

// parse reads a target from the body of a request. The secret may be left out
// when a stored one can stand in for it.
func parse(body k8s.Object, mayKeep bool) (*Target, error) {
	if body == nil {
		return nil, wrong("invalid_body")
	}
	text := func(field string) string { s, _ := body[field].(string); return strings.TrimSpace(s) }
	t := &Target{Name: text("name"), Endpoint: text("endpoint"), Bucket: text("bucket"), Region: text("region"), Folder: strings.Trim(text("folder"), "/"),
		Insecure: body["insecure"] == true, SkipVerify: body["skipTlsVerify"] == true, AccessKey: text("accessKey")}
	t.Secret, _ = body["secretKey"].(string)
	for _, rule := range []struct {
		field string
		ok    bool
	}{
		{"name", nameRule.MatchString(t.Name)}, {"endpoint", hostRule.MatchString(t.Endpoint)}, {"bucket", bucketRule.MatchString(t.Bucket)},
		{"folder", t.Folder == "" || folderRule.MatchString(t.Folder)}, {"region", t.Region == "" || regionRule.MatchString(t.Region)},
		{"accessKey", isKey(t.AccessKey)}, {"secretKey", isKey(t.Secret) || mayKeep && t.Secret == ""},
	} {
		if !rule.ok {
			return nil, wrong(rule.field)
		}
	}
	return t, nil
}

// keep takes the secret of the stored target, when the request has none. It goes
// only where it was given for: another server would get requests signed with it.
func (t *Target) keep(stored *Target) error {
	if t.Secret != "" {
		return nil
	}
	if stored.Endpoint != t.Endpoint || stored.Insecure != t.Insecure || stored.SkipVerify != t.SkipVerify {
		return wrong("secretKey")
	}
	t.Secret, t.sealed = stored.Secret, stored.sealed
	return nil
}

// using returns the clusters that write to a target of the caller's tenant, those
// with etcd snapshots first, and last those that serve databases.
func using(c *api.Call, id string) ([]string, error) {
	return clusters(c.Context(), c.DB, `UNION ALL SELECT 2, cluster_id FROM database_platforms p JOIN backup_targets t ON t.id = p.target_id WHERE p.target_id = $1 AND t.tenant_id = $2`, id, c.Caller.Tenant)
}

func clusters(ctx context.Context, db k8s.Querier, more, id, tenant string) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT k.name FROM (
			SELECT 0 AS place, cluster_id FROM k8s_etcd_settings WHERE target_id = $1 AND tenant_id = $2
			UNION ALL SELECT 1, cluster_id FROM k8s_velero_settings WHERE target_id = $1 AND tenant_id = $2 `+more+`
		) u JOIN kubernetes_clusters k ON k.id = u.cluster_id GROUP BY k.name ORDER BY min(u.place), k.name`, id, tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Clusters returns the clusters whose Velero or etcd write to a target of the
// provider.
func (t *Target) Clusters(ctx context.Context, db k8s.Querier) ([]string, error) {
	return clusters(ctx, db, "", t.ID, authz.DefaultTenant)
}

// servesDatabases reports whether the backups of databases are in a target.
func servesDatabases(ctx context.Context, db k8s.Querier, id string) (is bool, err error) {
	return is, db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM database_platforms WHERE target_id = $1)`, id).Scan(&is)
}

var errDatabases = &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "used_by_databases"}}

// NotOfDatabases refuses a target where databases write, for a cluster that wants to
// write there too.
func NotOfDatabases(c *api.Call, id string) error {
	taken, err := servesDatabases(c.Context(), c.DB, id)
	if err == nil && taken {
		return errDatabases
	}
	return err
}

func list(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+` FROM backup_targets WHERE tenant_id = $1 ORDER BY name`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return err
	}
	out := make([]map[string]any, len(all))
	for i, t := range all {
		clusters, err := using(c, t.ID)
		if err != nil {
			return err
		}
		slices.SortStableFunc(clusters, loose.Compare)
		out[i] = t.Shown()
		out[i]["clusters"] = append([]string{}, clusters...)
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, map[string]any{"targets": out})
}

func create(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	t, err := parse(k8s.Body(c), false)
	if err != nil {
		return err
	}
	sealed, err := c.Keys.Encrypt(t.Secret)
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, region, folder, insecure, skip_tls_verify, access_key, secret_key_enc, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12, ''), $13, $13) RETURNING `+columns,
		ids.CUID(), c.Caller.Tenant, t.Name, t.Endpoint, t.Bucket, t.Region, t.Folder, t.Insecure, t.SkipVerify, t.AccessKey, sealed, c.Caller.UserID, time.Now().UTC())
	if err != nil {
		return err
	}
	made, err := pgx.CollectExactlyOneRow(rows, scan)
	if err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusCreated, map[string]any{"target": made.Shown()})
}

func taken(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		return errTaken
	}
	return err
}

func update(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	id := c.Param("targetId")
	t, err := parse(k8s.Body(c), true)
	if err != nil {
		return err
	}
	err = c.Tx(func(tx pgx.Tx) error {
		stored, err := find(c, tx, c.Caller.Tenant, id, " FOR UPDATE")
		if err != nil {
			return err
		}
		if err := t.keep(stored); err != nil {
			return err
		}
		// Databases would look for their backups in the new place.
		if t.Endpoint != stored.Endpoint || t.Bucket != stored.Bucket || t.Region != stored.Region || t.Folder != stored.Folder || t.Insecure != stored.Insecure || t.SkipVerify != stored.SkipVerify {
			taken, err := servesDatabases(c.Context(), tx, id)
			if err != nil {
				return err
			}
			if taken {
				return errDatabases
			}
		}
		if t.sealed == "" {
			if t.sealed, err = c.Keys.Encrypt(t.Secret); err != nil {
				return err
			}
		}
		_, err = tx.Exec(c.Context(), `UPDATE backup_targets SET name = $3, endpoint = $4, bucket = $5, region = $6, folder = $7, insecure = $8, skip_tls_verify = $9, access_key = $10, secret_key_enc = $11, updated_at = $12
			WHERE id = $1 AND tenant_id = $2`,
			id, c.Caller.Tenant, t.Name, t.Endpoint, t.Bucket, t.Region, t.Folder, t.Insecure, t.SkipVerify, t.AccessKey, t.sealed, time.Now().UTC())
		return taken(err)
	})
	if err != nil {
		return err
	}
	now, err := Find(c, c.DB, id)
	if err != nil {
		return err
	}
	clusters, err := spread(c, now)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"target": now.Shown(), "clusters": clusters})
}

func remove(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	id := c.Param("targetId")
	clusters, err := using(c, id)
	if err != nil {
		return err
	}
	var gone pgconn.CommandTag
	if len(clusters) == 0 {
		gone, err = c.DB.Exec(c.Context(), `DELETE FROM backup_targets WHERE id = $1 AND tenant_id = $2`, id, c.Caller.Tenant)
		var e *pgconn.PgError
		if errors.As(err, &e) && e.Code == "23503" { // a cluster has just begun to use it
			clusters, err = using(c, id)
		}
		if err != nil {
			return err
		}
	}
	if len(clusters) > 0 {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "in_use", "clusters": clusters}}
	}
	if gone.RowsAffected() == 0 {
		return errGone
	}
	return c.JSON(http.StatusOK, map[string]any{"deleted": true})
}

// test tries the keys of a target before it is kept. A tenant learns nothing
// about the servers of the provider from it.
func test(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	body := k8s.Body(c)
	id, _ := body["id"].(string)
	t, err := parse(body, id != "")
	if err != nil {
		return err
	}
	if t.Secret == "" {
		stored, err := Find(c, c.DB, id)
		if err != nil {
			return err
		}
		if err := t.keep(stored); err != nil {
			return err
		}
	}
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return err
	}
	code := blocked
	if c.Caller.Tenant == "default" || !isService(t.Endpoint) {
		code = t.Check(c.Context(), guard)
	}
	if err := context.Cause(c.Context()); err != nil {
		return err
	}
	if code != "" {
		return c.JSON(http.StatusOK, map[string]any{"ok": false, "code": code})
	}
	return c.JSON(http.StatusOK, map[string]any{"ok": true})
}
