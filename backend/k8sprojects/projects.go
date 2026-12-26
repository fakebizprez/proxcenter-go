// Package k8sprojects has the namespaces of a Kubernetes cluster and the projects
// that hold them. A project gives its members rights in its namespaces, a quota,
// and a network that lets in only the project and the cluster's own services.
//
// The database says which namespaces a project has. The label on a namespace only
// shows it in the cluster.
package k8sprojects

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Project is a project of a cluster.
type Project struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description *string  `json:"description"`
	Quota       *Quota   `json:"quota"` // of each namespace made in it
	Isolated    bool     `json:"networkIsolation"`
	Namespaces  []string `json:"namespaces"`
	// Members counts the roles given in it. Only who sees the whole cluster
	// reads that.
	Members *int     `json:"members"`
	Created web.Time `json:"createdAt"`
}

const projectColumns = `p.id, p.name, p.description, p.quota_cpu, p.quota_memory, p.quota_pods, p.network_isolation, p.created_at,
	ARRAY(SELECT namespace FROM k8s_project_namespaces n WHERE n.project_id = p.id ORDER BY namespace)`

func scanProject(row pgx.CollectableRow) (p Project, err error) {
	var q Quota
	err = row.Scan(&p.ID, &p.Name, &p.Description, &q.CPU, &q.Memory, &q.Pods, &p.Isolated, &p.Created, &p.Namespaces)
	set := func(s *string) bool { return s != nil && *s != "" }
	if set(q.CPU) || set(q.Memory) || q.Pods != nil && *q.Pods != 0 {
		p.Quota = &q
	}
	return p, err
}

// List returns the projects of a cluster by name.
func List(ctx context.Context, db k8s.Querier, cl *k8s.Row) ([]Project, error) {
	rows, err := db.Query(ctx, `SELECT `+projectColumns+` FROM k8s_projects p WHERE tenant_id = $1 AND cluster_id = $2 ORDER BY name`, cl.Tenant, cl.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanProject)
}

// Get returns a project of a cluster, or nil.
func Get(ctx context.Context, db k8s.Querier, cl *k8s.Row, id string) (*Project, error) {
	rows, err := db.Query(ctx, `SELECT `+projectColumns+` FROM k8s_projects p WHERE id = $1 AND tenant_id = $2 AND cluster_id = $3`, id, cl.Tenant, cl.ID)
	if err != nil {
		return nil, err
	}
	p, err := pgx.CollectExactlyOneRow(rows, scanProject)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

// Of returns the project a namespace belongs to, or nil.
func Of(ctx context.Context, db k8s.Querier, cl *k8s.Row, namespace string) (*k8s.Project, error) {
	var p k8s.Project
	err := db.QueryRow(ctx, `SELECT p.id, p.name FROM k8s_project_namespaces n JOIN k8s_projects p ON p.id = n.project_id WHERE n.cluster_id = $1 AND n.namespace = $2`, cl.ID, namespace).Scan(&p.ID, &p.Name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &p, err
}

func members(ctx context.Context, db k8s.Querier, cl *k8s.Row, projects []Project) error {
	rows, err := db.Query(ctx, `SELECT p.id, count(r.id)::int FROM k8s_projects p LEFT JOIN rbac_user_roles r ON r.tenant_id = p.tenant_id AND r.scope_type = 'k8s_project' AND r.scope_target = p.id
		WHERE p.tenant_id = $1 AND p.cluster_id = $2 GROUP BY p.id`, cl.Tenant, cl.ID)
	if err != nil {
		return err
	}
	counts := map[string]int{}
	var id string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&id, &n}, func() error { counts[id] = n; return nil }); err != nil {
		return err
	}
	for i := range projects {
		n := counts[projects[i].ID]
		projects[i].Members = &n
	}
	return nil
}

var errConflict = errors.New("conflict")

var errDatabases = api.Refuse(http.StatusConflict, "database_platform")

// taken turns the refusal of a name that exists into errConflict.
func taken(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		return errConflict
	}
	return err
}

func columnsOf(q *Quota) (cpu, memory *string, pods *int) {
	if q == nil {
		return nil, nil, nil
	}
	return q.CPU, q.Memory, q.Pods
}

func create(c *api.Call, cl *k8s.Row, in input) (*Project, error) {
	id, now := ids.CUID(), time.Now().UTC()
	cpu, memory, pods := columnsOf(in.quota)
	var by *string
	if c.Caller.UserID != "" {
		by = &c.Caller.UserID
	}
	err := c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, description, quota_cpu, quota_memory, quota_pods, network_isolation, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)`, id, cl.Tenant, cl.ID, in.name, in.description, cpu, memory, pods, in.isolated == nil || *in.isolated, by, now); err != nil {
			return taken(err)
		}
		// The new row waits for whoever makes a platform of the cluster, so this sees it.
		var databases bool
		if err := tx.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM database_platforms WHERE cluster_id = $1)`, cl.ID).Scan(&databases); err != nil {
			return err
		}
		if databases { // pods of others would stand beside them
			return errDatabases
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return Get(c.Context(), c.DB, cl, id)
}

func update(c *api.Call, id string, in input) error {
	cpu, memory, pods := columnsOf(in.quota)
	_, err := c.DB.Exec(c.Context(), `UPDATE k8s_projects SET name = $2, description = $3, quota_cpu = $4, quota_memory = $5, quota_pods = $6, network_isolation = COALESCE($7, network_isolation), updated_at = $8 WHERE id = $1`,
		id, in.name, in.description, cpu, memory, pods, in.isolated, time.Now().UTC())
	return taken(err)
}

// remove deletes a project with the roles given in it, which would name nothing.
func remove(c *api.Call, cl *k8s.Row, id string) error {
	return c.Tx(func(tx pgx.Tx) error {
		for _, table := range []string{"rbac_user_roles", "rbac_user_permissions"} {
			if _, err := tx.Exec(c.Context(), `DELETE FROM `+table+` WHERE tenant_id = $1 AND scope_type = 'k8s_project' AND scope_target = $2`, cl.Tenant, id); err != nil {
				return err
			}
		}
		_, err := tx.Exec(c.Context(), `DELETE FROM k8s_projects WHERE id = $1`, id)
		return err
	})
}

// addTo puts a namespace into a project. added is false when it was there, and
// the error is errConflict when another project has it.
func addTo(ctx context.Context, db k8s.Querier, cl *k8s.Row, project, namespace string) (added bool, err error) {
	tag, err := db.Exec(ctx, `INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace, created_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (cluster_id, namespace) DO NOTHING`,
		ids.CUID(), project, cl.ID, namespace, time.Now().UTC())
	if err != nil || tag.RowsAffected() == 1 {
		return err == nil, err
	}
	p, err := Of(ctx, db, cl, namespace)
	if err == nil && (p == nil || p.ID != project) {
		err = errConflict
	}
	return false, err
}

func takeFrom(ctx context.Context, db k8s.Querier, cl *k8s.Row, project, namespace string) (bool, error) {
	tag, err := db.Exec(ctx, `DELETE FROM k8s_project_namespaces WHERE project_id = $1 AND cluster_id = $2 AND namespace = $3`, project, cl.ID, namespace)
	return tag.RowsAffected() > 0, err
}

// forget takes a namespace that is gone out of whatever project has it.
func forget(ctx context.Context, db k8s.Querier, cl *k8s.Row, namespace string) error {
	_, err := db.Exec(ctx, `DELETE FROM k8s_project_namespaces WHERE cluster_id = $1 AND namespace = $2`, cl.ID, namespace)
	return err
}

// turns lets one change at a time work on something, so that two of them never
// leave the older of both in the cluster.
type turns struct {
	mu sync.Mutex
	of map[string]*sync.Mutex
}

func turn(k *api.Kit, key string) *sync.Mutex {
	t := api.Shared(k, func() *turns { return &turns{of: map[string]*sync.Mutex{}} })
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.of[key] == nil {
		t.of[key] = &sync.Mutex{}
	}
	return t.of[key]
}
