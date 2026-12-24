package k8s

import (
	"context"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// The permissions of Kubernetes routes.
const (
	View       = "k8s.view"
	Manage     = "k8s.manage"
	Exec       = "k8s.exec"
	Namespaces = "k8s.namespaces"
	Provision  = "k8s.provision"
)

// Scope is where in one cluster someone holds a permission: everywhere, or in
// the namespaces of some projects.
type Scope struct {
	All        bool
	Projects   []Project // by name
	namespaces map[string]bool
}

// Project names a project.
type Project struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Has reports whether a namespace is in the scope.
func (s Scope) Has(namespace string) bool { return s.All || namespace != "" && s.namespaces[namespace] }

// HasProject reports whether a project is one that gives the scope.
func (s Scope) HasProject(id string) bool {
	return slices.ContainsFunc(s.Projects, func(p Project) bool { return p.ID == id })
}

// Namespaces returns the namespaces of a scope that is not All, sorted.
func (s Scope) Namespaces() []string {
	out := make([]string, 0, len(s.namespaces))
	for ns := range s.namespaces {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
}

// Denied is the refusal of a permission.
func Denied(permission string) error {
	return api.Refuse(http.StatusForbidden, "Permission denied: "+permission)
}

// Can returns nil when the caller holds a permission on a whole cluster. It
// does not say that the tenant has the cluster: see Load.
func Can(c *api.Call, permission, cluster string) error {
	return c.Can(permission, authz.Resource{Kind: authz.KindK8sCluster, ID: cluster})
}

// ScopeOf returns where in a cluster the caller holds a permission. It refuses
// who holds it neither there nor in a project of the cluster.
func ScopeOf(c *api.Call, permission, cluster string) (Scope, error) {
	refusal := Can(c, permission, cluster)
	if refusal == nil {
		return Scope{All: true}, nil
	}
	if c.Caller.Kind != principal.Session {
		return Scope{}, refusal
	}
	g, err := c.Grants()
	if err != nil {
		return Scope{}, err
	}
	s, err := UserScope(c.Context(), c.DB, g, c.Caller.Tenant, permission, cluster)
	if err != nil {
		return Scope{}, err
	}
	if !s.All && len(s.Projects) == 0 {
		return Scope{}, refusal
	}
	return s, nil
}

// UserScope is ScopeOf for a user who may not be the caller. A user without
// the permission gets a scope with nothing in it.
func UserScope(ctx context.Context, db Querier, g authz.Grants, tenant, permission, cluster string) (Scope, error) {
	s := Scope{namespaces: map[string]bool{}}
	if g.Can(permission, authz.Resource{Kind: authz.KindK8sCluster, ID: cluster}) {
		return Scope{All: true}, nil
	}
	projects := projectsIn(g.ScopesFor(permission))
	if len(projects) == 0 {
		return s, nil
	}
	rows, err := db.Query(ctx, `SELECT p.id, p.name, n.namespace FROM k8s_projects p LEFT JOIN k8s_project_namespaces n ON n.project_id = p.id
		WHERE p.id = ANY($1) AND p.tenant_id = $2 AND p.cluster_id = $3 ORDER BY p.name, p.id`, projects, tenant, cluster)
	if err != nil {
		return Scope{}, err
	}
	var p Project
	var ns *string
	_, err = pgx.ForEachRow(rows, []any{&p.ID, &p.Name, &ns}, func() error {
		if !s.HasProject(p.ID) {
			s.Projects = append(s.Projects, p)
		}
		if ns != nil {
			s.namespaces[*ns] = true
		}
		return nil
	})
	return s, err
}

func projectsIn(scopes []authz.Scope) []string {
	var out []string
	for _, s := range scopes {
		if s.Type == authz.ScopeK8sProject && s.Target != "" {
			out = append(out, s.Target)
		}
	}
	return out
}

// Perimeter is the clusters someone holds a permission on.
type Perimeter struct {
	All      bool
	clusters map[string]bool
}

// Has reports whether a cluster is one of them.
func (p Perimeter) Has(cluster string) bool { return p.All || p.clusters[cluster] }

// Any reports whether there can be such a cluster.
func (p Perimeter) Any() bool { return p.All || len(p.clusters) > 0 }

// PerimeterOf returns the clusters the caller holds a permission on, for a list
// that shows only those. It refuses who holds it nowhere, not even in a
// project. With projects, it has the clusters of the caller's projects too.
func PerimeterOf(c *api.Call, permission string, projects bool) (Perimeter, error) {
	if c.Caller.Kind == principal.Token {
		if err := c.CanGlobally(permission); err != nil {
			return Perimeter{}, err
		}
		return Perimeter{All: true}, nil
	}
	g, err := c.Grants()
	if err != nil {
		return Perimeter{}, err
	}
	scopes := g.ScopesFor(permission)
	if len(scopes) == 0 {
		return Perimeter{}, Denied(permission)
	}
	p := Perimeter{All: g.CanGlobally(permission), clusters: map[string]bool{}}
	for _, s := range scopes {
		if s.Type == authz.ScopeK8sCluster && s.Target != "" {
			p.clusters[s.Target] = true
		}
	}
	if of := projectsIn(scopes); projects && !p.All && len(of) > 0 {
		rows, err := c.DB.Query(c.Context(), `SELECT cluster_id FROM k8s_projects WHERE id = ANY($1) AND tenant_id = $2`, of, c.Caller.Tenant)
		if err != nil {
			return Perimeter{}, err
		}
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return Perimeter{}, err
		}
		for _, id := range found {
			p.clusters[id] = true
		}
	}
	return p, nil
}

// Load returns a cluster of the caller's tenant. The caller must check the
// permission first.
func Load(c *api.Call, id string) (*Cluster, error) {
	return Find(c.Context(), c.Kit, c.Caller.Tenant, id)
}

// Open returns the cluster in the path, {id}, for a caller with a permission
// on all of it.
func Open(c *api.Call, permission string) (*Cluster, error) {
	if err := Can(c, permission, c.Param("id")); err != nil {
		return nil, err
	}
	return Load(c, c.Param("id"))
}

// OpenScoped is Open for a route that also serves the members of projects. The
// route must keep to the scope.
func OpenScoped(c *api.Call, permission string) (*Cluster, Scope, error) {
	s, err := ScopeOf(c, permission, c.Param("id"))
	if err != nil {
		return nil, Scope{}, err
	}
	cl, err := Load(c, c.Param("id"))
	return cl, s, err
}

// Record writes a row of the audit log about Kubernetes. Never give it what a
// Secret, a kubeconfig or a terminal holds.
func Record(c *api.Call, e audit.Entry) error {
	e.Category = "k8s"
	if e.Status == "" {
		e.Status = audit.Success
	}
	_, err := c.Audit.Record(c.Context(), e)
	return err
}

// Status returns the status that goes with the code of an error.
func Status(code string) int {
	switch code {
	case NotFound:
		return http.StatusNotFound
	case Forbidden:
		return http.StatusForbidden
	case Conflict:
		return http.StatusConflict
	}
	return http.StatusBadGateway
}

// Refuse answers with the code of an error from a cluster.
func Refuse(err error) error {
	code := Code(err)
	return &api.Refusal{Status: Status(code), Body: web.Error{Error: code}}
}
