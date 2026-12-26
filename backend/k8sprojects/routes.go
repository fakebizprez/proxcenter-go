package k8sprojects

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
	"github.com/fakebizprez/proxcenter-go/backend/k8spolicies"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const cluster = "/api/v1/k8s/clusters/{id}"
	const project = cluster + "/projects/{projectId}"
	ofNamespace := &audit.Route{Category: "k8s", ResourceType: "kubernetesNamespace", ResourceParam: "name"}
	ofProject := &audit.Route{Category: "k8s", ResourceType: "kubernetesProject", ResourceParam: "projectId"}
	k.Path(cluster+"/namespaces", map[string]api.Route{"POST": {Do: addNamespace, Token: "k8s-cluster-namespace-create", Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesNamespace", ResourceNameBodyField: "name"}}})
	k.Path(cluster+"/namespaces/{name}", map[string]api.Route{
		"GET":    {Do: showNamespace, Token: "k8s-cluster-namespace-get"},
		"PATCH":  {Do: patchNamespace, Token: "k8s-cluster-namespace-update", Audit: ofNamespace},
		"DELETE": {Do: deleteNamespace, Token: "k8s-cluster-namespace-delete", Audit: ofNamespace},
	})
	k.Path("/api/v1/k8s/projects", map[string]api.Route{"GET": {Do: tenantProjects}})
	k.Path(cluster+"/projects", map[string]api.Route{"GET": {Do: list}, "POST": {Do: add, Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesProject", ResourceNameBodyField: "name"}}})
	k.Path(cluster+"/projects/exposure", map[string]api.Route{"PATCH": {Do: expose, Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesCluster", ResourceParam: "id"}}})
	k.Path(project, map[string]api.Route{"PATCH": {Do: edit, Audit: ofProject}, "DELETE": {Do: drop, Audit: ofProject}})
	k.Path(project+"/isolation", map[string]api.Route{"POST": {Do: isolate, Audit: ofProject}})
	k.Path(project+"/namespaces", map[string]api.Route{"POST": {Do: join, Audit: ofProject}, "DELETE": {Do: leave, Audit: ofProject}})
}

func bad(err error) error { return api.Refuse(http.StatusBadRequest, err.Error()) }

var errNoProject = api.Refuse(http.StatusNotFound, "project_not_found")

// outcome is what a change of the cluster leaves in the audit log.
type outcome struct {
	c     *api.Call
	entry audit.Entry
}

func outcomeOf(c *api.Call, action, kind, id, name string, details map[string]any) *outcome {
	return &outcome{c, audit.Entry{Action: action, ResourceType: kind, ResourceID: id, ResourceName: name, Details: details}}
}

func (o *outcome) done(more map[string]any) error {
	maps.Copy(o.entry.Details, more)
	return k8s.Record(o.c, o.entry)
}

// failed records a refusal, and returns it for the answer.
func (o *outcome) failed(code string, refusal error) error {
	o.entry.Status = audit.Failure
	if err := o.done(map[string]any{"error": code}); err != nil {
		return err
	}
	return refusal
}

// namespace returns the namespace in the path and its cluster, for someone with a
// permission on the whole cluster or, when inProject names one, with that in the
// project that has the namespace.
func namespace(c *api.Call, permission, inProject string) (*k8s.Cluster, string, error) {
	id, name := c.Param("id"), c.Param("name")
	if refusal := k8s.Can(c, permission, id); refusal != nil {
		if inProject == "" || !denied(refusal) {
			return nil, "", refusal
		}
		s, err := k8s.ScopeOf(c, inProject, id)
		if denied(err) || err == nil && (s.All || !s.Has(name)) { // on the whole cluster it takes more
			return nil, "", refusal
		}
		if err != nil {
			return nil, "", err
		}
	}
	if !k8s.ValidNamespace(name) {
		return nil, "", bad(errName)
	}
	cl, err := k8s.Load(c, id)
	return cl, name, err
}

// denied reports whether an error is a refusal for want of a permission.
func denied(err error) bool {
	var r *api.Refusal
	return errors.As(err, &r) && r.Status == http.StatusForbidden
}

func showNamespace(c *api.Call) error {
	cl, name, err := namespace(c, k8s.View, k8s.View)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	s, err := read(c.Context(), client, name)
	if err != nil {
		return k8s.Refuse(err)
	}
	for brick, ns := range map[string]string{"csi": "csi-proxmox", "metallb": "metallb-system", "kyverno": "kyverno", "databases": "cnpg-system"} {
		if ns != name {
			continue
		}
		var has bool
		if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM k8s_infra_bricks WHERE tenant_id = $1 AND cluster_id = $2 AND brick = $3)`, cl.Tenant, cl.ID, brick).Scan(&has); err != nil {
			return err
		}
		if has {
			s.Brick = &brick
		}
	}
	if s.Project, err = Of(c.Context(), c.DB, &cl.Row, name); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, s)
}

func names(m map[string]string) []string {
	return append([]string{}, slices.Sorted(maps.Keys(m))...)
}

func patchNamespace(c *api.Call) error {
	cl, name, err := namespace(c, k8s.Manage, "")
	if err != nil {
		return err
	}
	s, err := readSettings(k8s.Body(c))
	if err != nil {
		return bad(err)
	}
	if !forProject(s.level) {
		p, err := Of(c.Context(), c.DB, &cl.Row, name)
		if err != nil {
			return err
		}
		if p != nil {
			return api.Refuse(http.StatusConflict, "project_pod_security")
		}
	}
	client, err := cl.Client()
	if err == nil {
		err = changeNamespace(c.Context(), client, name, s)
	}
	o := outcomeOf(c, "update", "kubernetesNamespace", cl.ID+"/"+name, name, map[string]any{"cluster": cl.Name, "labels": names(s.labels), "podSecurity": s.level, "quota": s.quota})
	if err != nil {
		return o.failed(k8s.Code(err), k8s.Refuse(err))
	}
	if err := o.done(nil); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"updated": true})
}

func deleteNamespace(c *api.Call) error {
	cl, name, err := namespace(c, k8s.Manage, k8s.Namespaces)
	if err != nil {
		return err
	}
	if IsProtected(name) {
		return api.Refuse(http.StatusConflict, "protected")
	}
	client, err := cl.Client()
	if err == nil {
		err = client.Delete(c.Context(), namespacePath(name))
	}
	o := outcomeOf(c, "delete", "kubernetesNamespace", cl.ID+"/"+name, name, map[string]any{"cluster": cl.Name})
	if err != nil {
		return o.failed(k8s.Code(err), k8s.Refuse(err))
	}
	p, err := Of(c.Context(), c.DB, &cl.Row, name)
	if err != nil {
		return err
	}
	if err := forget(c.Context(), c.DB, &cl.Row, name); err != nil {
		return err
	}
	if p != nil {
		failed, err := resync(c.Context(), c.Kit, cl, p.ID, change{namespaces: true})
		if err != nil {
			return err
		}
		if len(failed) > 0 {
			o.entry.Details["networkErrors"] = failed
		}
	}
	if err := o.done(nil); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"deleted": true})
}

// addNamespace makes a namespace. Who manages the cluster makes any. The owner of
// a project makes one in the project, with the quota of the project.
func addNamespace(c *api.Call) error {
	id := c.Param("id")
	body := k8s.Body(c)
	project := k8s.Text(body, "project")
	refusal := k8s.Can(c, k8s.Manage, id)
	if refusal != nil {
		if project == "" || !denied(refusal) {
			return refusal
		}
		s, err := k8s.ScopeOf(c, k8s.Namespaces, id)
		if err != nil {
			return err
		}
		if s.All || !s.HasProject(project) {
			return refusal
		}
	}
	name := k8s.Text(body, "name")
	if !k8s.ValidNamespace(name) {
		return bad(errName)
	}
	s, err := readSettings(body)
	if err != nil {
		return bad(err)
	}
	if IsProtected(name) {
		return bad(errName)
	}
	cl, err := k8s.Load(c, id)
	if err != nil {
		return err
	}
	var in *Project
	label := ""
	if project != "" {
		if in, err = Get(c.Context(), c.DB, &cl.Row, project); err != nil {
			return err
		}
		if in == nil {
			return errNoProject
		}
		label = in.Name
		if refusal != nil || s.quota == nil {
			s.quota = in.Quota
		}
		if s.level == nil {
			level := baseline
			s.level = &level
		}
		if !forProject(s.level) {
			return bad(errLevel)
		}
	}
	client, err := cl.Client()
	var quotaErr error
	if err == nil {
		quotaErr, err = makeNamespace(c.Context(), client, name, s, label)
	}
	o := outcomeOf(c, "create", "kubernetesNamespace", cl.ID+"/"+name, name, map[string]any{"cluster": cl.Name, "labels": names(s.labels), "podSecurity": s.level, "quota": s.quota, "project": nil})
	if in != nil {
		o.entry.Details["project"] = in.Name
	}
	if err != nil {
		return o.failed(k8s.Code(err), k8s.Refuse(err))
	}
	// A row with this name is left from a namespace someone deleted elsewhere.
	if err := forget(c.Context(), c.DB, &cl.Row, name); err != nil {
		return err
	}
	failed := []NetworkError{}
	if in != nil {
		if _, err := addTo(c.Context(), c.DB, &cl.Row, in.ID, name); err != nil && !errors.Is(err, errConflict) {
			return err
		}
		k8saccess.ProjectsChanged(c.Context(), c.Kit, cl.ID)
		if failed, err = resync(c.Context(), c.Kit, cl, in.ID, change{namespaces: true}); err != nil {
			return err
		}
	}
	answer := map[string]any{"quotaError": orNull(k8s.Code(quotaErr)), "networkErrors": failed}
	if err := o.done(answer); err != nil {
		return err
	}
	answer["name"] = name
	return c.JSON(http.StatusCreated, answer)
}

func orNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// access is what the caller may do in a cluster.
type access struct {
	All    bool     `json:"all"`
	View   []string `json:"view"` // namespaces, and null for all of them
	Manage []string `json:"manage"`
	Exec   []string `json:"exec"`
	Owns   []string `json:"namespaceProjects"` // projects it makes namespaces in
	Self   *self    `json:"asSelf"`
}

// self is what the caller does in the cluster as itself. It is null for those who
// act with ProxCenter's own credential.
type self struct {
	Console bool     `json:"console"`
	Writes  []string `json:"helmWrite"`
}

func accessOf(c *api.Call, cl *k8s.Cluster, view k8s.Scope) (a access, err error) {
	g, err := c.Grants()
	if err != nil {
		return a, err
	}
	in := func(permission string) (s k8s.Scope) {
		if err == nil {
			s, err = k8s.UserScope(c.Context(), c.DB, g, cl.Tenant, permission, cl.ID)
		}
		return s
	}
	manage, exec, owner := in(k8s.Manage), in(k8s.Exec), in(k8s.Namespaces)
	if err != nil {
		return a, err
	}
	if !manage.All {
		a.Self = &self{Writes: []string{}}
		if c.Caller.Kind == principal.Session && cl.Relay {
			rights, err := k8saccess.Rights(c.Context(), c.Kit, c.Caller.UserID, cl.Tenant, cl.ID)
			if err != nil {
				return a, err
			}
			if !rights.Empty() {
				a.Self = &self{Console: true, Writes: append([]string{}, rights.Writable()...)}
			}
		}
	}
	if a.All = view.All; a.All {
		return a, nil
	}
	list := func(s k8s.Scope) []string {
		if s.All {
			return []string{}
		}
		return s.Namespaces()
	}
	a.View, a.Manage, a.Exec, a.Owns = list(view), list(manage), list(exec), []string{}
	if !owner.All {
		for _, p := range owner.Projects {
			a.Owns = append(a.Owns, p.ID)
		}
	}
	return a, nil
}

func exposureOf(cl *k8s.Cluster) k8spolicies.Exposure {
	return k8spolicies.Exposure{NodePort: cl.MemberNodePort, LoadBalancer: cl.MemberLoadBalancer}
}

func list(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	projects, err := List(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	answer := map[string]any{"memberExposure": exposureOf(cl)}
	if scope.All {
		if err := members(c.Context(), c.DB, &cl.Row, projects); err != nil {
			return err
		}
		if answer["exposurePolicy"], err = k8spolicies.ExposureState(c.Context(), c.DB, &cl.Row); err != nil {
			return err
		}
	} else {
		projects = slices.DeleteFunc(projects, func(p Project) bool { return !scope.HasProject(p.ID) })
	}
	if answer["access"], err = accessOf(c, cl, scope); err != nil {
		return err
	}
	answer["projects"] = projects
	return c.JSON(http.StatusOK, answer)
}

func add(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	in, err := readProject(k8s.Body(c))
	if err != nil {
		return bad(err)
	}
	p, err := create(c, &cl.Row, in)
	o := outcomeOf(c, "create", "kubernetesProject", cl.ID+"/"+in.name, in.name, map[string]any{"cluster": cl.Name, "quota": in.quota, "networkIsolation": in.isolated == nil || *in.isolated})
	if errors.Is(err, errConflict) {
		return o.failed("conflict", api.Refuse(http.StatusConflict, "conflict"))
	}
	if err != nil {
		return err
	}
	o.entry.ResourceID = p.ID
	if err := o.done(nil); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"project": p})
}

// target returns the project in the path and its cluster, for who manages the
// whole cluster.
func target(c *api.Call) (*k8s.Cluster, *Project, error) {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return nil, nil, err
	}
	p, err := Get(c.Context(), c.DB, &cl.Row, c.Param("projectId"))
	if err == nil && p == nil {
		err = errNoProject
	}
	return cl, p, err
}

// relabel writes the name of the project on its namespaces, or takes it away. It
// returns the namespaces where that failed.
func relabel(ctx context.Context, cl *k8s.Cluster, namespaces []string, project any) []string {
	client, err := cl.Client()
	failed := make([]error, len(namespaces))
	slots := make(chan struct{}, 8)
	var wait sync.WaitGroup
	for i, ns := range namespaces {
		slots <- struct{}{}
		wait.Go(func() {
			defer func() { <-slots }()
			if failed[i] = err; err == nil {
				failed[i] = label(ctx, client, ns, projectLabel, project)
			}
		})
	}
	wait.Wait()
	out := []string{}
	for i, err := range failed {
		if err != nil && !k8s.IsNotFound(err) {
			out = append(out, namespaces[i])
		}
	}
	return out
}

func edit(c *api.Call) error {
	cl, was, err := target(c)
	if err != nil {
		return err
	}
	in, err := readProject(k8s.Body(c))
	if err != nil {
		return bad(err)
	}
	isolated := was.Isolated
	if in.isolated != nil {
		isolated = *in.isolated
	}
	o := outcomeOf(c, "update", "kubernetesProject", was.ID, in.name, map[string]any{"cluster": cl.Name, "quota": in.quota, "previousName": was.Name, "networkIsolation": isolated})
	if err := update(c, was.ID, in); errors.Is(err, errConflict) {
		return o.failed("conflict", api.Refuse(http.StatusConflict, "conflict"))
	} else if err != nil {
		return err
	}
	p, err := Get(c.Context(), c.DB, &cl.Row, was.ID)
	if err != nil {
		return err
	}
	if p == nil {
		return errNoProject
	}
	labels, network := []string{}, []NetworkError{}
	if p.Name != was.Name {
		labels = relabel(c.Context(), cl, p.Namespaces, p.Name)
	}
	if p.Isolated != was.Isolated || p.Isolated && p.Name != was.Name {
		if network, err = resync(c.Context(), c.Kit, cl, p.ID, change{always: true}); err != nil {
			return err
		}
	}
	answer := map[string]any{"labelErrors": labels, "networkErrors": network}
	if err := o.done(answer); err != nil {
		return err
	}
	answer["project"] = p
	return c.JSON(http.StatusOK, answer)
}

// drop deletes a project. Its namespaces stay, without its label and its rules.
func drop(c *api.Call) error {
	cl, p, err := target(c)
	if err != nil {
		return err
	}
	if err := remove(c, &cl.Row, p.ID); err != nil {
		return err
	}
	labels := relabel(c.Context(), cl, p.Namespaces, nil)
	network, err := syncNetwork(c.Context(), c.Kit, cl, &Project{Name: p.Name}, change{removed: p.Namespaces})
	if err != nil {
		return err
	}
	k8saccess.ProjectsChanged(c.Context(), c.Kit, cl.ID)
	answer := map[string]any{"labelErrors": labels, "networkErrors": network}
	if err := outcomeOf(c, "delete", "kubernetesProject", p.ID, p.Name, map[string]any{"cluster": cl.Name, "namespaces": p.Namespaces}).done(answer); err != nil {
		return err
	}
	answer["deleted"] = true
	return c.JSON(http.StatusOK, answer)
}

// isolate writes the isolation of a project again, after someone changed it in the
// cluster. The owners of the project may do that too.
func isolate(c *api.Call) error {
	id := c.Param("id")
	if refusal := k8s.Can(c, k8s.Manage, id); refusal != nil {
		if !denied(refusal) {
			return refusal
		}
		s, err := k8s.ScopeOf(c, k8s.Namespaces, id)
		if denied(err) || err == nil && !s.All && !s.HasProject(c.Param("projectId")) {
			return refusal
		}
		if err != nil {
			return err
		}
	}
	cl, err := k8s.Load(c, id)
	if err != nil {
		return err
	}
	p, err := Get(c.Context(), c.DB, &cl.Row, c.Param("projectId"))
	if err != nil {
		return err
	}
	if p == nil {
		return errNoProject
	}
	if !p.Isolated {
		return api.Refuse(http.StatusConflict, "isolation_off")
	}
	network, err := resync(c.Context(), c.Kit, cl, p.ID, change{always: true})
	if err != nil {
		return err
	}
	o := outcomeOf(c, "update", "kubernetesProject", p.ID, p.Name, map[string]any{"cluster": cl.Name, "reapplyIsolation": p.Namespaces})
	status := http.StatusOK
	if len(network) > 0 {
		o.entry.Status, status = audit.Failure, http.StatusBadGateway
	}
	if err := o.done(map[string]any{"networkErrors": network}); err != nil {
		return err
	}
	return c.JSON(status, map[string]any{"reapplied": p.Namespaces, "networkErrors": network})
}

func join(c *api.Call) error {
	cl, p, err := target(c)
	if err != nil {
		return err
	}
	ns := k8s.Text(k8s.Body(c), "namespace")
	if !k8s.ValidNamespace(ns) {
		return bad(errName)
	}
	if IsProtected(ns) {
		return api.Refuse(http.StatusConflict, "protected")
	}
	o := outcomeOf(c, "update", "kubernetesProject", p.ID, p.Name, map[string]any{"cluster": cl.Name, "addNamespace": ns})
	added, err := addTo(c.Context(), c.DB, &cl.Row, p.ID, ns)
	if errors.Is(err, errConflict) {
		return o.failed("in_other_project", api.Refuse(http.StatusConflict, "in_other_project"))
	}
	if err != nil {
		return err
	}
	client, err := cl.Client()
	raised := false
	if err == nil {
		// Its level first: a privileged pod of a member would reach the node.
		if raised, err = hold(c.Context(), client, ns); err == nil {
			err = label(c.Context(), client, ns, projectLabel, p.Name)
		}
	}
	if err != nil {
		if added {
			if _, undo := takeFrom(context.WithoutCancel(c.Context()), c.DB, &cl.Row, p.ID, ns); undo != nil {
				return undo
			}
		}
		return o.failed(k8s.Code(err), k8s.Refuse(err))
	}
	k8saccess.ProjectsChanged(c.Context(), c.Kit, cl.ID)
	network, err := resync(c.Context(), c.Kit, cl, p.ID, change{namespaces: true})
	if err != nil {
		return err
	}
	if raised {
		o.entry.Details["podSecurityRaised"] = baseline
	}
	if err := o.done(map[string]any{"networkErrors": network}); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"added": ns, "networkErrors": network})
}

func leave(c *api.Call) error {
	cl, p, err := target(c)
	if err != nil {
		return err
	}
	ns := k8s.Text(k8s.Body(c), "namespace")
	if !k8s.ValidNamespace(ns) {
		return bad(errName)
	}
	removed, err := takeFrom(c.Context(), c.DB, &cl.Row, p.ID, ns)
	if err != nil {
		return err
	}
	if !removed {
		return api.Refuse(http.StatusNotFound, "not_in_project")
	}
	client, err := cl.Client()
	if err == nil {
		err = label(c.Context(), client, ns, projectLabel, nil)
	}
	if k8s.IsNotFound(err) {
		err = nil
	}
	k8saccess.ProjectsChanged(c.Context(), c.Kit, cl.ID)
	answer := map[string]any{"labelError": orNull(k8s.Code(err))}
	if answer["networkErrors"], err = resync(c.Context(), c.Kit, cl, p.ID, change{namespaces: true, removed: []string{ns}}); err != nil {
		return err
	}
	if err := outcomeOf(c, "update", "kubernetesProject", p.ID, p.Name, map[string]any{"cluster": cl.Name, "removeNamespace": ns}).done(answer); err != nil {
		return err
	}
	answer["removed"] = ns
	return c.JSON(http.StatusOK, answer)
}

// expose sets which Services the members of projects may make. The rule in the
// cluster is written first: a setting that the cluster does not hold would be
// wrong.
func expose(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	nodePort, ok := body["nodePort"].(bool)
	balancer, also := body["loadBalancer"].(bool)
	if !ok || !also {
		return api.Refuse(http.StatusBadRequest, "invalid_request")
	}
	mu := turn(c.Kit, "exposure "+cl.ID)
	mu.Lock()
	defer mu.Unlock()
	want := k8spolicies.Exposure{NodePort: nodePort, LoadBalancer: balancer}
	o := outcomeOf(c, "update", "kubernetesCluster", cl.ID, "", map[string]any{"memberExposure": want, "before": exposureOf(cl)})
	done, err := k8spolicies.Follow(c.Context(), c.Kit, cl, want)
	var refused *k8spolicies.Refused
	if errors.As(err, &refused) {
		o.entry.Status, o.entry.Details["policySync"] = audit.Failure, "failed"
		if err := o.done(nil); err != nil {
			return err
		}
		return api.Refuse(http.StatusBadGateway, "policy_sync_failed")
	}
	if err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `UPDATE kubernetes_clusters SET member_node_port = $3, member_load_balancer = $4, updated_at = $5 WHERE id = $1 AND tenant_id = $2`, cl.ID, cl.Tenant, nodePort, balancer, time.Now().UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return k8s.ErrNoCluster
	}
	sync := "skipped"
	if done {
		sync = "synced"
		o.entry.Details["policySync"] = sync
	}
	if err := o.done(nil); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"memberExposure": want, "policySync": sync})
}

func tenantProjects(c *api.Call) error {
	in, err := k8s.PerimeterOf(c, k8s.View, false)
	if err != nil {
		return err
	}
	type project struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Cluster     string `json:"clusterId"`
		ClusterName string `json:"clusterName"`
		Namespaces  int    `json:"namespaces"`
	}
	rows, err := c.DB.Query(c.Context(), `SELECT p.id, p.name, p.cluster_id, k.name, (SELECT count(*) FROM k8s_project_namespaces n WHERE n.project_id = p.id)::int
		FROM k8s_projects p JOIN kubernetes_clusters k ON k.id = p.cluster_id WHERE p.tenant_id = $1 ORDER BY k.name, p.name`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[project])
	if err != nil {
		return err
	}
	found = slices.DeleteFunc(found, func(p project) bool { return !in.Has(p.Cluster) })
	return c.JSON(http.StatusOK, map[string]any{"projects": found})
}
