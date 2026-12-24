// Package k8sclusters registers Kubernetes clusters, looks after their
// credential and their state, and lets them go.
//
// Intended differences from Node: there is no limit on the number of nodes, so
// a cluster whose nodes cannot be read is taken too. Nothing is said to the
// closed orchestrator about a cluster it deployed, as in Node when none is
// configured.
package k8sclusters

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const base = "/api/v1/k8s/clusters"
	about := &audit.Route{Category: "k8s", ResourceType: "kubernetesCluster", ResourceParam: "id"}
	k.Path(base, map[string]api.Route{
		"GET":  {Do: list, Token: "k8s-clusters-list"},
		"POST": {Do: add, Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesCluster", ResourceNameBodyField: "name"}},
	})
	k.Path(base+"/counts", map[string]api.Route{"GET": {Do: counts}})
	k.Path(base+"/validate", map[string]api.Route{"POST": {Do: validate, NoAudit: "Parses a kubeconfig and tests the connection to the cluster, stores nothing"}})
	k.Path(base+"/{id}", map[string]api.Route{
		"GET":    {Do: show, Token: "k8s-cluster-get"},
		"PATCH":  {Do: change, Audit: about},
		"DELETE": {Do: remove, Token: "k8s-cluster-delete", Audit: about},
	})
	k.Path(base+"/{id}/kubeconfig", map[string]api.Route{"GET": {Do: export}})
	k.KeepInNode(base + "/provision")
}

func now() time.Time { return time.Now().UTC() }

func list(c *api.Call) error {
	seen, err := k8s.PerimeterOf(c, k8s.View, true)
	if err != nil {
		return err
	}
	whole, err := k8s.PerimeterOf(c, k8s.View, false)
	if err != nil {
		return err
	}
	rows, err := k8s.ListClusters(c.Context(), c.DB, c.Caller.Tenant)
	if err != nil {
		return err
	}
	out := []any{}
	for _, r := range rows {
		switch {
		case whole.Has(r.ID):
			out = append(out, r)
		case seen.Has(r.ID):
			out = append(out, r.ForMember())
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"clusters": out})
}

// health is the state of a cluster.
type health struct {
	State   string `json:"state"`
	Version string `json:"version,omitempty"`
	Ready   *int   `json:"nodesReady,omitempty"`
	Total   *int   `json:"nodesTotal,omitempty"`
	Error   string `json:"errorMessage,omitempty"`
}

func (h health) nodes() *k8s.Nodes {
	if h.Total == nil {
		return nil
	}
	return &k8s.Nodes{Ready: *h.Ready, Total: *h.Total}
}

// probe asks a cluster for its version and its nodes. A cluster that keeps its
// nodes from this credential has a state that is not known.
func probe(ctx context.Context, cl *k8s.Client) health {
	var (
		version, nodes  k8s.Object
		failed, refused error
		both            sync.WaitGroup
	)
	both.Go(func() { version, failed = cl.Get(ctx, "/version") })
	both.Go(func() { nodes, refused = cl.Do(ctx, k8s.Request{Path: "/api/v1/nodes", Timeout: 15 * time.Second}) })
	both.Wait()
	if failed != nil {
		return health{State: k8s.Unreachable, Error: k8s.Code(failed)}
	}
	h := health{State: "unknown", Version: k8s.Text(version, "gitVersion")}
	if refused != nil {
		return h
	}
	ready, total := 0, len(k8s.Items(nodes, "items"))
	for _, n := range k8s.Items(nodes, "items") {
		for _, condition := range k8s.Items(n, "status", "conditions") {
			if k8s.Text(condition, "type") == "Ready" && k8s.Text(condition, "status") == "True" {
				ready++
				break
			}
		}
	}
	h.Ready, h.Total = &ready, &total
	switch {
	case total == 0:
	case ready == total:
		h.State = "healthy"
	case ready == 0:
		h.State = k8s.Unreachable
	default:
		h.State = "degraded"
	}
	return h
}

// try probes a cluster that is not registered with this credential.
func try(ctx context.Context, cred k8s.Credential) health {
	cl, err := k8s.Connect(cred)
	if err != nil {
		return health{State: k8s.Unreachable, Error: k8s.Unreachable}
	}
	defer cl.Close()
	return probe(ctx, cl)
}

func show(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	view := func(r k8s.Row) any {
		if scope.All {
			return r
		}
		return r.ForMember()
	}
	if c.R.URL.Query().Get("refresh") != "1" {
		return c.JSON(http.StatusOK, map[string]any{"cluster": view(cl.Row)})
	}
	h := health{State: k8s.Unreachable, Error: k8s.Unreachable}
	if client, err := cl.Client(); err == nil {
		h = probe(c.Context(), client)
	}
	if err := keep(c, cl, h); err != nil {
		return err
	}
	if cl, err = k8s.Load(c, cl.ID); err != nil {
		return err
	}
	if !scope.All {
		h = health{State: h.State}
	}
	return c.JSON(http.StatusOK, map[string]any{"cluster": view(cl.Row), "health": h})
}

// keep stores the state of a cluster. What is not known now stays as it was.
func keep(c *api.Call, cl *k8s.Cluster, h health) error {
	detail := map[string]any{}
	if h.Total != nil {
		detail["nodesReady"], detail["nodesTotal"] = *h.Ready, *h.Total
	} else {
		var known map[string]any
		_ = json.Unmarshal(cl.Health, &known) // null when it was never asked
		if n, ok := known["nodesTotal"].(float64); ok {
			detail["nodesTotal"] = n
		}
	}
	well := h.State == "healthy" || h.State == "degraded"
	_, err := c.DB.Exec(c.Context(), `UPDATE kubernetes_clusters SET health_state = $2::text::"K8sHealthState", health_detail = $3, version = coalesce(NULLIF($4, ''), version),
			last_health_at = $5, last_success_at = CASE WHEN $6 THEN $5 ELSE last_success_at END, last_failure_at = CASE WHEN $6 THEN last_failure_at ELSE $5 END,
			last_error_code = NULL, last_error_message = NULLIF($7, ''), updated_at = $5
		WHERE id = $1`, cl.ID, h.State, detail, h.Version, now(), well, h.Error)
	return err
}

// size is how many nodes and pods a cluster has, nil where it does not say.
type size struct {
	Nodes *int64 `json:"nodes"`
	Pods  *int64 `json:"pods"`
}

// sizeOf counts with two lists of one object each.
func sizeOf(ctx context.Context, cl *k8s.Client) size {
	count := func(path string) *int64 {
		l, err := cl.List(ctx, path, url.Values{"limit": {"1"}})
		if err != nil || l.More && l.Remaining < 0 {
			return nil
		}
		n := int64(len(l.Items))
		if l.More {
			n += l.Remaining
		}
		return &n
	}
	var s size
	var both sync.WaitGroup
	both.Go(func() { s.Nodes = count("/api/v1/nodes") })
	both.Go(func() { s.Pods = count("/api/v1/pods") })
	both.Wait()
	return s
}

type sizes struct{ k8s.Memo[size] }

func counts(c *api.Call) error {
	seen, err := k8s.PerimeterOf(c, k8s.View, false)
	if err != nil {
		return err
	}
	rows, err := k8s.ListClusters(c.Context(), c.DB, c.Caller.Tenant)
	if err != nil {
		return err
	}
	var (
		mu    sync.Mutex
		all   sync.WaitGroup
		out   = map[string]size{}
		kept  = api.Shared(c.Kit, func() *sizes { return &sizes{} })
		slots = make(chan struct{}, 16)
	)
	for _, r := range rows {
		if !seen.Has(r.ID) {
			continue
		}
		// One that is down would only make everyone wait.
		if r.State == k8s.Unreachable || r.State == k8s.AuthFailed {
			mu.Lock()
			out[r.ID] = size{}
			mu.Unlock()
			continue
		}
		all.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			var s size
			if cl, err := k8s.Load(c, r.ID); err == nil {
				s, _ = kept.Get(cl, time.Minute, func() (size, error) {
					client, err := cl.Client()
					if err != nil {
						return size{}, err
					}
					return sizeOf(c.Context(), client), c.Context().Err()
				})
			}
			mu.Lock()
			defer mu.Unlock()
			out[r.ID] = s
		})
	}
	all.Wait()
	return c.JSON(http.StatusOK, map[string]any{"counts": out})
}

// rejected is the answer to a kubeconfig that is not taken.
func rejected(err error, contexts []string) error {
	body := map[string]any{}
	if contexts != nil {
		body["contexts"] = contexts
	}
	var why k8s.Rejected
	if errors.As(err, &why) {
		body["rejections"] = []string(why)
	} else {
		body["error"] = err.Error()
	}
	return &api.Refusal{Status: http.StatusBadRequest, Body: body}
}

func validate(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	body := k8s.Body(c)
	text, ok := body["kubeconfig"].(string)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "kubeconfig required")
	}
	contexts, err := k8s.Contexts(text)
	if err != nil {
		return rejected(err, nil)
	}
	if k8s.Text(body, "context") == "" {
		return c.JSON(http.StatusOK, map[string]any{"contexts": contexts})
	}
	cred, err := k8s.ReadCredential(text, k8s.Text(body, "context"), body["allowInsecure"] == true)
	if err != nil {
		return rejected(err, contexts)
	}
	h := try(c.Context(), cred)
	answer := map[string]any{
		"contexts":         contexts,
		"sanitizedPreview": map[string]string{"apiServerUrl": cred.Server, "credentialType": cred.Kind, "contextName": cred.Context},
		"connectivity":     h,
	}
	if h.Error == "" && h.Total == nil {
		if access := nodeAccess(c.Context(), cred); access != nil {
			answer["nodeAccess"] = access
		}
	}
	return c.JSON(http.StatusOK, answer)
}

// nodeAccess tells whether a credential may read the nodes, and whose it is. It
// is nil when the cluster does not say.
func nodeAccess(ctx context.Context, cred k8s.Credential) any {
	cl, err := k8s.Connect(cred)
	if err != nil {
		return nil
	}
	defer cl.Close()
	allowed := true
	for _, verb := range []string{"list", "get"} {
		answer, err := cl.Send(ctx, http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", k8s.Object{
			"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
			"spec": k8s.Object{"resourceAttributes": k8s.Object{"verb": verb, "resource": "nodes"}},
		}, "")
		if err != nil {
			return nil
		}
		allowed = allowed && k8s.True(answer, "status", "allowed")
	}
	var subject any
	// Older clusters do not have this one.
	if who, err := cl.Send(ctx, http.MethodPost, "/apis/authentication.k8s.io/v1/selfsubjectreviews",
		k8s.Object{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}, ""); err == nil {
		subject = subjectOf(k8s.Text(who, "status", "userInfo", "username"))
	}
	return map[string]any{"allowed": allowed, "subject": subject}
}

// subjectOf turns a user name into the subject of a binding.
func subjectOf(name string) any {
	if name == "" {
		return nil
	}
	if account, ok := strings.CutPrefix(name, "system:serviceaccount:"); ok {
		if ns, account, _ := strings.Cut(account, ":"); ns != "" && account != "" {
			return map[string]string{"kind": "ServiceAccount", "name": account, "namespace": ns}
		}
	}
	return map[string]string{"kind": "User", "name": name}
}

// countable refuses a cluster that does not answer or does not take the
// credential. The text is the code of the answer.
func countable(h health) error {
	switch h.Error {
	case "":
		return nil
	case k8s.AuthFailed:
		return api.Refuse(http.StatusUnprocessableEntity, "k8s_nodes_uncountable")
	}
	return api.Refuse(http.StatusServiceUnavailable, "k8s_cluster_unreachable")
}

// linkable returns the Proxmox connection a cluster may be linked to: one of the
// tenant that the caller sees, or none.
func linkable(c *api.Call, v any) (*string, error) {
	if v == nil || v == "" {
		return nil, nil
	}
	refusal := api.Refuse(http.StatusBadRequest, "invalid_connection")
	id, _ := v.(string)
	if id == "" || len(id) > 100 || c.Can("connection.view", authz.Resource{Kind: authz.KindConnection, ID: id}) != nil {
		return nil, refusal
	}
	if _, err := c.PVE(id); err != nil {
		return nil, refusal
	}
	return &id, nil
}

func add(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	body := k8s.Body(c)
	name, context := k8s.Text(body, "name"), k8s.Text(body, "context")
	text, ok := body["kubeconfig"].(string)
	if name == "" || !ok || context == "" {
		return api.Refuse(http.StatusBadRequest, "name, kubeconfig, context required")
	}
	entry := audit.Entry{Action: "create", ResourceType: "kubernetesCluster", ResourceName: name}
	failed := func(why error, details map[string]any) error {
		entry.Status, entry.Details = audit.Failure, details
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
		return why
	}
	cred, err := k8s.ReadCredential(text, context, body["allowInsecure"] == true)
	if err != nil {
		return failed(rejected(err, nil), nil)
	}
	h := try(c.Context(), cred)
	if err := countable(h); err != nil {
		return failed(err, map[string]any{"error": err.Error()})
	}
	link, err := linkable(c, body["proxmoxConnectionId"])
	if err != nil {
		return err
	}
	distro := k8s.Text(body, "distro")
	if distro != "k3s" && distro != "kubeadm" {
		distro = "generic"
	}
	id, err := k8s.Create(c, k8s.NewCluster{Name: name, Distro: distro, Source: "imported", Credential: cred, Connection: link, Nodes: h.nodes()})
	if err != nil {
		return err
	}
	entry.ResourceID = id
	if err := k8s.Record(c, entry); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]string{"id": id})
}

// sameServer reports whether two addresses are of the same API server.
func sameServer(a, b string) bool {
	form := func(s string) string {
		u, err := url.Parse(s)
		if err != nil {
			return s
		}
		host := strings.TrimSuffix(strings.ToLower(u.Host), ":443")
		return u.Scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/")
	}
	return form(a) == form(b)
}

func change(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	if context := k8s.Text(body, "context"); context != "" && body["kubeconfig"] != nil && body["kubeconfig"] != "" {
		if err := replace(c, cl, body, context); err != nil {
			return err
		}
	}
	var name *string
	if v, given := body["name"]; given {
		s, _ := v.(string)
		if s = strings.TrimSpace(s); s == "" || k8s.Cut(s, 100) != s {
			return api.Refuse(http.StatusBadRequest, "invalid_name")
		}
		name = &s
	}
	link, linked := cl.Connection, false
	if v, given := body["proxmoxConnectionId"]; given && !(v == nil && link == nil) && !(link != nil && v == *link) {
		if cl.Source == "deployed" {
			// The rights to its guests are checked on this connection.
			return api.Refuse(http.StatusConflict, "deployed_connection")
		}
		if link, err = linkable(c, v); err != nil {
			return err
		}
		linked = true
	}
	if name != nil || linked {
		if _, err := c.DB.Exec(c.Context(), `UPDATE kubernetes_clusters SET name = coalesce($2, name), proxmox_connection_id = $3, updated_at = $4 WHERE id = $1`, cl.ID, name, link, now()); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, map[string]bool{"ok": true})
}

// replace gives a cluster another kubeconfig. One for the same server is always
// taken, so that a credential that ended can be changed. One for another server
// is checked like a new cluster.
func replace(c *api.Call, cl *k8s.Cluster, body k8s.Object, context string) error {
	entry := audit.Entry{Action: "update", ResourceType: "kubernetesCluster", ResourceID: cl.ID, ResourceName: cl.Name}
	failed := func(why error, code string) error {
		entry.Status, entry.Details = audit.Failure, map[string]any{"error": code}
		if err := k8s.Record(c, entry); err != nil {
			return err
		}
		return why
	}
	cred, err := k8s.ReadCredential(k8s.Text(body, "kubeconfig"), context, body["allowInsecure"] == true)
	if err != nil {
		return failed(rejected(err, nil), "kubeconfig_refused")
	}
	if name := k8s.Text(body, "name"); name != "" {
		entry.ResourceName = name
	}
	h := try(c.Context(), cred)
	if !sameServer(cl.Server, cred.Server) {
		if err := countable(h); err != nil {
			return failed(err, err.Error())
		}
	}
	if err := cl.Replace(c, cred, h.nodes()); err != nil {
		return err
	}
	return k8s.Record(c, entry)
}

func export(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	if err := k8s.Record(c, audit.Entry{Action: "export", ResourceType: "kubernetesCluster", ResourceID: cl.ID, ResourceName: cl.Name}); err != nil {
		return err
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, struct {
		Config string `json:"kubeconfig"`
		Name   string `json:"name"`
	}{cl.Credential.Kubeconfig(), cl.Name})
}
