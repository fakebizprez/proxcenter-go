package compliance

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/branding"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// clusterPlace is what the audit of a cluster is kept under. A new credential
// means a new audit, since it may see more or less, and so does a change of
// what the provider allows.
type clusterPlace struct {
	tenant, cluster string
	version         int
	probe           bool
}

// inspection is the audit of one cluster.
type inspection struct {
	checks []clusterCheck
	cut    []string
}

const (
	auditKept    = 5 * time.Minute
	refreshFloor = 30 * time.Second // reading a cluster is expensive
	probeSetting = "k8s.audit.nodeRestrictionProbe"
)

var onClusters = ledger{"k8s_compliance_risk_acceptances", "cluster_id", clusterCheckNames}

// allowClusters lets the caller look at the clusters of its tenant. The
// credential of a cluster is a secret of that tenant, so the tenant must be in
// use and have the caller as a member.
func allowClusters(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	var enabled bool
	err := c.DB.QueryRow(c.Context(), `SELECT enabled FROM tenants WHERE id = $1`, c.Caller.Tenant).Scan(&enabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read a tenant: %w", err)
	}
	if !enabled {
		return api.Refuse(http.StatusForbidden, "Tenant unavailable")
	}
	member, err := c.Tenants.HasAccess(c.Context(), c.Caller.UserID, c.Caller.Tenant)
	if err != nil {
		return err
	}
	if !member {
		return api.Refuse(http.StatusForbidden, "Forbidden tenant")
	}
	return nil
}

// cluster loads a cluster for the caller.
func cluster(c *api.Call, id string) (*k8s.Cluster, error) {
	if err := allowClusters(c); err != nil {
		return nil, err
	}
	return k8s.Load(c, id)
}

// unread is why a cluster could not be read, as one of the codes of backend/k8s.
type unread string

func (u unread) Error() string { return "cluster unreadable: " + string(u) }

func listClusters(c *api.Call) error {
	if err := allowClusters(c); err != nil {
		return err
	}
	type listed struct {
		ID      string  `json:"id"`
		Name    string  `json:"name"`
		Version *string `json:"version"`
		Distro  string  `json:"distro"`
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, version, distro::text FROM kubernetes_clusters WHERE tenant_id = $1 ORDER BY created_at DESC`, c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("list the Kubernetes clusters: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[listed])
	if err != nil {
		return fmt.Errorf("list the Kubernetes clusters: %w", err)
	}
	return c.JSON(http.StatusOK, object{"clusters": append([]listed{}, found...)})
}

// inspect audits a cluster, or finds its audit of a short while ago. The caller
// must have checked the rights of the user.
func (a *area) inspect(ctx context.Context, tenant string, k *k8s.Cluster, again bool) (kept[inspection], error) {
	fresh := func(age time.Duration) bool { return age < auditKept && (!again || age < refreshFloor) }
	// Only the provider can allow the probe. It stays off when that cannot be read.
	allowed, _, _ := settings.Get(ctx, a.DB, probeSetting, "default")
	probe := allowed == true
	return a.audited.get(ctx, clusterPlace{tenant, k.ID, k.Version, probe}, fresh, true, func(ctx context.Context) (inspection, error) {
		client, err := k.Client()
		if err != nil {
			if k.Credential.Kind == k8s.ClientCert {
				return inspection{}, unread(k8s.Unreachable) // as Node, which finds out when it connects
			}
			return inspection{}, unread(k8s.Code(err))
		}
		inv, err := takeStock(ctx, client, probe)
		if err != nil {
			return inspection{}, unread(k8s.Code(err))
		}
		return inspection{judge(inv), append([]string{}, inv.cut...)}, nil
	})
}

// unreadable is the answer for a cluster that cannot be read.
func unreadable(err error) error {
	var why unread
	if !errors.As(err, &why) {
		return err
	}
	status := http.StatusBadGateway
	if why == k8s.Forbidden {
		status = http.StatusForbidden
	}
	return api.Refuse(status, string(why))
}

// standing are the checks of a cluster with its accepted risks, as they
// are and in the form an assessment takes.
func (r risks) standing(checks []clusterCheck, form func(clusterCheck) check) (marked []clusterCheck, plain []check) {
	for _, k := range checks {
		k.check = r.apply([]check{k.check})[0]
		marked, plain = append(marked, k), append(plain, form(k))
	}
	return marked, plain
}

func unchanged(k clusterCheck) check { return k.check }

// origin says where a check comes from. A check without one is a common
// practice.
type origin struct {
	Benchmark string `json:"cis,omitempty"` // section of the CIS Kubernetes Benchmark
	Guide     string `json:"nsa,omitempty"` // topic of the hardening guide of the NSA and CISA
}

var origins = map[string]origin{
	"k8s_privileged_containers":    {"5.2.2", "podSecurity"},
	"k8s_host_namespaces":          {"5.2.3-5.2.5", "podSecurity"},
	"k8s_host_path_volumes":        {"5.2.12", "podSecurity"},
	"k8s_dangerous_capabilities":   {"5.2.8-5.2.9", "podSecurity"},
	"k8s_privilege_escalation":     {"5.2.6", "podSecurity"},
	"k8s_run_as_root":              {"5.2.7", "podSecurity"},
	"k8s_writable_root_filesystem": {"", "immutable"},
	"k8s_resource_limits":          {"", "resourcePolicies"},
	"k8s_seccomp_profile":          {"5.7.2", "podSecurity"},
	"k8s_service_account_token":    {"5.1.6", "authorization"},
	"k8s_default_namespace":        {"5.7.4", "networkSeparation"},
	"k8s_secrets_in_env":           {"5.4.1", "secrets"},
	"k8s_cluster_admin_bindings":   {"5.1.1", "authorization"},
	"k8s_rbac_wildcards":           {"5.1.3", "authorization"},
	"k8s_network_policies":         {"5.3.2", "networkSeparation"},
	"k8s_pod_security_admission":   {"5.2.1", "podSecurity"},
	"k8s_node_restriction":         {"", "authorization"},
}

type reference struct {
	origin
	Controls []bearing `json:"controls"`
}

type bearing struct {
	Framework string   `json:"frameworkId"`
	Name      string   `json:"framework"`
	IDs       []string `json:"ids"`
}

var references = func() map[string]reference {
	all := map[string]reference{}
	for _, id := range clusterCheckNames {
		r := reference{origins[id], []bearing{}}
		for _, f := range clusterFrameworks {
			for _, x := range f.ClusterChecks {
				if x.Check == id && len(x.Controls) > 0 {
					r.Controls = append(r.Controls, bearing{f.ID, f.Name, x.Controls})
				}
			}
		}
		all[id] = r
	}
	return all
}()

func (a *area) auditCluster(c *api.Call) error {
	k, err := cluster(c, c.Param("clusterId"))
	if err != nil {
		return err
	}
	found, err := a.inspect(c.Context(), c.Caller.Tenant, k, c.R.URL.Query().Get("refresh") == "1")
	if err != nil {
		return unreadable(err)
	}
	risks, err := acceptedRisks(c, onClusters, k.ID)
	if err != nil {
		return err
	}
	guarded, err := enforced(c, k.ID)
	if err != nil {
		return err
	}
	type standing struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Satisfied int    `json:"satisfied"`
		Partial   int    `json:"partial"`
		Failed    int    `json:"failed"`
		Assessed  int    `json:"assessed"`
	}
	checks, plain := risks.standing(found.value.checks, unchanged)
	all := make([]standing, len(clusterFrameworks))
	for i, f := range clusterFrameworks {
		at := assess(plain, f, f.ClusterChecks)
		all[i] = standing{f.ID, f.Name, at.Satisfied, at.Partial, at.Failed, at.Assessed}
	}
	return c.JSON(http.StatusOK, object{
		"cluster": object{"id": k.ID, "name": k.Name}, "checks": checks, "refs": references, "summary": sum(plain), "frameworks": all,
		"truncated": found.value.cut, "collectedAt": web.Time{Time: found.at}, "enforcedBy": guarded,
	})
}

// enforced returns the checks that an admission rule keeps from failing again,
// with that rule. It reads the settings, and not the cluster.
func enforced(c *api.Call, id string) (map[string]string, error) {
	guarded := map[string]string{}
	var rules object
	err := c.DB.QueryRow(c.Context(), `SELECT s.rules FROM k8s_policy_settings s JOIN k8s_infra_bricks b ON b.cluster_id = s.cluster_id AND b.tenant_id = s.tenant_id
		WHERE s.cluster_id = $1 AND s.tenant_id = $2 AND b.brick = 'kyverno' AND b.status = 'installed'`, id, c.Caller.Tenant).Scan(&rules)
	if errors.Is(err, pgx.ErrNoRows) {
		return guarded, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the admission rules of a cluster: %w", err)
	}
	for rule, check := range map[string]string{"require-resources": "k8s_resource_limits", "disallow-latest": "k8s_image_tags"} {
		if set := nestedObject(rules[rule]); set["enabled"] == true && set["mode"] == "Enforce" {
			guarded[check] = rule
		}
	}
	return guarded, nil
}

func (a *area) assessCluster(c *api.Call) error {
	k, err := cluster(c, c.Param("clusterId"))
	if err != nil {
		return err
	}
	found, err := a.inspect(c.Context(), c.Caller.Tenant, k, false)
	if err != nil {
		return unreadable(err)
	}
	risks, err := acceptedRisks(c, onClusters, k.ID)
	if err != nil {
		return err
	}
	_, plain := risks.standing(found.value.checks, unchanged)
	all := make([]assessment, len(clusterFrameworks))
	for i, f := range clusterFrameworks {
		all[i] = assess(plain, f, f.ClusterChecks)
	}
	return c.JSON(http.StatusOK, object{"data": all, "nodes": []nodeView{}})
}

// onCluster makes a route about one cluster of what a ledger does.
func onCluster(do func(c *api.Call, id string) error) func(*api.Call) error {
	return func(c *api.Call) error {
		k, err := cluster(c, c.Param("clusterId"))
		if err != nil {
			return err
		}
		return do(c, k.ID)
	}
}

func (a *area) startClusterReport(c *api.Call, frameworkID, id string) error {
	k, err := cluster(c, id)
	if err != nil {
		return err
	}
	f, known := findFramework(clusterFrameworks, frameworkID)
	if !known {
		return errNoFramework
	}
	looks, err := branding.ForReport(c)
	if err != nil {
		return err
	}
	risks, err := acceptedRisks(c, onClusters, k.ID)
	if err != nil {
		return err
	}
	name, tenant := cmp.Or(k.Name, k.ID), c.Caller.Tenant
	return a.begin(c, job{Framework: f.ID, Kind: "cluster", Target: k.ID, Name: k.Name}, func(ctx context.Context) (document, error) {
		found, err := a.inspect(ctx, tenant, k, false)
		if err != nil {
			var why unread
			if errors.As(err, &why) {
				return document{}, why
			}
			return document{}, a.unread(err)
		}
		_, plain := risks.standing(found.value.checks, clusterCheck.printed)
		return a.printPage(ctx, page{assessment: assess(plain, f, f.ClusterChecks), framework: f, looks: looks, kind: "Kubernetes cluster", target: name})
	})
}
