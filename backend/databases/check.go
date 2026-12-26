package databases

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/k8spolicies"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// The versions of Kubernetes, all 1.x, that the operator can run on, and those it is
// supported on.
const (
	leastMinor                    = 33
	supportedFrom, supportedUntil = 35, 37
)

// finding is something that is wrong with a platform, or that its provider should know.
type finding struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// report is what a look at a cluster found. It names everything at once.
type report struct {
	Problems []finding `json:"problems"`
	Warnings []finding `json:"warnings"`
	Nodes    int       `json:"nodes"`  // that take pods
	Hosts    int       `json:"hosts"`  // nodes of Proxmox under them, 0 when nobody knows
	Spread   bool      `json:"spread"` // the instances of a database stand on different ones
}

func (r *report) problem(code, format string, args ...any) {
	r.Problems = append(r.Problems, finding{code, fmt.Sprintf(format, args...)})
}

func (r *report) warn(code, format string, args ...any) {
	r.Warnings = append(r.Warnings, finding{code, fmt.Sprintf(format, args...)})
}

// look says what keeps a cluster from serving databases as the platform has it. It
// changes nothing.
func (p *platform) look(c *api.Call) (report, error) {
	r := report{Problems: []finding{}, Warnings: []finding{}}
	cl, err := k8s.Load(c, p.Cluster)
	if err != nil {
		return r, err
	}
	if err := p.inDatabase(c.Context(), c.DB, &r); err != nil {
		return r, err
	}
	if err := p.inBucket(c, &r); err != nil {
		return r, err
	}
	client, err := cl.Client()
	if err == nil {
		err = p.inCluster(c, cl, client, &r)
	}
	if err != nil {
		if c.Context().Err() != nil {
			return r, c.Context().Err()
		}
		c.Log.Warn("cannot look at a cluster for databases", "cluster", cl.ID, "error", err)
		r.problem("UNREACHABLE", "The cluster does not answer, so not all could be looked at")
	}
	return r, nil
}

func (p *platform) inDatabase(ctx context.Context, db k8s.Querier, r *report) error {
	var projects, others []string
	if err := db.QueryRow(ctx, `SELECT ARRAY(SELECT name FROM k8s_projects WHERE cluster_id = $1 ORDER BY name), ARRAY(SELECT name FROM database_platforms WHERE cluster_id = $1 AND id <> $2)`, p.Cluster, p.ID).Scan(&projects, &others); err != nil {
		return err
	}
	if len(projects) > 0 {
		r.problem("HAS_PROJECTS", "%s", hasProjects(projects))
	}
	if len(others) > 0 {
		r.problem("CLUSTER_TAKEN", "This cluster is the platform %s already", others[0])
	}
	return nil
}

func (p *platform) inBucket(c *api.Call, r *report) error {
	t, err := k8stargets.OfProvider(c, c.DB, p.Target)
	if refused, ok := err.(*api.Refusal); ok && refused.Status == http.StatusNotFound {
		r.problem("NO_BUCKET", "The provider has no such bucket")
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case t.Insecure:
		r.warn("BUCKET_PLAIN", "The backups go to the bucket without encryption on the way")
	case t.SkipVerify:
		r.problem("BUCKET_UNCHECKED", "The certificate of the bucket is not checked, and the backup tool has no way around that")
		return nil
	}
	users, err := t.Clusters(c.Context(), c.DB)
	if err != nil {
		return err
	}
	if len(users) > 0 {
		r.problem("BUCKET_IN_USE", "Velero or etcd write to this bucket: %s. Databases need one of their own", strings.Join(users, ", "))
	}
	if code := t.Check(c.Context(), k8s.Guard{}); code != "" {
		r.problem("BUCKET", "The bucket cannot be used: %s", code)
	}
	return c.Context().Err()
}

var digits = regexp.MustCompile(`^\d+`)

func (p *platform) inCluster(c *api.Call, cl *k8s.Cluster, client *k8s.Client, r *report) error {
	ctx := c.Context()
	version, err := client.Get(ctx, "/version")
	if err != nil {
		return err
	}
	major, minor := k8s.Text(version, "major"), k8s.Text(version, "minor")
	switch n, _ := strconv.Atoi(digits.FindString(minor)); { // some say “33+”
	case major != "1" || n < leastMinor:
		r.problem("KUBERNETES_TOO_OLD", "The cluster runs Kubernetes %s.%s, and databases need 1.%d or newer", major, minor, leastMinor)
	case n < supportedFrom || n > supportedUntil:
		r.warn("KUBERNETES_UNTESTED", "The cluster runs Kubernetes %s.%s. The operator is supported on 1.%d to 1.%d", major, minor, supportedFrom, supportedUntil)
	}

	wrong, err := k8sbricks.DatabaseProblems(c, cl, p.Addresses)
	if err != nil {
		return err
	}
	for _, w := range wrong {
		code, reason, what := k8sbricks.Said(w)
		r.problem(strings.ToUpper(code), "%s", strings.ReplaceAll(cmp.Or(addOnWords[reason], addOnWords[code], "The cluster cannot take what databases need: "+code), "{}", what))
	}

	if p.Addresses.Pool != "" && len(wrong) == 0 {
		if _, sure, err := k8sbricks.MetalLBKnows(ctx, client); err != nil {
			return err
		} else if !sure {
			r.warn("METALLB_UNKNOWN", "Nobody can tell which version of MetalLB the cluster has. Before 0.14.9 it gives databases no address from this pool, and they are not made then")
		}
	}

	if err := p.inStorage(c, cl, client, r); err != nil {
		return err
	}

	nodes, err := client.All(ctx, "/api/v1/nodes", nil)
	if err != nil {
		return err
	}
	r.hosts(nodes.Items)
	if slices.Contains(p.Instances, 3) {
		switch {
		case r.Nodes < 3:
			r.problem("TOO_FEW_NODES", "Three instances need three nodes that take pods, and the cluster has %d", r.Nodes)
		case r.Hosts < 3:
			r.warn("ON_FEW_HOSTS", "The nodes are not known to stand on three Proxmox nodes. If one of those is off, a database can lose more than one instance")
		}
	}

	rules, err := k8spolicies.Load(ctx, c.DB, &cl.Row)
	if err != nil {
		return err
	}
	var refusing []string
	for _, id := range k8spolicies.Rules {
		if rule := rules.Rules[id]; rule.Enabled && rule.Mode == k8spolicies.Enforce {
			refusing = append(refusing, id)
		}
	}
	if len(refusing) > 0 {
		r.warn("RULES", "Rules of this cluster can refuse the pods of databases: %s", strings.Join(refusing, ", "))
	}
	return nil
}

// addOnWords says in words what keeps the add-on for databases out of a cluster, by the
// code or its reason. {} is what stands in the way.
var addOnWords = map[string]string{
	"no_metallb":      "MetalLB is not in the cluster. Install it from the page of the add-ons first",
	"present_foreign": "Somebody else installed CloudNativePG, or the cluster has databases that ProxCenter did not make",
	"pool_required":   "Others installed MetalLB. Name one of its pools",
	"unknown_pool":    "MetalLB has no such pool",
	"metallb_too_old": "This MetalLB is older than 0.14.9, so it does not know how a database asks for a pool, and would give it any address. Update it first",
	"range_required":  "Name the addresses that databases get",
	"invalid_range":   "This is no range of up to 256 IPv4 addresses, such as 10.20.0.0/26",
	"range_conflict":  "These addresses cannot be used",
	"invalid_subnet":  "This is no network of the addresses, such as 10.20.0.0/24",
	"outside_subnet":  "The addresses are not in their network",
	"reserved":        "{} belongs to a node, the API server, the gateway or the network itself",
	"in_use":          "MetalLB gives some of these addresses to other Services",
	"in_use_by":       "These clusters hand out some of the addresses already: {}",
	"address_in_use":  "A database has the address {}, which is not in this range",
}

// takesPods reports whether a node is there for any pod.
func takesPods(node any) bool {
	if k8s.True(node, "spec", "unschedulable") || slices.ContainsFunc(k8s.Items(node, "spec", "taints"), func(t any) bool { return k8s.Text(t, "effect") != "PreferNoSchedule" }) {
		return false
	}
	return ready(node)
}

// ready reports whether a node or a pod has the condition Ready.
func ready(o any) bool {
	return slices.ContainsFunc(k8s.Items(o, "status", "conditions"), func(c any) bool { return k8s.Text(c, "type") == "Ready" && k8s.Text(c, "status") == "True" })
}

// hosts counts the nodes that take pods, and the nodes of Proxmox under them.
func (r *report) hosts(nodes []any) {
	zones := map[string]bool{}
	for _, n := range nodes {
		if takesPods(n) {
			r.Nodes++
			zones[k8s.Text(n, "metadata", "labels", k8sinfra.ZoneLabel)] = true
		}
	}
	// Kubernetes puts no pod on a node without the label once a pod asks for it.
	if !zones[""] {
		r.Hosts, r.Spread = len(zones), len(zones) > 1
	}
}

func (p *platform) inStorage(c *api.Call, cl *k8s.Cluster, client *k8s.Client, r *report) error {
	class, err := client.Get(c.Context(), k8s.Path("/apis/storage.k8s.io/v1/storageclasses", p.StorageClass))
	if k8s.IsNotFound(err) {
		r.problem("NO_STORAGE_CLASS", "The cluster has no storage class %s", p.StorageClass)
		return nil
	}
	if err != nil {
		return err
	}
	if !k8s.True(class, "allowVolumeExpansion") {
		r.problem("STORAGE_CANNOT_GROW", "Volumes of the storage class %s cannot grow", p.StorageClass)
	}
	if keeps := k8s.Text(class, "reclaimPolicy"); keeps != "" && keeps != "Delete" {
		r.problem("STORAGE_KEEPS_VOLUMES", "Volumes of the storage class %s stay when their database goes", p.StorageClass)
	}
	storage := k8s.Text(class, "parameters", "storage")
	if k8s.Text(class, "provisioner") != k8sinfra.Driver || storage == "" {
		return nil
	}
	id, err := k8sinfra.IdentityOf(c.Context(), c.DB, &cl.Row)
	if err != nil || id == nil {
		return err
	}
	shared, kind, err := c.Clusters().StorageShared(c.Context(), id.Connection, storage)
	switch {
	case err != nil:
		c.Log.Warn("cannot look at the storage of databases", "connection", id.Connection, "storage", storage, "error", err)
		r.warn("STORAGE_UNKNOWN", "Proxmox did not say whether every node reaches the storage %s", storage)
	case !tenant.SharedStorage(shared, kind):
		r.warn("STORAGE_ON_ONE_NODE", "Only one Proxmox node has a volume of the storage %s. A database with one instance stands still while that node is off", storage)
	}
	return nil
}

// spaces are the namespaces that databases of a platform had, and that nothing needs
// any more.
type space struct{ Cluster, Namespace, UID string }

// takeSpaces forgets the namespaces of a platform, or of one virtual datacenter in it.
func takeSpaces(ctx context.Context, tx pgx.Tx, platform, vdc string) ([]space, error) {
	rows, err := tx.Query(ctx, `DELETE FROM database_spaces WHERE platform_id = $1 AND $2 IN ('', vdc_id) RETURNING cluster_id, namespace, coalesce(uid, '')`, platform, vdc)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[space])
}

// sweep deletes empty namespaces, and names those that stay. One goes only with our
// label and the identifier that was stored for it, and when it has no database and no
// volume: a restored database of ProxCenter can have forgotten one.
func sweep(c *api.Call, spaces []space) (left []string) {
	left = []string{}
	ctx := context.WithoutCancel(c.Context()) // the rows are gone, so nobody would come back
	for _, s := range spaces {
		if err := s.remove(ctx, c); err != nil && !k8s.IsNotFound(err) {
			c.Log.Warn("a namespace of databases stays", "cluster", s.Cluster, "namespace", s.Namespace, "error", err)
			left = append(left, s.Namespace)
		}
	}
	return left
}

func (s space) remove(ctx context.Context, c *api.Call) error {
	cl, err := k8s.Load(c, s.Cluster)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return err
	}
	path := k8s.Path("/api/v1/namespaces", s.Namespace)
	have, err := client.Get(ctx, path)
	if err != nil {
		return err
	}
	if !k8s.Ours(have) || s.UID == "" || k8s.Text(have, "metadata", "uid") != s.UID {
		return k8s.ErrNotOurs
	}
	for _, held := range []string{k8s.Path(cnpg, s.Namespace, "clusters"), path + "/persistentvolumeclaims"} {
		all, err := client.List(ctx, held, nil)
		if err != nil && !k8s.IsNotFound(err) {
			return err
		}
		if len(all.Items) > 0 {
			return fmt.Errorf("it still has %s, which nobody knows", k8s.Name(all.Items[0]))
		}
	}
	_, err = client.Send(ctx, http.MethodDelete, path, k8s.Object{"preconditions": k8s.Object{"uid": s.UID}}, "")
	return err
}
