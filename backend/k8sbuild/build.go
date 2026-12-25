// Package k8sbuild builds k3s clusters on machines it makes in Proxmox, and looks
// after them: workers, versions and etcd. See docs/kubernetes-build.md.
//
//   - layout.go is what a cluster is to look like, and its checks
//   - machines.go makes machines from a cloud image, and destroys them
//   - k3s.go has the scripts that run on them, and what they are given
//   - build.go has the routes and the run that builds a cluster
//   - workers.go, upgrade.go and etcd.go change a cluster that was built
//
// Every machine carries an identifier that the run chose and stored before it made
// the machine. Only a machine that still has it, with its number and its name, is
// ever stopped or destroyed.
//
// The rows are k8s_builds, one for each cluster, and k8s_machines. The key to the
// machines and the token of the cluster are encrypted in the first.
package k8sbuild

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8setcd"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/outside"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const clusters = "/api/v1/k8s/clusters"
	const one = clusters + "/{id}"
	row := func(kind, param, action string) *audit.Route {
		return &audit.Route{Category: "k8s", ResourceType: kind, ResourceParam: param, Action: action, OmitRequestBody: true}
	}
	k.Path(clusters+"/provision", map[string]api.Route{"POST": {Do: build, Token: "k8s-provision-create", Audit: row("kubernetesCluster", "", "create")}})
	k.Path("/api/v1/k8s/versions", map[string]api.Route{"GET": {Do: showVersions}})
	k.Path("/api/v1/k8s/places", map[string]api.Route{"GET": {Do: showPlaces}})
	k.Path(one+"/workers", map[string]api.Route{
		"GET":    {Do: showWorkers, Token: "k8s-cluster-workers-get"},
		"POST":   {Do: addWorkers, Token: "k8s-cluster-workers", Audit: row("kubernetesWorkers", "id", "create")},
		"DELETE": {Do: removeWorker, Audit: row("kubernetesWorkers", "id", "delete")},
	})
	k.Path(one+"/upgrade", map[string]api.Route{
		"GET":  {Do: showUpgrade, Token: "k8s-cluster-upgrade-get"},
		"POST": {Do: upgrade, Token: "k8s-cluster-upgrade", Audit: row("kubernetesCluster", "id", "upgrade")},
	})
	snapshots := row("kubernetesEtcdSnapshot", "id", "")
	k.Path(one+"/etcd", map[string]api.Route{"GET": {Do: k8setcd.Show}, "PUT": {Do: saveEtcd, Audit: row("kubernetesEtcdSettings", "id", "update")}})
	k.Path(one+"/etcd/snapshot", map[string]api.Route{"POST": {Do: takeSnapshot, Audit: snapshots}, "DELETE": {Do: deleteSnapshot, Audit: snapshots}})
	k.Path(one+"/etcd/restore", map[string]api.Route{"POST": {Do: restoreSnapshot, Audit: snapshots}})
	k.Path(one+"/etcd/rebuild", map[string]api.Route{"POST": {Do: rebuild, Audit: snapshots}})

	e := k8sruns.Of(k)
	e.Add("build", k8sruns.Kind{Do: doBuild, Undo: undoBuild, Resumes: true, May: mayBuild})
	e.Add("workers", k8sruns.Kind{Do: doWorkers, Undo: undoWorkers, Resumes: true, May: mayWork("vm.create", "vm.delete")})
	e.Add("worker-gone", k8sruns.Kind{Do: doRemove, Resumes: true, May: mayWork("vm.delete", "")})
	e.Add("upgrade", k8sruns.Kind{Do: doUpgrade, Resumes: true, May: mayWork("", "")})
	e.Add("etcd", k8sruns.Kind{Do: doEtcd, Resumes: true, May: mayEtcd})
	e.Add("rebuild", k8sruns.Kind{Do: doRebuild, Resumes: true, May: mayRebuild})
}

// Network is how the server reaches the machines. A test changes it.
type Network struct {
	SSH func(address string) (host string, port int)
	API func(address string) string // of the API server
	// Taken reports whether something has an address already.
	Taken func(ctx context.Context, address string) bool
	// Pause is between two looks at something that takes a while.
	Pause time.Duration
}

// NetworkOf returns the one of a server.
func NetworkOf(k *api.Kit) *Network {
	return api.Shared(k, func() *Network {
		return &Network{SSH: func(address string) (string, int) { return address, 22 }, API: func(address string) string { return "https://" + address + ":6443" },
			Taken: taken, Pause: 5 * time.Second}
	})
}

func bad(code string) error { return api.Refuse(http.StatusBadRequest, code) }

func conflict(code string) error { return api.Refuse(http.StatusConflict, code) }

func refuse(status int, code string, more map[string]any) error {
	body := map[string]any{"error": code}
	for k, v := range more {
		body[k] = v
	}
	return &api.Refusal{Status: status, Body: body}
}

func isRefusal(err error) (*api.Refusal, bool) { return errors.AsType[*api.Refusal](err) }

// provisions checks that a caller may make and destroy machines for clusters on a
// connection.
func provisions(c *api.Call, connection string, permissions ...string) error {
	if err := c.CanGlobally(k8s.Provision); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	// Their networks and limits need rules of their own.
	if infra.Kind == tenant.IaaS {
		return api.Refuse(http.StatusForbidden, "tenant_vdc_unsupported")
	}
	if ids, all := infra.Connections(); !all && !ids.Has(connection) {
		return api.Refuse(http.StatusNotFound, "connection_not_found")
	}
	for _, p := range permissions {
		if p == "" {
			continue
		}
		if err := c.Can(p, authz.Connection(connection)); err != nil {
			return err
		}
	}
	return nil
}

// secrets are what the machines of a cluster share. Never log them.
type secrets struct {
	Key   string `json:"key"`   // the private key to sign in with
	Token string `json:"token"` // with which nodes join
}

// firstKeys are the host keys of machines that were not started yet, by name.
type firstKeys map[string]keyPair

func build(c *api.Call) error {
	var l Layout
	if err := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 1<<20)).Decode(&l); err != nil {
		return bad("invalid_request")
	}
	if err := provisions(c, l.Connection, "vm.create", "vm.delete"); err != nil {
		return err
	}
	if err := l.check(); err != nil {
		return err
	}
	// The storage driver gets a user in Proxmox.
	for _, a := range l.AddOns {
		if a.Brick == "csi" {
			if err := c.Can("connection.manage", authz.Connection(l.Connection)); err != nil {
				return api.Refuse(http.StatusForbidden, "connection_manage_required")
			}
		}
	}
	if l.Version == "" {
		all, err := versions(c.Context(), outside.Of(c.Kit))
		if err != nil {
			return api.Refuse(http.StatusBadGateway, "releases_unreachable")
		}
		l.Version = all.Stable
	}
	sum, err := checksum(c.Context(), outside.Of(c.Kit), l.Version)
	if err != nil {
		return err
	}
	l.Sum = sum
	var taken bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM kubernetes_clusters WHERE tenant_id = $1 AND lower(name) = $2) OR EXISTS (SELECT 1 FROM k8s_builds WHERE tenant_id = $1 AND name = $2)`,
		c.Caller.Tenant, l.Name).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return conflict("cluster_name_taken")
	}
	if err := l.fits(c); err != nil {
		return err
	}

	key, err := newKey("proxcenter-" + l.Name)
	if err != nil {
		return err
	}
	sealed, err := seal(c, secrets{key.Private, word(24)})
	if err != nil {
		return err
	}
	l.Login = key.Public
	hosts, err := newHostKeys(l.names())
	if err != nil {
		return err
	}
	id := ids.UUID()
	_, err = k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: id, Kind: "build", Title: "Build the cluster " + l.Name, Target: l.Name, Lock: "build:" + c.Caller.Tenant + "/" + l.Name, Plan: l, Secret: hosts, Steps: []k8sruns.Step{
		{Key: "check", Title: "Look at the nodes, storages and addresses"}, {Key: "image", Title: "Get the image"}, {Key: "machines", Title: "Make " + count(len(l.Machines), "machine")},
		{Key: "boot", Title: "Wait until the machines have started"}, {Key: "first", Title: "Start k3s on the first server"}, {Key: "join", Title: "Let the other machines join"},
		{Key: "register", Title: "Add the cluster to ProxCenter"}, {Key: "addons", Title: "Begin with the add-ons"},
	}}, func(tx pgx.Tx) error {
		kept := l
		kept.AddOns, kept.Machines = nil, nil // the machines have rows of their own
		if _, err := tx.Exec(c.Context(), `INSERT INTO k8s_builds (id, tenant_id, connection_id, name, layout, secret_enc, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			id, c.Caller.Tenant, l.Connection, l.Name, kept, sealed, time.Now().UTC()); err != nil {
			return err
		}
		return plan(c.Context(), tx, id, id, &l, l.Machines)
	})
	if p, ok := errors.AsType[*pgconn.PgError](err); ok && p.Code == "23505" && p.ConstraintName != "k8s_runs_lock_key" {
		if strings.Contains(p.ConstraintName, "vmid") {
			return conflict("vmid_taken")
		}
		return conflict("cluster_name_taken")
	}
	if err != nil {
		return err
	}
	if err := k8s.Record(c, audit.Entry{Action: "create", ResourceType: "kubernetesCluster", ResourceID: id, ResourceName: l.Name, Details: map[string]any{
		"connectionId": l.Connection, "version": l.Version, "machines": l.names(), "run": id}}); err != nil {
		return err
	}
	return k8sruns.Started(c, id)
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

func seal(c *api.Call, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return c.Keys.Encrypt(string(raw))
}

func mayBuild(c *api.Call, v *k8sruns.View, undo bool) error {
	var connection string
	if err := c.DB.QueryRow(c.Context(), `SELECT connection_id FROM k8s_builds WHERE id = $1 AND tenant_id = $2`, v.ID, c.Caller.Tenant).Scan(&connection); err != nil {
		if errors.Is(err, pgx.ErrNoRows) { // the cluster is gone, and only the log is left
			return c.CanGlobally(k8s.Provision)
		}
		return err
	}
	if undo {
		return provisions(c, connection, "vm.delete")
	}
	return provisions(c, connection, "vm.create", "vm.delete")
}

func doBuild(r *k8sruns.Run, step string) error {
	s, err := open(r, r.ID)
	if err != nil {
		return err
	}
	switch step {
	case "check":
		return s.look()
	case "image":
		return s.images(s.machines)
	case "machines":
		return s.make(s.machines)
	case "boot":
		return s.boot(s.machines)
	case "first":
		return s.first()
	case "join":
		return s.join(s.machines)
	case "register":
		return s.register()
	case "addons":
		return s.addOns()
	}
	return fmt.Errorf("no step %q", step)
}

// undoBuild takes back what the run made: the cluster in ProxCenter and the
// machines. The image stays, because other clusters use it.
func undoBuild(r *k8sruns.Run, step string) error {
	if step != "register" && step != "machines" { // the others make nothing that stays
		return nil
	}
	s, err := open(r, r.ID)
	if errors.Is(err, errNoRecord) { // an earlier try got to the end
		return nil
	}
	if err != nil {
		return err
	}
	switch step {
	case "register":
		if s.cluster == "" {
			return nil
		}
		return pgx.BeginFunc(r.Through(), r.DB, func(tx pgx.Tx) error {
			// The build keeps its machines until they are gone.
			for _, sql := range []string{`UPDATE k8s_builds SET cluster_id = NULL WHERE id = $1`, `UPDATE k8s_runs SET cluster_id = NULL WHERE id = $1`, `DELETE FROM kubernetes_clusters WHERE provisioning_run_id = $1`} {
				if _, err := tx.Exec(r.Through(), sql, r.ID); err != nil {
					return err
				}
			}
			return nil
		})
	case "machines":
		if err := s.destroy(s.machines); err != nil {
			return err
		}
		_, err := r.DB.Exec(r.Through(), `DELETE FROM k8s_builds WHERE id = $1`, r.ID)
		return err
	}
	return nil
}

// look checks what may have changed since the request, and what takes longer:
// whether the nodes run, and whether something has the addresses already.
func (s *site) look() error {
	if slices.ContainsFunc(s.machines, func(m *machine) bool { return m.State != planned }) {
		return nil
	}
	nodes, err := s.nodes()
	if err != nil {
		return err
	}
	for _, m := range s.machines {
		if !nodes[m.Node] {
			return fmt.Errorf("the node %s is not online", m.Node)
		}
	}
	addresses := []string{}
	for _, m := range s.machines {
		addresses = append(addresses, m.Address)
	}
	if s.layout.VIP != "" {
		addresses = append(addresses, s.layout.VIP)
	}
	if used := s.answering(addresses); len(used) > 0 {
		return fmt.Errorf("something has %s already", strings.Join(used, ", "))
	}
	s.Say("The nodes are online, and nothing answers on the addresses.")
	return nil
}

// register makes an account for ProxCenter in the new cluster, and adds the
// cluster with it.
func (s *site) register() error {
	if s.cluster != "" {
		return nil
	}
	first := s.servers()[0]
	var token, ca string
	err := s.on(first, func(m *onMachine) error {
		if _, err := m.do(kubectl, accountManifest, "apply", "-f", "-"); err != nil {
			return err
		}
		err := s.Until(time.Minute, s.net.Pause, "the cluster did not make a token", func() (bool, error) {
			out, err := m.do(kubectl, "", "-n", "kube-system", "get", "secret", account, "-o", "jsonpath={.data.token}")
			token = decode(out)
			return token != "", err
		})
		if err != nil {
			return err
		}
		ca, err = m.do(readCA, "")
		return err
	})
	if err != nil {
		return err
	}
	s.Hide(token)
	address := first.Address
	if s.layout.VIP != "" {
		address = s.layout.VIP
	}
	cred := k8s.Credential{Server: s.net.API(address), CA: ca, Kind: k8s.Token, Secret: token, Context: "default"}
	client, err := k8s.Connect(cred)
	if err != nil {
		return err
	}
	defer client.Close()
	var nodes k8s.List
	err = s.Until(time.Minute, s.net.Pause, "the API server did not answer", func() (bool, error) {
		nodes, err = client.List(s.Context(), "/api/v1/nodes", url.Values{"limit": {"500"}})
		return err == nil, nil
	})
	if err != nil {
		return fmt.Errorf("%w: ProxCenter must reach %s", err, cred.Server)
	}
	ready := 0
	for _, n := range nodes.Items {
		if nodeReady(n) {
			ready++
		}
	}
	sealed, err := s.Keys.Encrypt(token)
	if err != nil {
		return err
	}
	id, now := ids.CUID(), time.Now().UTC()
	err = pgx.BeginFunc(s.Through(), s.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(s.Through(), `INSERT INTO kubernetes_clusters (id, tenant_id, name, distro, source, context_name, api_server_url, ca_data_pem, insecure_skip_tls_verify, credential_enc, credential_type,
				proxmox_connection_id, provisioning_run_id, version, health_state, health_detail, last_health_at, last_success_at, created_by, credential_updated_at, created_at, updated_at)
			VALUES ($1, $2, $3, 'k3s', 'deployed', 'default', $4, $5, false, $6, 'token', $7, $8, $9, 'healthy', $10, $11, $11, nullif($12, ''), $11, $11, $11)`,
			id, s.Caller.Tenant, s.layout.Name, cred.Server, cred.CA, sealed, s.layout.Connection, s.build, s.layout.Version, k8s.Nodes{Ready: ready, Total: len(nodes.Items)}, now, s.Caller.UserID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(s.Through(), `UPDATE k8s_builds SET cluster_id = $2 WHERE id = $1`, s.build, id); err != nil {
			return err
		}
		for _, m := range s.machines {
			if err := recorded(s.Through(), tx, id, m); err != nil {
				return err
			}
		}
		return s.Belongs(tx, id)
	})
	if p, ok := errors.AsType[*pgconn.PgError](err); ok && p.Code == "23505" {
		return fmt.Errorf("a cluster with the name “%s” was added meanwhile. Rename it, then continue", s.layout.Name)
	}
	if err != nil {
		return err
	}
	s.Say("The cluster has %d of %d nodes ready.", ready, len(nodes.Items))
	return nil
}

// recorded notes which machine is behind a node.
func recorded(ctx context.Context, tx pgx.Tx, cluster string, m *machine) error {
	_, err := tx.Exec(ctx, `INSERT INTO kubernetes_cluster_nodes (id, cluster_id, node_name, connection_id, vmid, "createdAt") VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
		ids.CUID(), cluster, m.Name, m.Connection, m.VMID, time.Now().UTC())
	return err
}

// addOns begins with what was chosen. The cluster is there by now, so one that
// cannot begin is only told.
func (s *site) addOns() error {
	var l Layout
	if err := s.Plan(&l); err != nil {
		return err
	}
	for _, a := range l.AddOns {
		id, err := k8sbricks.Install(s.Call, s.Cluster, a)
		if err != nil {
			s.Warn("%s was not installed: %s. Try it from the page of the add-ons.", a.Brick, said(err))
			continue
		}
		s.Say("Began with %s, as the run %s.", a.Brick, id)
	}
	return nil
}

// said is an error in one line.
func said(err error) string {
	if r, ok := isRefusal(err); ok {
		if raw, bad := json.Marshal(r.Body); bad == nil {
			return string(raw)
		}
	}
	return k8sruns.Words(err)
}

var versionForm = regexp.MustCompile(`^v1\.(\d{1,3})\.(\d{1,3})\+k3s(\d{1,3})$`)

type release struct{ minor, patch, build int }

func parseVersion(s string) (v release, ok bool) {
	m := versionForm.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	v.minor, _ = strconv.Atoi(m[1])
	v.patch, _ = strconv.Atoi(m[2])
	v.build, _ = strconv.Atoi(m[3])
	return v, true
}

func (a release) compare(b release) int {
	return slices.Compare([]int{a.minor, a.patch, a.build}, []int{b.minor, b.patch, b.build})
}

// offered are the versions of k3s.
type offered struct {
	Stable string   `json:"stable"`
	Latest string   `json:"latest"`
	All    []string `json:"versions"` // the newest patch of each minor version, the newest first
}

func versions(ctx context.Context, web *outside.Web) (offered, error) {
	raw, _, err := web.Get(ctx, "https://update.k3s.io/v1-release/channels", nil, 1<<20)
	if err != nil {
		return offered{}, err
	}
	var list struct {
		Data []struct{ Name, Latest string }
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return offered{}, err
	}
	out := offered{All: []string{}}
	for _, d := range list.Data {
		if _, ok := parseVersion(d.Latest); !ok {
			continue
		}
		switch d.Name {
		case "stable":
			out.Stable = d.Latest
		case "latest":
			out.Latest = d.Latest
		}
		if !slices.Contains(out.All, d.Latest) {
			out.All = append(out.All, d.Latest)
		}
	}
	slices.SortFunc(out.All, func(a, b string) int {
		x, _ := parseVersion(a)
		y, _ := parseVersion(b)
		return y.compare(x)
	})
	if out.Stable == "" {
		return out, errors.New("the list of k3s versions names no stable one")
	}
	return out, nil
}

// releaseAt is where a file of a k3s release is.
func releaseAt(version, file string) string {
	return "https://github.com/k3s-io/k3s/releases/download/" + strings.ReplaceAll(version, "+", "%2B") + "/" + file
}

var sumLine = regexp.MustCompile(`(?m)^([0-9a-f]{64})  k3s$`)

// checksum returns the SHA-256 of the k3s program of a version, as its release
// tells.
func checksum(ctx context.Context, web *outside.Web, version string) (string, error) {
	raw, _, err := web.Get(ctx, releaseAt(version, "sha256sum-amd64.txt"), nil, 1<<20)
	if e, ok := errors.AsType[*outside.StatusError](err); ok && e.Status == http.StatusNotFound {
		return "", bad("unknown_version")
	}
	if err != nil {
		return "", api.Refuse(http.StatusBadGateway, "releases_unreachable")
	}
	m := sumLine.FindSubmatch(raw)
	if m == nil {
		return "", bad("unknown_version")
	}
	return string(m[1]), nil
}

func showVersions(c *api.Call) error {
	if err := c.CanGlobally(k8s.Provision); err != nil {
		return err
	}
	all, err := versions(c.Context(), outside.Of(c.Kit))
	if err != nil {
		return api.Refuse(http.StatusBadGateway, "releases_unreachable")
	}
	return c.JSON(http.StatusOK, map[string]any{"data": all})
}
