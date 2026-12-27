// Package portaltest runs the whole server for the tests of the portal: with a
// tenant that has two virtual datacenters on a stand-in cluster, with one person
// for each role, and with others who must see nothing of it. A test goes through
// the pages as a person does, with a browser that knows only what a page says.
//
//	func TestPublicAddressesPage(t *testing.T) {
//		s := portaltest.New(t)
//		s.Exec(`INSERT INTO public_pools …`)
//		admin := s.As(portaltest.Admin)
//		page := admin.Open("/portal/public-ips").Has("203.0.113.10")
//		page.Press("Take one", "note", "for the shop").Has("The address is yours.")
//		s.As(portaltest.Viewer).Open("/portal/public-ips").Lacks("Take one")
//	}
//
// Every page is checked with uitest, for the headers all pages have, and that no
// form leads to another site. A mistake of a page that the portal writes into its
// log, such as a route that is not in its list, fails the test too.
//
// Such a test is in the package portal_test, because this one imports the portal.
package portaltest

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// The people. Each is their id, and Mail their address.
const (
	Admin    = "admin"    // Tenant Admin of Acme
	Operator = "operator" // Tenant Operator of Acme
	Viewer   = "viewer"   // Tenant Viewer of Acme
	OneVDC   = "one"      // Tenant Admin, only in the virtual datacenter Production of Acme
	Neighbor = "neighbor" // Tenant Admin of Beta, on the same cluster
	Owner    = "owner"    // Tenant Admin of Racks, which has a cluster of its own
	Provider = "provider" // Provider Admin
	Root     = "root"     // super admin
)

// Password is that of everybody.
const Password = "correct horse battery"

// The virtual datacenters, by their ids. Their pools are called alike. A tenant has
// at most one on each cluster.
const (
	Production = "production" // of Acme, on Lab
	Staging    = "staging"    // of Acme, on Far
	Beta       = "beta"       // of Beta, on Lab
)

// Mail returns the address somebody signs in with.
func Mail(who string) string { return who + "@example.test" }

// hash is worked out once, because it takes its time.
var hash = sync.OnceValue(func() string { return signin.HashPassword(Password) })

// Stage is the server with everything around it.
type Stage struct {
	*testing.T
	URL string
	// Kit is what the routes are built on, for what a test cannot do as a person.
	Kit *api.Kit
	// Lab and Far are the clusters of the provider, with the connections "lab" and
	// "far". Lab has the node pve1 and the machines 100 (web-01, runs) and 101
	// (db-01, off) and the container 102 (cache-01, runs) of Production, and 200
	// (secret-01) of Beta. Far has the node far1 and the machine 110 (test-01) of
	// Staging. Each machine is in the pool of its virtual datacenter. Racks belongs
	// to the tenant of that name.
	Lab, Far, Racks *lab.Cluster
	// Backups is the Backup Server, with the connection "backups". Vaults has the
	// backups of each virtual datacenter: a namespace there, which its cluster has as
	// the storage "vault-production" and so on.
	Backups *lab.BackupServer
	Vaults  map[string]*lab.Vault

	log *journal
}

// New starts a server. Settings are names and values, in turns. The jobs in the
// background do not run, see Background.
func New(t *testing.T, settings ...string) *Stage {
	t.Helper()
	web := httptest.NewUnstartedServer(nil)
	s := &Stage{T: t, URL: "http://" + web.Listener.Addr().String()}
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "NEXTAUTH_URL": s.URL, "PROXCENTER_DATA_DIR": t.TempDir()}
	for i := 0; i+1 < len(settings); i += 2 {
		env[settings[i]] = settings[i+1]
	}
	db := pgtest.New(t)
	if err := seed.Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	s.log = &journal{t: t, to: slog.NewTextHandler(t.Output(), nil)}
	t.Cleanup(s.log.end)
	srv, err := server.New(server.Config{Getenv: func(name string) string { return env[name] }, Version: "test"}, db, slog.New(s.log))
	if err != nil {
		t.Fatal(err)
	}
	s.Kit = srv.Kit()
	if err := s.Kit.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	web.Config.Handler = srv
	web.Start()
	t.Cleanup(func() { web.CloseClientConnections(); web.Close(); srv.Close() })
	s.fill()
	return s
}

// Run is a part of a test, on the same server.
func (s *Stage) Run(name string, f func(*Stage)) {
	s.T.Run(name, func(t *testing.T) {
		part := *s
		part.T = t
		f(&part)
	})
}

// Background runs the jobs of the server until the test ends.
func (s *Stage) Background() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	kit := s.Kit
	go func() { defer close(done); kit.Run(ctx) }()
	s.Cleanup(func() { cancel(); <-done })
}

// Exec runs statements in the database.
func (s *Stage) Exec(statements ...string) {
	s.Helper()
	apitest.Exec(s.T, s.Kit, statements...)
}

// Count returns the number that a query gives.
func (s *Stage) Count(sql string) (n int) {
	s.Helper()
	if err := s.Kit.DB.QueryRow(context.WithoutCancel(s.Context()), sql).Scan(&n); err != nil {
		s.Fatal(err)
	}
	return n
}

func (s *Stage) fill() {
	s.Helper()
	s.Backups = lab.NewBackupServer(s.T, "main")
	s.Vaults = map[string]*lab.Vault{Production: s.Backups.Vault(Production), Staging: s.Backups.Vault(Staging), Beta: s.Backups.Vault(Beta)}
	s.Lab = lab.New(s.T, "pve1", map[string]*lab.Vault{"vault-production": s.Vaults[Production], "vault-beta": s.Vaults[Beta]})
	s.Far, s.Racks = lab.New(s.T, "far1", map[string]*lab.Vault{"vault-staging": s.Vaults[Staging]}), lab.New(s.T, "rack1", nil)
	put := func(c *lab.Cluster, id int, pool, name, status string) {
		c.Put(id, lab.Guest{Kind: "qemu", Status: status, Pool: pool, Config: map[string]any{
			"name": name, "cores": 2, "sockets": 1, "memory": "2048", "ostype": "l26", "agent": "1", "smbios1": fmt.Sprintf("uuid=00000000-0000-4000-8000-%012d", id), "boot": "order=scsi0",
			"scsi0": fmt.Sprintf("disks:vm-%d-disk-0,size=20G", id), "net0": fmt.Sprintf("virtio=BC:24:11:00:00:%02d,bridge=%s,firewall=1", id%100, map[string]string{Production: "front", Staging: "back", Beta: "hidden"}[pool])}})
	}
	s.Lab.Pools(Production, Beta)
	s.Far.Pools(Staging)
	put(s.Lab, 100, Production, "web-01", "running")
	put(s.Lab, 101, Production, "db-01", "stopped")
	s.Lab.Put(102, lab.Guest{Kind: "lxc", Status: "running", Pool: Production, Config: map[string]any{
		"hostname": "cache-01", "cores": 1, "memory": 512, "swap": 512, "ostype": "debian", "rootfs": "disks:vm-102-disk-0,size=4G", "net0": "name=eth0,bridge=front,hwaddr=BC:24:11:00:01:02,ip=10.20.0.12/24,gw=10.20.0.1,firewall=1"}})
	put(s.Lab, 200, Beta, "secret-01", "running")
	put(s.Far, 110, Staging, "test-01", "stopped")
	for i, vnet := range []string{"front", "back", "hidden"} {
		c, zone := []*lab.Cluster{s.Lab, s.Far, s.Lab}[i], []string{"zprod", "zstag", "zbeta"}[i]
		c.Stage("zones", zone, map[string]any{"type": "vxlan", "peers": "10.0.0.2"})
		c.Stage("vnets", vnet, map[string]any{"zone": zone, "tag": 101 + i})
		c.Stage("subnets", fmt.Sprintf("%s-10.20.%d.0-24", zone, i), map[string]any{"vnet": vnet, "type": "subnet", "gateway": fmt.Sprintf("10.20.%d.1", i)})
		c.Settle()
	}
	s.Exec(`UPDATE security_policies SET login_max_failed_attempts = 5, login_ip_max_failed_attempts = 50, login_lockout_duration_minutes = 15, login_trusted_proxies = 1`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES
			('acme', 'acme', 'Acme GmbH', 'iaas', now(), now()), ('beta', 'beta', 'Beta AG', 'iaas', now(), now()), ('racks', 'racks', 'Racks Ltd', 'msp', now(), now())`)
	apitest.Connect(s.T, s.Kit, "lab", s.Lab.URL, lab.Token)
	apitest.Connect(s.T, s.Kit, "far", s.Far.URL, lab.Token)
	sealed, err := s.Kit.Keys.Encrypt(lab.Token)
	if err != nil {
		s.Fatal(err)
	}
	key, err := s.Kit.Keys.Encrypt(lab.BackupToken)
	if err != nil {
		s.Fatal(err)
	}
	s.Exec(`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", tenant_id, "updatedAt") VALUES ('racks', 'racks', 'pve', '`+s.Racks.URL+`', true, '`+sealed+`', 'racks', now()),
			('backups', 'backups', 'pbs', '`+s.Backups.URL+`', true, '`+key+`', 'default', now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, primary_storage, enabled) VALUES
			('production', 'acme', 'lab', 'Production', 'production', 'production', 'zprod', 'disks', true),
			('staging', 'acme', 'far', 'Staging', 'staging', 'staging', 'zstag', 'disks', true),
			('beta', 'beta', 'lab', 'Secret plans', 'beta', 'beta', 'zbeta', 'disks', true)`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) SELECT id, id, CASE connection_id WHEN 'far' THEN 'far1' ELSE 'pve1' END FROM vdcs`,
		`INSERT INTO vdc_storages (id, vdc_id, storage_id) SELECT id || storage, id, storage FROM vdcs, unnest(ARRAY['disks', 'vault-' || id]) storage`,
		`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) SELECT id, id, 'backups', 'main', id FROM vdcs`,
		`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name) SELECT id, id, connection_id, 'vault-' || id FROM vdcs`,
		`INSERT INTO vdc_quotas (id, vdc_id, max_vcpus, max_ram_mb, max_storage_mb, max_vms) SELECT id, id, 32, 65536, 4194304, 20 FROM vdcs`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES
			('front', 'production', 'front', 'Front', 101, 'vxlan', 'zprod'), ('back', 'staging', 'back', 'Back', 102, 'vxlan', 'zstag'), ('hidden', 'beta', 'hidden', 'Hidden', 103, 'vxlan', 'zbeta')`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('front', 'front', '10.20.0.0/24', '10.20.0.1'), ('back', 'back', '10.20.1.0/24', '10.20.1.1'), ('hidden', 'hidden', '10.20.2.0/24', '10.20.2.1')`)
	s.Person(Admin, "acme", "role_tenant_admin")
	s.Person(Operator, "acme", "role_tenant_operator")
	s.Person(Viewer, "acme", "role_tenant_viewer")
	s.Person(OneVDC, "acme", "")
	s.Give(OneVDC, "acme", "role_tenant_admin", "pool", Production)
	s.Person(Neighbor, "beta", "role_tenant_admin")
	s.Person(Owner, "racks", "role_tenant_admin")
	s.Person(Provider, "default", "role_provider_admin")
	s.Person(Root, "default", "role_super_admin")
}

// Person makes somebody who works in a tenant, with a role in all of it or, when
// the role is empty, with none.
func (s *Stage) Person(id, tenant, role string) {
	s.Helper()
	if _, err := s.Kit.DB.Exec(s.Context(), `INSERT INTO users (id, email, name, password, role, created_at, updated_at) VALUES ($1, $2, initcap($1), $3, 'user', now(), now())`, id, Mail(id), hash()); err != nil {
		s.Fatal(err)
	}
	s.Join(id, tenant)
	s.Exec(`UPDATE user_tenants SET is_default = true WHERE user_id = '` + id + `'`)
	if role != "" {
		s.Give(id, tenant, role, "global", "")
	}
}

// Join makes somebody a member of one more tenant.
func (s *Stage) Join(id, tenant string) {
	s.Helper()
	if _, err := s.Kit.DB.Exec(s.Context(), `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, false, now())`, id, tenant); err != nil {
		s.Fatal(err)
	}
}

// Give gives somebody a role that holds in a place, such as the "pool" of a
// virtual datacenter.
func (s *Stage) Give(id, tenant, role, scope, target string) {
	s.Helper()
	if _, err := s.Kit.DB.Exec(s.Context(), `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ($1, $2, $3, $4, nullif($5, ''), $6, now())`,
		strings.Join([]string{id, tenant, role, scope, target}, "/"), id, role, scope, target, tenant); err != nil {
		s.Fatal(err)
	}
}

// Logged counts the lines in the log of the server that have all of these texts.
func (s *Stage) Logged(texts ...string) (n int) {
	s.log.mu.Lock()
	defer s.log.mu.Unlock()
	for _, line := range s.log.lines {
		if !slices.ContainsFunc(texts, func(text string) bool { return !strings.Contains(line, text) }) {
			n++
		}
	}
	return n
}

// journal shows the log of the server in the test, and fails it for a mistake of a
// page.
type journal struct {
	mu    sync.Mutex
	t     *testing.T
	over  bool
	to    slog.Handler
	lines []string
}

// end is for work that still logs after the test, when testing would panic.
func (j *journal) end() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.over = true
}

func (j *journal) Enabled(context.Context, slog.Level) bool { return true }
func (j *journal) WithGroup(string) slog.Handler            { return j }
func (j *journal) WithAttrs([]slog.Attr) slog.Handler       { return j }

func (j *journal) Handle(ctx context.Context, r slog.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.over || r.Level < slog.LevelInfo {
		return nil
	}
	all := r.Message
	r.Attrs(func(a slog.Attr) bool { all += ", " + a.String(); return true })
	j.lines = append(j.lines, all)
	if strings.HasPrefix(r.Message, "a page of the portal") {
		j.t.Error(all)
	}
	return j.to.Handle(ctx, r)
}

// As returns a browser in which somebody is signed in.
func (s *Stage) As(who string) *Browser {
	s.Helper()
	b := s.Nobody()
	s.Exec(`INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('test-` + who + `', '` + who + `', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC') ON CONFLICT DO NOTHING`)
	var via string
	if err := s.Kit.DB.QueryRow(s.Context(), `SELECT auth_provider FROM users WHERE id = $1`, who).Scan(&via); err != nil {
		s.Fatal(err)
	}
	cookie, err := s.Kit.Sessions.Seal("", map[string]any{"id": who, "sid": "test-" + who, "email": Mail(who), "name": who, "authProvider": via}, s.Kit.Sessions.Absolute())
	if err != nil {
		s.Fatal(err)
	}
	b.SetCookie(&http.Cookie{Name: s.Kit.Sessions.CookieName(), Value: cookie, Path: "/"})
	return b
}
