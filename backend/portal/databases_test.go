package portal_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

const databases = "/portal/databases"

// operator is the cluster of the provider that serves databases, with CloudNativePG at
// work in it. The names of the cluster, its nodes and its bucket are nobody's business.
type operator struct {
	*k8stest.Postgres
	s      *portaltest.Stage
	kube   *k8stest.Server
	bucket *k8stest.Bucket
	runs   *k8sruns.Engine
}

// inside are names of the provider that no page may have.
var inside = []string{"kube-of-provider", "bucket-of-provider", "node-of-provider", "pxc-db-", "cnpg", "exit status"}

// openDatabases has a platform that nobody may use yet, see lets.
func openDatabases(s *portaltest.Stage) *operator {
	s.Helper()
	kube, bucket := k8stest.New(s.T), k8stest.NewPlainBucket(s.T)
	kube.Live()
	kube.Register(s.T, s.Kit, "kube-of-provider")
	bucket.Register(s.T, s.Kit, "bucket-of-provider")
	for i := 1; i <= 3; i++ {
		kube.Put(s.T, fmt.Sprintf("/api/v1/nodes/node-of-provider-%d", i), fmt.Sprintf(`{"kind":"Node","apiVersion":"v1","metadata":{"labels":{"topology.kubernetes.io/zone":"pve%d"}},"status":{"conditions":[{"type":"Ready","status":"True"}],"allocatable":{"cpu":"15","memory":"60Gi"}}}`, i))
	}
	s.Exec(`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, lets_networks, nat_addresses, created_at, updated_at)
			VALUES ('main', 'kube-of-provider', 'Main', 'fast', 'bucket-of-provider', '{17,18}', '{1,3}', 7, 14, true, '{192.0.2.10}', now(), now())`,
		`INSERT INTO database_sizes VALUES ('main', 'small', 1, 2048), ('main', 'large', 4, 8192), ('main', 'huge', 16, 65536)`,
		`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('d', 'default', 'kube-of-provider', 'databases', 'installed', '{"range": "10.60.0.0/28"}', 'root', now())`)
	return &operator{kube.Postgres(bucket, "10.60.0.1", "10.60.0.2", "10.60.0.3", "10.60.0.4", "10.60.0.5", "10.60.0.6", "10.60.0.7", "10.60.0.8", "10.60.0.9", "10.60.0.10", "10.60.0.11", "10.60.0.12"), s, kube, bucket, k8sruns.Of(s.Kit)}
}

// lets a virtual datacenter have databases, with 40 processors, 128 GiB of memory and
// 1000 GiB of storage in all.
func (o *operator) lets(vdc string, most int) {
	o.s.Helper()
	o.s.Exec(fmt.Sprintf(`INSERT INTO database_grants VALUES ('main', '%s', %d, 40, 131072, 1000) ON CONFLICT (platform_id, vdc_id) DO UPDATE SET databases = excluded.databases`, vdc, most))
}

// over waits until no work goes on, and makes the server look at the cluster anew.
func (o *operator) over() {
	o.s.Helper()
	o.runs.Wait()
	o.look()
}

func (o *operator) look() {
	o.s.Helper()
	o.s.Exec(`UPDATE kubernetes_clusters SET credential_version = credential_version + 1`)
}

// away says whether the cluster refuses every look at its databases.
func (o *operator) away(is bool) {
	o.s.Helper()
	o.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/clusters", map[bool]int{true: http.StatusServiceUnavailable}[is])
	o.look()
}

// made orders a database through the page, and returns the address of its page.
func (o *operator) made(b *portaltest.Browser, vdc, name string, typed ...string) string {
	o.s.Helper()
	page := b.Open(databases+"/"+vdc+"/new").Press("Make the database", append([]string{"name", name}, typed...)...).Is(200)
	o.over()
	b.Open(page.Address).Has(name, "Ready")
	return page.Address
}

// row returns a column of the row of a database, as text.
func (o *operator) row(name, column string) (text string) {
	o.s.Helper()
	if err := o.s.Kit.DB.QueryRow(o.s.Context(), `SELECT coalesce((SELECT `+column+`::text FROM databases WHERE name = $1 ORDER BY created_at DESC LIMIT 1), 'gone')`, name).Scan(&text); err != nil {
		o.s.Fatal(err)
	}
	return text
}

// both sends a form in which several boxes are ticked.
func (o *operator) both(b *portaltest.Browser, page *portaltest.Page, button, name string, values ...string) *portaltest.Page {
	o.s.Helper()
	form := page.Form(button)
	if form == nil {
		o.s.Fatalf("there is no button %q: %s", button, page)
	}
	form[name] = values
	return b.Post(page.Address, flat(form)...)
}

func TestDatabasesPage(t *testing.T) {
	s := portaltest.New(t)
	o := openDatabases(s)
	part := func(name string, f func(*portaltest.Stage)) {
		s.Run(name, func(s *portaltest.Stage) { o.s = s; f(s) })
		o.s = s
	}
	var shop string // the page of the database shop

	part("nobody has it", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		if slices.Contains(b.Open("/portal").Menu(), "Databases") {
			s.Error("the menu has what the provider does not offer")
		}
		b.Open(databases).Is(200).Has("The provider has not opened databases for Production").Withholds("New database")
		b.Open(databases+"/production/new").Is(409).Has("The provider has not opened databases for this virtual datacenter", "Ask the provider")
		b.Post(databases+"/production/new", "tenant", "acme", "key", "k0", "name", "shop", "platform", "main", "version", "18", "size", "small", "storageGb", "20", "instances", "1").Is(404)
	})

	o.lets(portaltest.Production, 5)
	o.lets(portaltest.Beta, 5)

	part("who sees what", func(s *portaltest.Stage) {
		s.As(portaltest.Neighbor).Open(databases+"/beta/new").Press("Make the database", "name", "secret").Is(200).Has("secret")
		o.over()
		var theirs string
		if err := s.Kit.DB.QueryRow(s.Context(), `SELECT id FROM databases WHERE name = 'secret'`).Scan(&theirs); err != nil {
			s.Fatal(err)
		}
		for who, may := range map[string]bool{portaltest.Admin: true, portaltest.Operator: false, portaltest.Viewer: false, portaltest.OneVDC: true} {
			page := s.As(who).Open("/portal").Follow("Databases").Is(200).At(databases).Has("0 of 5 databases in Production", "There is no database yet").Lacks("secret").Lacks(inside...)
			if can := strings.Contains(page.Text, "New database"); can != may {
				s.Errorf("%s may make a database: %t", who, can)
			}
		}
		b := s.As(portaltest.Admin)
		b.Open("/portal").Press("Go", "vdc", portaltest.Production)
		for _, below := range []string{"", "/access", "/size", "/storage", "/instances", "/update", "/certificate", "/password/new", "/backups", "/restore", "/delete", "/backups/delete"} {
			for _, vdc := range []string{"/production/", "/beta/"} {
				b.Open(databases + vdc + theirs + below).Is(404).Lacks("secret")
			}
		}
		for _, below := range []string{"/password", "/password/new", "/continue", "/access", "/size", "/storage", "/instances", "/update", "/backups", "/restore", "/delete", "/backups/delete"} {
			b.Post(databases+"/production/"+theirs+below, "tenant", "acme", "key", "k", "name", "secret", "size", "large", "storageGb", "900", "instances", "3", "keptUntil", "x").Is(404).Lacks("secret")
		}
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			b := s.As(who)
			b.Open(databases + "/production/new").Is(403).Has("database.manage")
			b.Post(databases+"/production/new", "tenant", "acme", "key", "k1", "name", "shop", "platform", "main", "version", "18", "size", "small", "storageGb", "20", "instances", "1").Is(403).Has("Your role does not allow this", "Nothing was changed.")
		}
		s.As(portaltest.Owner).Open(databases).At("/portal")
		if s.Count(`SELECT count(*) FROM databases`) != 1 || o.row("secret", "size") != "small" || o.row("secret", "work") != "create" {
			s.Error("somebody changed something who may not")
		}
	})

	part("a new one", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(databases).Follow("New database").Is(200).At(databases+"/production/new").Has("New database in Production", "1 core", "2 GiB", "4 cores", "8 GiB", "Front", "10.20.0.0/24",
			"40 cores, 128 GiB of memory, 1000 GiB of storage and 5 databases are left", "also those of other tenants").Lacks("€", "Hidden", "10.20.2.0").Lacks(inside...)
		for wrong, text := range map[string]string{"Shop": "small letters, digits and hyphens", "": "small letters, digits and hyphens"} {
			page = page.Press("Make the database", "name", wrong).Is(400).Has(text)
			if form := page.Form("Make the database"); form.Get("name") != wrong || form.Get("size") != "small" || form.Get("version") != "18" {
				s.Errorf("the form forgot what was typed: %v", form)
			}
		}
		page = page.Press("Make the database", "name", "shop", "storageGb", "2").Is(400).Has("A database has 5 to 16384 GiB of storage.")
		page = page.Press("Make the database", "name", "shop", "storageGb", "many").Is(422).Has("Type a whole number.")
		page = page.Press("Make the database", "name", "shop", "storageGb", "2000").Is(409).Has("Storage: this takes 2000 GiB, and 1000 GiB of 1000 GiB are left. Take less, or ask the provider for more.")
		page = page.Press("Make the database", "name", "shop", "storageGb", "20", "size", "huge", "instances", "3").Is(409).Has("Processors: this takes 48 cores, and 40 cores of 40 cores are left.")
		if o.row("shop", "id") != "gone" {
			s.Fatal("a refused form made a database")
		}

		// The page follows the work, step by step, until the database is there.
		o.Rest(true)
		sent := page.Form("Make the database")
		page = page.Press("Make the database", "name", "shop", "size", "small", "instances", "1", "allowed", "network:front").Is(200).Has("shop", "Being made", "Make the database", "Get its address", "Waits").Lacks("Show the password", "10.60.0.").Lacks(inside...)
		shop = page.Address
		if live := page.Refresh(); !strings.Contains(live.HTML, `data-live="3"`) {
			s.Errorf("the page does not stay fresh: %s", live)
		}
		b.Open(databases).Has("shop", "Being made", "1 of 5 databases")
		// The same form once more makes no second one, and leads there too.
		sent.Set("name", "shop")
		sent.Set("size", "small")
		sent.Set("instances", "1")
		sent.Set("allowed", "network:front")
		if again := b.Post(databases+"/production/new", flat(sent)...).Is(200); again.Address != shop {
			s.Errorf("the form that was sent twice leads to %s", again)
		}
		// What is not there yet has no password, and is not changed.
		b.Post(shop+"/password", "tenant", "acme").Is(409).Has("This database is not ready for that")
		b.Post(shop+"/size", "tenant", "acme", "was", "small", "size", "large").Is(409).Has("This database is not ready for that")
		b.Post(shop+"/continue", "tenant", "acme").Is(409).Has("There is no work that stopped")
		b.Post(shop+"/backups", "tenant", "acme").Is(409).Has("This database is not ready for that")
		o.Rest(false)
		o.over()
		if s.Count(`SELECT count(*) FROM databases WHERE vdc_id = 'production'`) != 1 {
			s.Error("the form that was sent twice made two")
		}
		if live := b.Open(shop).Has("Ready").Refresh(); !strings.Contains(live.HTML, `data-live="15"`) {
			s.Errorf("the page is read too often: %s", live)
		}
		b.Open(databases+"/production/new").Press("Make the database", "name", "shop").Is(409).Has("Another database here has this name.")
	})

	part("how to connect", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(shop).Is(200).Has("PostgreSQL 18.7", "10.60.0.2", "5432", "app", "Front", "10.20.0.0/24", "20 GiB", "1 core, 2 GiB of memory",
			`psql "host=10.60.0.2 port=5432 dbname=app user=app sslmode=verify-ca sslrootcert=shop.crt"`, "nc -zv 10.60.0.2 5432").Lacks("CERTIFICATE").Lacks(inside...)
		if !strings.Contains(page.HTML, `data-copy="10.60.0.2"`) {
			s.Errorf("nobody can copy the address: %s", page.HTML)
		}
		file := page.Follow("Download the certificate").Is(200)
		if file.HTML != o.kube.CA() || file.Header.Get("Content-Disposition") != `attachment; filename="shop.crt"` {
			s.Errorf("the certificate is %q with %q", file.HTML, file.Header)
		}
		s.As(portaltest.Viewer).Open(databases).Has("10.60.0.2:5432", "PostgreSQL 18.7", "Ready").Withholds("New database")

		// The password shows on request only, and each time is in the log.
		shown := func() int {
			return s.Count(`SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme' AND action = 'password_show' AND status = 'success'`)
		}
		password := o.Password(o.row("shop", "object"))
		page.Lacks(password)
		b.Open(shop + "/password").At(shop) // it needs the button
		if shown() != 0 {
			s.Error("somebody opened an address, and the log says that they saw the password")
		}
		page.Press("Show the password").Is(200).Has("Password of shop", password, "postgresql://app:"+password+"@10.60.0.2:5432/app?sslmode=verify-ca")
		if shown() != 1 {
			s.Errorf("the log has %d rows for one look", shown())
		}
		b.Open(shop).Lacks(password)

		page = b.Open(shop).Follow("New password").Is(200).Has("New password for shop?", "The old one", "within a minute").Press("Make a new password").Is(200).Has("New password of shop")
		next := o.Password(o.row("shop", "object"))
		if next == password {
			s.Error("the password is the old one")
		}
		page.Has(next).Lacks(password)

		// Nobody else gets it: neither who may only look, nor the provider.
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			one := s.As(who)
			one.Open(shop).Is(200).Has("10.60.0.2", "An administrator of Acme GmbH can show it.").Withholds("Show the password", "New password", "Change who may connect", "Change the size", "Delete shop", "Go back to a moment").Offers("Download the certificate")
			one.Post(shop+"/password", "tenant", "acme").Is(403).Has("database.manage").Lacks(next)
			one.Post(shop+"/password/new", "tenant", "acme").Is(403).Lacks(next)
			one.Open(shop + "/password/new").Is(403)
		}
		root := s.As(portaltest.Root)
		root.Open("/portal").Press("Enter of Acme GmbH").Is(200)
		root.Open(shop).Is(200).Has("Only people of Acme GmbH may see it.").Withholds("Show the password", "New password").Offers("Change the size")
		root.Post(shop+"/password", "tenant", "acme").Is(403).Has("Only people of the tenant may see or change this password").Lacks(next)
		root.Post(shop+"/password/new", "tenant", "acme").Is(403).Lacks(next)
		if o.Password(o.row("shop", "object")) != next {
			s.Error("somebody changed the password who may not")
		}

		// The cluster does not answer to a new one: nobody knows which one holds.
		o.kube.Break(func(call string) k8stest.Trouble {
			if strings.HasSuffix(call, "-login") && !strings.HasPrefix(call, "GET") {
				return k8stest.Refused
			}
			return 0
		})
		b.Post(shop+"/password/new", "tenant", "acme").Is(503).Has("Nobody knows whether the password was changed", "Show it to see which one holds.").Lacks("Nothing was changed")
		o.kube.Break(nil)
	})

	part("who may connect", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		s.Exec(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('office', 'production', 'office', 'Office', 104, 'vxlan', 'zprod'), ('bare', 'production', 'bare', 'Bare', 105, 'vxlan', 'zprod'), ('wide', 'production', 'wide', 'Wide', 106, 'vxlan', 'zprod')`,
			`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('office', 'office', '10.20.9.0/24', '10.20.9.1'), ('wide', 'wide', '10.16.0.0/16', '10.16.0.1')`)
		page := b.Open(shop).Follow("Change who may connect").Is(200).Has("Front", "Office", "10.20.9.0/24", "also those of other tenants").Lacks("Bare", "Hidden")
		if form := page.Form("Write the list"); !slices.Equal(form["allowed"], []string{"network:front"}) {
			s.Errorf("the form does not have who may connect now: %v", form)
		}
		o.both(b, page, "Write the list", "allowed", "network:front", "network:wide").Is(409).Has("A database lets in networks of up to 4096 addresses, which is a /20.")
		// Somebody else is faster: nothing is sent, and the form says what is there now.
		o.both(b, page, "Write the list", "allowed", "network:front", "network:office").Is(200).At(shop).Has("The list of shop is written.")
		o.over()
		stale := o.both(b, page, "Write the list", "allowed").Is(409).Has("Somebody changed this meanwhile.", "Now it lets in Front and Office.")
		if o.row("shop", "allowed_networks") != "{front,office}" {
			s.Errorf("an old form changed the list to %s", o.row("shop", "allowed_networks"))
		}
		o.both(b, stale, "Write the list", "allowed", "shared").Is(200).At(shop)
		o.over()
		b.Open(shop).Has("Every machine behind a shared address of the provider, also those of other tenants").Lacks("10.20.9.0/24")
		page = b.Open(shop + "/access")
		o.both(b, page, "Write the list", "allowed").Is(200)
		o.over()
		b.Open(shop).Has("Nobody may connect yet.")
		// What is off the list may get through until the cluster has heard of it.
		o.both(b, b.Open(shop+"/access"), "Write the list", "allowed", "network:front").Is(200)
		o.over()
		o.Rest(true)
		o.both(b, b.Open(shop+"/access"), "Write the list", "allowed").Is(200).Has("Being changed", "What was taken off may still get through")
		o.Rest(false)
		o.over()
		b.Open(shop).Lacks("may still get through")
		// A network that is gone since, and one of somebody else.
		page = b.Open(shop + "/access")
		o.both(b, page, "Write the list", "allowed", "network:hidden").Is(404).Has("This network is not there any more.")
		if o.row("shop", "allowed_networks") != "{}" {
			s.Error("a network of another tenant is on the list")
		}
		o.both(b, page, "Write the list", "allowed", "network:front").Is(200)
		o.over()
	})

	part("public addresses may connect", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		row := func(id, vdc, tenant, address, back string) string {
			return `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, note, taken_at, given_back_at, rest_until, busy) VALUES ('` + id + `', '` + address + `', 'pool', 'Pool', '` + vdc + `', '` + vdc + `', '` + tenant + `', '` + tenant + `', 'BC:24:11:00:0A:0` + id[1:] + `', 'for ` + id + `', now(), ` + back + `, ` + back + `, true)`
		}
		s.Exec(row("a1", "production", "acme", "203.0.113.10", "NULL"), row("a2", "beta", "beta", "203.0.113.11", "NULL"), row("a3", "production", "acme", "203.0.113.12", "now()"))
		b.Open(shop + "/access").Lacks("203.0.113.") // the provider has not opened them here
		s.Exec(`UPDATE database_platforms SET lets_addresses = true`)
		b.Open(databases+"/production/new").Has("203.0.113.10", "for a1").Lacks("203.0.113.11", "203.0.113.12")
		page := b.Open(shop+"/access").Has("203.0.113.10", "Your public address").Lacks("203.0.113.11", "203.0.113.12")
		o.both(b, page, "Write the list", "allowed", "network:front", "address:a2").Is(404).Has("This public address is not there any more.")
		o.both(b, page, "Write the list", "allowed", "network:front", "address:a1").Is(200).At(shop)
		o.over()
		b.Open(shop).Has("Front", "203.0.113.10")
		// Somebody who may change databases and not see addresses keeps what is on the list.
		s.Person("half", "acme", "")
		s.Exec(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('half', 'half', now(), now())`, `INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'half', id FROM rbac_permissions WHERE name IN ('vm.view', 'connection.view', 'database.view', 'database.manage')`)
		s.Give("half", "acme", "half", "global", "")
		page = s.As("half").Open(shop+"/access").Is(200).Has("203.0.113.10", "Not all of your public addresses can be shown.")
		if form := page.Form("Write the list"); !slices.Equal(form["allowed"], []string{"network:front", "address:a1"}) {
			s.Errorf("the form has %v", form["allowed"])
		}
		o.both(b, b.Open(shop+"/access"), "Write the list", "allowed", "network:front").Is(200)
		o.over()
	})

	part("size, storage and instances", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		// What it has now is free again for another size: 40 cores are enough for one with 40.
		s.Exec(`INSERT INTO database_sizes VALUES ('main', 'all', 40, 4096), ('main', 'more', 41, 4096)`)
		page := b.Open(shop).Follow("Change the size").Is(200).Has("small", "large", "The database restarts", "all 40 cores, 4 GiB of memory. more 41 cores, 4 GiB of memory. More than you have left.")
		page.Press("Change the size", "size", "large").Is(200).At(shop).Has("shop gets the size large.")
		o.over()
		b.Open(shop).Has("large: 4 cores, 8 GiB of memory", "Ready")
		page.Press("Change the size", "size", "huge").Is(409).Has("Somebody changed this meanwhile.", "The size is large now.")
		if o.row("shop", "size") != "large" {
			s.Error("an old form changed the size")
		}
		// The provider gives the size other figures. The database keeps its own.
		s.Exec(`UPDATE database_sizes SET vcpus = 6, memory_mb = 12288 WHERE name = 'large'`)
		page = b.Open(shop+"/size").Has("large 4 cores, 8 GiB of memory.", "The provider has changed this size since.").Lacks("large 6 cores", "12 GiB")
		page.Press("Change the size").Is(200).At(shop).Has("This is how it was already.", "Nothing was changed.").Lacks("gets the size")
		if o.row("shop", "vcpus") != "4" {
			s.Error("it has other figures")
		}
		s.Exec(`UPDATE database_sizes SET vcpus = 4, memory_mb = 8192 WHERE name = 'large'`)
		b.Open(shop + "/size").Lacks("has changed this size")

		page = b.Open(shop).Follow("Give it more storage").Is(200).Has("never gets smaller")
		if form := page.Form("Give it more storage"); form.Get("storageGb") != "20" {
			s.Errorf("the form does not have what it has now: %v", form)
		}
		page.Press("Give it more storage", "storageGb", "10").Is(400).Has("Storage grows, and never gets smaller.")
		sent := page.Press("Give it more storage", "storageGb", "").Is(422).Has("Type a whole number.")
		sent.Press("Give it more storage", "storageGb", "40").Is(200).At(shop).Has("shop gets 40 GiB of storage.")
		o.over()
		b.Open(shop).Has("40 GiB")
		// What the page refuses by itself must not hide that somebody else was faster.
		s.Exec(`UPDATE databases SET storage_gb = 20 WHERE name = 'shop'`)
		old := b.Open(shop + "/storage")
		s.Exec(`UPDATE databases SET storage_gb = 40 WHERE name = 'shop'`)
		old = old.Press("Give it more storage", "storageGb", "").Is(422).Press("Give it more storage", "storageGb", "50").Is(409).Has("Somebody changed this meanwhile.", "Now it is “40”.")
		if o.row("shop", "storage_gb") != "40" {
			s.Error("an old form changed the storage")
		}

		page = b.Open(shop).Follow("Change the instances").Is(200).Has("three times as much", "another one takes over")
		page.Press("Change the instances", "instances", "3").Is(200).At(shop).Has("shop gets 3 instances.")
		o.over()
		again := page.Press("Change the instances", "instances", "1").Is(409).Has("Somebody changed this meanwhile.", "It has 3 instances now.")
		if o.row("shop", "instances") != "3" {
			s.Error("an old form changed the instances")
		}
		again.Press("Change the instances", "instances", "3").Is(200).Has("This is how it was already.")
		b.Open(shop).Has("3 of 3 serve", "Ready")
		o.Lose("node-of-provider-2")
		o.look()
		b.Open(shop).Has("Serves, but 2 of 3 instances run")
		b.Open(databases).Has("Serves, but 2 of 3 instances run")
		o.Return("node-of-provider-2")
		o.look()

		// A newer PostgreSQL is there. A person installs it.
		s.Exec(`UPDATE databases SET image = replace(image, ':18.7-', ':18.6-') WHERE name = 'shop'`)
		b.Open(shop).Has("PostgreSQL 18.6", "18.7 can be installed").Follow("Install 18.7").Is(200).Has("Install PostgreSQL 18.7 for shop?", "restarts").Press("Install 18.7").Is(200).At(shop).Has("shop gets PostgreSQL 18.7.")
		o.over()
		b.Open(shop).Has("PostgreSQL 18.7").Lacks("can be installed")
		b.Open(shop + "/update").At(shop) // nothing is newer any more
	})

	part("work that stopped", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		// No room for the new size. The database serves all the same.
		s.Exec(`UPDATE database_grants SET vcpus = 400, memory_mb = 1000000`)
		b.Open(shop+"/size").Press("Change the size", "size", "huge").Is(200)
		o.over()
		page := b.Open(shop).Has("The last work stopped", "3 of 3 instances serve", "There is no room for this size at the moment.", "Look for room", "Failed", "Processors and memory large: 4 cores, 8 GiB of memory", "You asked for huge: 16 cores, 64 GiB of memory, 3 instances").Lacks("Does not answer").Lacks(inside...)
		b.Open(databases).Has("The last work stopped", "3 of 3 instances serve")
		s.As(portaltest.Viewer).Open(shop).Has("The last work stopped").Withholds("Go on")
		s.As(portaltest.Viewer).Post(shop+"/continue", "tenant", "acme").Is(403)
		page.Press("Go on").Is(200).At(shop).Has("goes on")
		o.over()
		b.Open(shop).Has("The last work stopped")
		// The same, while nobody can look: then nobody knows whether it serves.
		o.away(true)
		b.Open(shop).Has("The last work stopped", "Nobody can see at the moment whether it serves").Lacks("0 of 3", "3 of 3")
		o.away(false)
		// Another change gives it up.
		b.Open(shop+"/size").Press("Change the size", "size", "small").Is(200)
		o.over()
		b.Open(shop).Has("Ready").Withholds("Go on")
		b.Post(shop+"/continue", "tenant", "acme").Is(409).Has("There is no work that stopped")

		o.away(true)
		b.Open(shop).Is(200).Has("Not known", "It cannot be seen at the moment how the database is.").Lacks("0 of 3")
		b.Open(databases).Has("Not known")
		o.away(false)
		o.Fill(o.row("shop", "object"))
		o.look()
		b.Open(shop).Has("The disk is full", "Give it more storage")
		b.Open(shop+"/storage").Press("Give it more storage", "storageGb", "60").Is(200)
		o.over()
		b.Open(shop).Has("Ready", "60 GiB")
	})

	part("prices", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		s.Exec(`INSERT INTO meter_prices (meter, vdc_id, price, monthly, updated_at) VALUES ('database-vcpu', '', 0.01, false, now()), ('database-ram', '', 0.002, false, now()), ('database-storage', '', 0.1, true, now())`)
		b.Open(databases + "/production/new").Lacks("€")
		showsCosts(s, "acme", thisMonth(), "")
		// One core and 2 GiB for 730 hours are €10.22.
		b.Open(databases+"/production/new").Has("€10.22 a month", "€40.88 a month", "€0.10 a month for each GiB", "three times as much")
		b.Open(shop+"/size").Has("€10.22 a month", "€40.88 a month")
		s.Exec(`DELETE FROM meter_prices WHERE meter = 'database-ram'`) // half a price misleads
		b.Open(databases+"/production/new").Has("€0.10 a month for each GiB").Lacks("€10.22", "€7.30")
	})

	part("backups", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(shop).Has("Any moment since").Follow("All backups").Is(200).At(shop+"/backups").Has("Backups of shop", "Done").Lacks(inside...)
		before := strings.Count(page.Text, "Done")
		page = page.Press("Take a backup now").Is(200).At(shop + "/backups").Has("A backup of shop is being taken.")
		if got := strings.Count(page.Text, "Done"); got != before+1 {
			s.Errorf("the page has %d backups, and had %d", got, before)
		}
		time.Sleep(time.Second) // the operator writes no parts of one
		o.BreakBackups("kube-of-provider: exit status 2")
		o.look()
		b.Open(shop + "/backups").Press("Take a backup now").Is(200).Has("Failed").Lacks(inside...)
		b.Open(shop).Has("The last backup failed")
		o.BreakBackups("")
		s.As(portaltest.Viewer).Open(shop+"/backups").Is(200).Has("Done").Withholds("Take a backup now", "Go back to a moment")
		s.As(portaltest.Viewer).Post(shop+"/backups", "tenant", "acme").Is(403)
		// The answer to an order gets lost. Then nobody knows whether one is taken.
		o.kube.Break(func(call string) k8stest.Trouble {
			if strings.HasPrefix(call, "POST") && strings.Contains(call, "/backups") {
				return k8stest.Lost
			}
			return 0
		})
		b.Open(shop + "/backups").Press("Take a backup now").Is(503).Has("Nobody knows whether a backup is being taken").Lacks("Nothing was changed")
		o.kube.Break(nil)
		o.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/namespaces/"+o.row("shop", "namespace")+"/backups", http.StatusServiceUnavailable)
		b.Open(shop+"/backups").Is(503).Has("The databases cannot be reached at the moment.").Lacks("Failed", "Done")
		o.kube.Refuse("GET /apis/postgresql.cnpg.io/v1/namespaces/"+o.row("shop", "namespace")+"/backups", 0)
	})

	part("going back to a moment", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		b.Open(shop + "/backups").Press("Take a backup now").Is(200) // the last one failed
		page := b.Open(shop).Follow("Go back to a moment").Is(200).At(shop+"/restore").Has("Go back to a moment of shop", "a new database", "stays as it is", "UTC")
		form := page.Form("Make it from the backup")
		if form.Get("name") != "shop-2" || form.Get("storageGb") != "60" || form.Get("size") != "small" || form.Get("when") != "newest" || form.Has("version") {
			s.Errorf("the form begins with %v", form)
		}
		if !slices.Equal(form["allowed"], []string{"network:front"}) {
			s.Errorf("the new one would let in %v", form["allowed"])
		}
		page = page.Press("Make it from the backup", "when", "moment", "at", "").Is(422).Has("Type the day and the time")
		page = page.Press("Make it from the backup", "when", "moment", "at", "yesterday").Is(422).Has("Type the day and the time")
		page = page.Press("Make it from the backup", "when", "moment", "at", "2020-01-01T10:00").Is(400).Has("One can go back to a time between")
		page = page.Press("Make it from the backup", "when", "newest", "storageGb", "20").Is(400).Has("A restored database needs at least as much storage as its source.")
		if s.Count(`SELECT count(*) FROM databases WHERE vdc_id = 'production'`) != 1 {
			s.Fatal("a refused form made a database")
		}
		page = page.Press("Make it from the backup", "storageGb", "60").Is(200).Has("shop-2")
		second := page.Address
		o.over()
		b.Open(second).Has("Ready", "10.60.0.3", "It began with the backups of shop", "their newest state")
		if o.row("shop", "address") != "10.60.0.2" || o.row("shop-2", "source_id") != strings.TrimPrefix(shop, databases+"/production/") {
			s.Error("the old one is not as it was")
		}

		// A moment, as people type it, in UTC.
		first := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Minute)
		s.Run("a moment", func(s *portaltest.Stage) {
			o.s = s
			o.began("shop", first.Add(-time.Hour))
			page := b.Open(shop+"/restore").Press("Make it from the backup", "name", "then", "when", "moment", "at", first.Format("2006-01-02T15:04")).Is(200)
			o.over()
			b.Open(page.Address).Has("Ready", "It began with the backups of shop, as it was at", first.Format("2 January 2006, 15:04 UTC"))
			if got := o.row("then", "source_at"); got != first.Format(time.DateTime) {
				s.Errorf("it went back to %s, want %s", got, first)
			}
			// Nothing was written after the moment. The page says what to do.
			o.Wrote(o.row("shop", "object"), first.Add(-30*time.Minute))
			page = b.Open(shop+"/restore").Press("Make it from the backup", "name", "late", "when", "moment", "at", first.Format("2006-01-02 15:04:00")).Is(200)
			o.over()
			b.Open(page.Address).Has("Not made", "Nothing was written after the chosen time", "choose an earlier time or the newest state").Withholds("Show the password")
			// It leaves nothing, and says so.
			b.Open(page.Address+"/delete").Has("It was never ready").Lacks("last backup", "14 days").Press("Delete late", "name", "late").Is(200)
			o.over()
			if o.row("late", "id") != "gone" {
				s.Error("something of it stays")
			}
		})
		o.s = s
	})

	part("deletion", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(shop).Follow("Delete shop").Is(200).Has("Delete shop?", "14 days", "last backup", "Stop what writes into it", "10.60.0.2")
		sent := page.Form("Delete shop")
		page.Press("Delete shop", "name", "Shop").Is(422).Has("This is another name. Nothing was changed.")
		// The last backup fails, so the database stays, and works.
		o.BreakBackups("no route")
		page.Press("Delete shop", "name", "shop").Is(200).At(shop).Has("shop is being deleted.")
		o.over()
		page = b.Open(shop).Has("The last work stopped", "3 of 3 instances serve", "The last backup failed", "Nothing about it has changed").Offers("Go on deleting shop", "Show the password")
		// Who goes on types the name too: it may be somebody else than the one who began.
		b.Post(shop+"/continue", "tenant", "acme").Is(200).At(shop + "/delete").Lacks("goes on")
		page = page.Follow("Go on deleting shop").At(shop + "/delete").Has("Without a last backup")
		page.Press("Delete shop", "name", "").Is(422)
		o.BreakBackups("")
		page.Press("Delete shop", "name", "shop").Is(200).At(shop)
		o.over()
		page = b.Open(shop).Has("Deleted", "Its backups are kept until", "It costs nothing").Offers("Go back to a moment").Withholds("Show the password", "Delete shop", "Change the size", "Take a backup now").Lacks("10.60.0.2")
		b.Open(databases).Has("Deleted, with backups", "shop").Lacks("10.60.0.2:5432")
		until := o.row("shop", "kept_until")

		// The same form once more, and again: the backups stay.
		sent.Set("name", "shop")
		for range 2 {
			b.Post(shop+"/delete", flat(sent)...).Is(200).At(shop).Has("shop is deleted already.", "Its backups are kept until")
		}
		if o.row("shop", "kept_until") != until || o.row("shop", "work") != "delete" {
			s.Error("a deletion that was sent twice did more than one")
		}
		b.Open(shop + "/delete").At(shop)

		// One can go back to it, under its old name.
		page = b.Open(shop + "/restore").Has("Until its deletion began")
		if form := page.Form("Make it from the backup"); form.Get("name") != "shop" {
			s.Errorf("its name is free again, and the form has %v", form)
		}
		page.Press("Make it from the backup").Is(200)
		o.over()

		// Its backups go for good on a page of their own.
		page = b.Open(shop+"/backups/delete").Is(200).Has("Delete the backups of shop?", "for good")
		form := page.Form("Delete the backups")
		page.Press("Delete the backups", "name", "x").Is(422).Has("This is another name")
		old := url.Values{}
		for name, values := range form {
			old[name] = slices.Clone(values)
		}
		old.Set("name", "shop")
		old.Set("keptUntil", "2026-12-01T00:00:00.000Z")
		b.Post(shop+"/backups/delete", flat(old)...).Is(409)
		if o.row("shop", "purged_at") != "gone" && s.Count(`SELECT count(*) FROM databases WHERE purged_at IS NOT NULL`) != 0 {
			s.Error("the backups went without the day that the page showed")
		}
		page.Press("Delete the backups", "name", "shop").Is(200).At(databases).Has("The backups of shop are being deleted.")
		o.over()
		b.Open(shop).Is(404)
		b.Open(databases).Lacks("Deleted, with backups")
	})

	part("a deletion that must not wait", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		one := databases + "/production/" + o.row("shop-2", "id")
		o.Rest(true)
		b.Open(one+"/delete").Press("Delete shop-2", "name", "shop-2").Is(200).At(one)
		page := b.Open(one).Has("Being deleted", "Take a last backup").Follow("Delete it without a last backup").Has("What was written since the last backup").Lacks("A last backup is taken first")
		page.Press("Delete shop-2", "name", "shop-2").Is(200).At(one)
		o.Rest(false)
		o.over()
		b.Open(one).Has("Deleted", "Its backups are kept until")
	})
}

// TestDatabasesInTrouble has what a tenant sees when something of the provider is not as
// it should be. Nothing of it names what is behind the databases.
func TestDatabasesInTrouble(t *testing.T) {
	s := portaltest.New(t)
	o := openDatabases(s)
	o.lets(portaltest.Production, 5)
	b := s.As(portaltest.Admin)
	shop := o.made(b, portaltest.Production, "shop", "allowed", "network:front")

	s.Run("two platforms", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('second-kube', 'default', 'second-kube', 'https://127.0.0.1:1', 'x', 'token', now())`,
			`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('spare', 'second-kube', 'Spare', 'fast', 'bucket-of-provider', '{17}', '{1}', 7, 14, now(), now())`,
			`INSERT INTO database_sizes VALUES ('spare', 'tiny', 1, 1024)`, `INSERT INTO database_grants VALUES ('spare', 'production', 2, 4, 4096, 100)`)
		b.Open(databases).Has("1 of 7 databases in Production", "On Main, with all instances together.", "On Spare, with all instances together.")
		// Nobody can make one on the second while it lacks the operator.
		b.Open(databases+"/production/new").Has("On Main", "small").Withholds("On Spare")
		s.Exec(`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('d2', 'default', 'second-kube', 'databases', 'installed', '{}', 'root', now())`)
		page := b.Open(databases+"/production/new").Follow("On Spare").Is(200).Has("tiny", "The provider lets nobody in yet").Lacks("2 GiB of memory").Offers("On Main")
		if form := page.Form("Make the database"); form.Get("platform") != "spare" || form.Get("version") != "17" || form.Get("instances") != "1" {
			s.Errorf("the form is %v", form)
		}
		// What was refused stays on the platform that was chosen.
		page = page.Press("Make the database", "name", "Wrong").Is(400).Has("tiny")
		if form := page.Form("Make the database"); form.Get("platform") != "spare" {
			s.Errorf("after a refusal the form is %v", form)
		}
		s.Exec(`DELETE FROM database_grants WHERE platform_id = 'spare'`)
	})

	s.Run("work that was cut off", func(s *portaltest.Stage) {
		s.Exec(`UPDATE k8s_runs SET status = 'interrupted' WHERE id = '`+o.row("shop", "run_id")+`'`, `UPDATE k8s_run_steps SET status = 'interrupted' WHERE run_id = '`+o.row("shop", "run_id")+`' AND position = 5`)
		b.Open(shop).Is(200).Has("The last work stopped", "The server stopped while it was at work.", "Cut off", "It serves").Offers("Go on", "Show the password").Press("Go on").Is(200)
		o.over()
		b.Open(shop).Has("Ready")
	})

	s.Run("no room for three", func(s *portaltest.Stage) {
		const node = "/api/v1/nodes/node-of-provider-3"
		was := o.kube.Object(node)
		o.kube.Put(s.T, node, "")
		b.Open(shop+"/instances").Press("Change the instances", "instances", "3").Is(200)
		o.over()
		b.Open(shop).Has("The last work stopped", "It serves", "Instances 1 ", "You asked for small: 1 core, 2 GiB of memory, 3 instances").Lacks("1 of 3")
		o.kube.Put(s.T, node, was)
		b.Open(shop+"/instances").Press("Change the instances", "instances", "1").Is(200)
		o.over()
		b.Open(shop).Has("Ready").Lacks("You asked for")
	})

	s.Run("a deletion while it is made", func(s *portaltest.Stage) {
		o.Rest(true)
		one := b.Open(databases+"/production/new").Press("Make the database", "name", "never").Is(200)
		page := b.Open(one.Address).Follow("Delete never").Has("It was never ready, so there is nothing to keep of it.").Lacks("days", "Before that")
		page.Press("Delete never", "name", "never").Is(200).At(databases).Has("never is being deleted.")
		o.Rest(false)
		o.over()
		b.Open(databases).Lacks("never")
		b.Open(one.Address).Is(404)
	})

	s.Run("no platform is ready", func(s *portaltest.Stage) {
		s.Exec(`UPDATE k8s_infra_bricks SET status = 'failed' WHERE id = 'd'`)
		b.Open(databases).Has("No database can be made at the moment.", "shop", "Ready").Withholds("New database")
		b.Open(databases+"/production/new").Is(409).Has("Databases cannot be made here at the moment", "Ask the provider.")
		b.Post(databases+"/production/new", "tenant", "acme", "key", "k", "platform", "main", "name", "more", "version", "18", "size", "small", "storageGb", "20", "instances", "1").Is(409).Has("Databases cannot be made here at the moment")
		b.Open(shop + "/restore").Is(409).Has("Databases cannot be made here at the moment")
		b.Open(shop + "/size").Is(200) // what is there can be changed
		s.Exec(`UPDATE k8s_infra_bricks SET status = 'installed' WHERE id = 'd'`)
	})

	s.Run("closed by the provider", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM database_grants`)
		b.Open("/portal").Follow("Databases").Has("The provider has closed databases for Production.", "shop", "Ready").Withholds("New database")
		b.Open(shop).Is(200).Has("10.60.0.1").Offers("Show the password", "Delete shop").Withholds("Change the size", "Change who may connect", "Go back to a moment")
		for _, below := range []string{"/size", "/access", "/storage", "/instances", "/restore"} {
			b.Open(shop + below).Is(409).Has("The provider has not opened databases for this virtual datacenter")
		}
		b.Post(shop+"/size", "tenant", "acme", "was", "small", "size", "large").Is(404)
		o.lets(portaltest.Production, 5)
	})

	s.Run("lost", func(s *portaltest.Stage) {
		path := "/apis/postgresql.cnpg.io/v1/namespaces/" + o.row("shop", "namespace") + "/clusters/" + o.row("shop", "object")
		was := o.kube.Object(path)
		o.kube.Put(s.T, path, "")
		o.look()
		b.Open(shop).Is(200).Has("Not where it was", "The database is not where it was. The provider has to look at it first.", "Nothing is made in its place by itself").Lacks(inside...)
		b.Open(databases).Has("Not where it was")
		b.Post(shop+"/backups", "tenant", "acme").Is(409).Has("The database is not where it was")
		o.kube.Put(s.T, path, was)
		s.Exec(`UPDATE databases SET address = NULL WHERE name = 'shop'`)
		o.look()
		b.Open(shop).Is(200).Has("Its address belongs to something else by now.", "It has no address at the moment.").Withholds("Show the password")
		s.Exec(`UPDATE databases SET address = '10.60.0.1' WHERE name = 'shop'`)
	})

	s.Run("backups that go half way", func(s *portaltest.Stage) {
		o.look()
		b.Open(shop+"/delete").Press("Delete shop", "name", "shop").Is(200)
		o.over()
		o.bucket.Refuse("DELETE", http.StatusInternalServerError)
		b.Open(shop+"/backups/delete").Press("Delete the backups", "name", "shop").Is(200)
		o.over()
		page := b.Open(shop).Is(200).Has("Not all backups are deleted", "Not all backups could be deleted.", "Some of them may be gone already").Withholds("Go back to a moment", "Delete the backups").Lacks("Its backups are kept until").Lacks(inside...)
		b.Open(shop + "/restore").Is(409).Has("The backups of shop are being deleted")
		b.Open(databases).Has("Not all backups are deleted")
		b.Post(shop+"/delete", "tenant", "acme", "name", "shop").Is(200).At(shop).Lacks("Its backups are kept until")
		b.Post(shop+"/continue", "tenant", "acme").Is(200).At(shop + "/backups/delete") // with the name
		if o.row("shop", "work") != "purge" || s.Count(`SELECT count(*) FROM k8s_runs WHERE status = 'running'`) != 0 {
			s.Error("somebody went on without the name")
		}
		o.bucket.Refuse("DELETE", 0)
		page.Follow("Go on deleting them").Press("Delete the backups", "name", "shop").Is(200).At(databases)
		o.over()
		if o.row("shop", "id") != "gone" {
			s.Error("the row is still there")
		}
	})
}

// TestDeletionThatStopped has the ways out of a deletion that did not get to its end. A
// last backup that the page promises is taken, and nobody works with what is half gone.
func TestDeletionThatStopped(t *testing.T) {
	s := portaltest.New(t)
	o := openDatabases(s)
	o.lets(portaltest.Production, 9)
	b := s.As(portaltest.Admin)
	object := func(name string) string {
		return "/apis/postgresql.cnpg.io/v1/namespaces/" + o.row(name, "namespace") + "/clusters/" + o.row(name, "object")
	}
	// refuses has the cluster refuse to delete a database, or take it again.
	refuses := func(path string, also ...func()) {
		o.kube.Break(func(call string) k8stest.Trouble {
			if path != "" && call == "DELETE "+path {
				for _, do := range also {
					do()
				}
				return k8stest.Refused
			}
			return 0
		})
	}
	backups := func(name string) (n int) {
		for _, key := range o.bucket.Keys() {
			if strings.Contains(key, "/"+o.row(name, "object")+"/base/") && strings.HasSuffix(key, "backup.info") {
				n++
			}
		}
		return n
	}
	// ends goes on with the deletion as the page has it, and wants a new backup.
	ends := func(s *portaltest.Stage, one, name string) {
		s.Helper()
		refuses("")
		before, run := backups(name), o.row(name, "run_id")
		page := b.Open(one).Follow("Go on deleting "+name).Has("With a last backup", "Without it, nothing is deleted.")
		if form := page.Form("Delete " + name); form.Get("backup") != "last" {
			s.Errorf("the form begins with %v", form)
		}
		page.Press("Delete "+name, "name", name).Is(200).At(one)
		o.over()
		b.Open(one).Has("Deleted", "Its backups are kept until")
		if got := backups(name); got != before+1 || o.row(name, "work") != "delete" || o.row(name, "run_id") == run {
			s.Errorf("there are %d backups and were %d, after the work %s", got, before, o.row(name, "work"))
		}
	}

	s.Run("begun without a backup", func(s *portaltest.Stage) {
		o.s = s
		one := o.made(b, portaltest.Production, "shop")
		o.away(true)
		refuses(object("shop"))
		b.Open(one+"/delete").Press("Delete shop", "name", "shop", "backup", "without").Is(200).At(one)
		o.over()
		o.away(false)
		b.Open(one).Has("The last work stopped", "It serves", "Nothing about it has changed. To keep it, nothing is left to do.").Offers("Show the password")
		ends(s, one, "shop")
	})

	s.Run("stopped after its backup", func(s *portaltest.Stage) {
		o.s = s
		one := o.made(b, portaltest.Production, "wiki")
		refuses(object("wiki"))
		was := backups("wiki")
		b.Open(one+"/delete").Press("Delete wiki", "name", "wiki").Is(200)
		o.over()
		if backups("wiki") != was+1 {
			s.Fatal("the first try took no backup")
		}
		b.Open(one).Has("The last work stopped", "Nothing about it has changed.").Offers("Show the password", "Change the size")
		ends(s, one, "wiki")
	})

	s.Run("half gone", func(s *portaltest.Stage) {
		o.s = s
		one := o.made(b, portaltest.Production, "blog")
		path := object("blog")
		refuses(path, func() { o.kube.Refuse("GET "+path, http.StatusInternalServerError) }) // nobody knows whether it was done
		o.away(true)
		b.Open(one+"/delete").Press("Delete blog", "name", "blog", "backup", "without").Is(200)
		o.over()
		o.away(false)
		page := b.Open(one).Has("The last work stopped", "It serves", "Nobody knows how much of it is gone already.").Lacks("Nothing about it has changed", "Go on with it").
			Withholds("Show the password", "New password", "Change who may connect", "Change the size", "Give it more storage", "All backups", "Delete blog")
		for _, below := range []string{"/size", "/access", "/storage", "/password/new"} {
			b.Open(one + below).At(one)
		}
		b.Open(one + "/backups").Withholds("Take a backup now")
		refuses("")
		o.kube.Refuse("GET "+path, 0)
		run, before := o.row("blog", "run_id"), backups("blog")
		page.Follow("Go on deleting blog").Has("Its deletion has begun, so there can be no last backup.").Lacks("With a last backup", "A last backup is taken first", "nothing is deleted", "Keep it").Press("Delete blog", "name", "blog").Is(200).At(one)
		o.over()
		b.Open(one).Has("Deleted", "Its backups are kept until")
		if o.row("blog", "run_id") != run || backups("blog") != before {
			s.Error("another work went on, which does not know the disks")
		}
	})

	s.Run("never ready, with a backup", func(s *portaltest.Stage) {
		o.s = s
		one := o.made(b, portaltest.Production, "half")
		s.Exec(`UPDATE databases SET ready_at = NULL WHERE name = 'half'`)
		before := backups("half")
		b.Open(one+"/delete").Has("It was never ready, so no last backup is taken.").Lacks("A last backup is taken first", "With a last backup").Press("Delete half", "name", "half").Is(200)
		o.over()
		if backups("half") != before || o.row("half", "work") != "deleteNow" {
			s.Error("the page said what is not so")
		}
	})
	o.s = s
}

// began moves the first backup of a database into the past, so that there is a moment to
// go back to.
func (o *operator) began(name string, at time.Time) {
	o.s.Helper()
	path := "/apis/barmancloud.cnpg.io/v1/namespaces/" + o.row(name, "namespace") + "/objectstores/" + o.row(name, "object")
	var store map[string]any
	if err := json.Unmarshal([]byte(o.kube.Object(path)), &store); err != nil {
		o.s.Fatal(err)
	}
	store["status"].(map[string]any)["serverRecoveryWindow"].(map[string]any)[o.row(name, "object")].(map[string]any)["firstRecoverabilityPoint"] = at.Format(time.RFC3339)
	raw, _ := json.Marshal(store)
	o.kube.Put(o.s.T, path, string(raw))
	o.look()
}
