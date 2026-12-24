package harness

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

// Helpers of the provisioning scenarios start with pv.

func init() {
	scenarios["blueprints"], licensed["blueprints"] = pvBlueprints(), true
	scenarios["custom-images"], licensed["custom-images"] = pvImages(), true
	scenarios["custom-image-volumes"] = pvVolumes()
	scenarios["image-catalog"], licensed["image-catalog"] = pvCatalog(), true
	scenarios["image-catalog-refresh"], scenarioSettings["image-catalog-refresh"] = pvRefresh(), pvMirror
	scenarios["template-probes"] = pvProbes()
	scenarios["deployments"], licensed["deployments"] = pvDeployments(), true
}

const pvTenantWide = "Node accepts a grant on any one object, although this belongs to the whole tenant. See docs/security-fixes.md."

const pvTogether = "Go stores an entry together with its grants, or neither."

// pvForget removes what only Node stored, so that the rest can be compared.
func pvForget(table, name string) func(testing.TB, *Side) {
	return tnSQL(`DELETE FROM ` + table + ` WHERE name = '` + name + `'`)
}

// pvRule1 marks a caller with a grant on one connection, whom Node lets in and
// Go refuses.
func (s Step) pvRule1(places ...string) Step {
	s.Intended = map[string]string{"status": pvTenantWide, "body": "Follows from the status."}
	for _, p := range places {
		s.Intended[p] = "Follows from the status."
	}
	return s
}

func pvBlueprints() []Step {
	const path = "/api/v1/templates/blueprints"
	full := obj{"name": "  Web server ", "description": "nginx", "imageSlug": "debian-13", "tags": "web;prod", "isPublic": false, "isShared": true, "grantTenantIds": list{"globex", "default", "globex"},
		"hardware":  obj{"cores": 4, "sockets": 2, "memory": 4096, "diskSize": "40G", "scsihw": "lsi", "networkModel": "e1000", "networkBridge": "vmbr1", "vlanTag": 7, "ostype": "win11", "agent": false, "cpu": "x86-64-v2-AES", "bios": "ovmf", "machine": "q35", "tpm": true, "diskBus": "sata", "vga": "qxl", "other": 1},
		"cloudInit": obj{"ciuser": "ops", "sshKeys": "ssh-ed25519 AAAA", "ipconfig0": "ip=10.0.0.5/24", "nameserver": "1.1.1.1", "searchdomain": "lab", "cipassword": "hidden", "customFile": " local:snippets/base.yaml ", "customFileSlot": "user"}}
	small := obj{"name": "small", "imageSlug": "ubuntu-24.04", "hardware": obj{}}
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	hardware := func(more ...any) obj {
		h := obj{}
		for i := 0; i < len(more); i += 2 {
			h[more[i].(string)] = more[i+1]
		}
		return obj{"name": "x", "imageSlug": "x", "hardware": h}
	}
	cloud := func(more ...any) obj {
		b := hardware()
		b["cloudInit"] = hardware(more...)["hardware"]
		return b
	}
	steps := append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("none yet", "admin", path, 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnTokens("reader: vms:read", "narrow: vms:read", "stranger: tenants:read"))),
		post("add", "admin", full, 201).tnSave("full", "data.id"),
		post("add with the least", "admin", small, 201).tnSave("small", "data.id"),
		post("add with no cloud-init", "admin", cloud("customFile", ""), 201),
		post("add for a tenant that is unknown", "admin", obj{"name": "lost", "imageSlug": "x", "hardware": obj{}, "grantTenantIds": list{"nope", "acme"}}, 500).tnBut("database.blueprints", pvTogether),
		tnRaw("add with broken JSON", "admin", "POST", path, "{", 400).tnBefore(pvForget("blueprints", "lost")),
		tnRaw("add nothing", "admin", "POST", path, "null", 400),
		tnRaw("add a list", "admin", "POST", path, "[]", 400),
		post("add without anything", "admin", obj{}, 400),
		post("add with much wrong", "admin", obj{"name": "", "description": 5, "imageSlug": "", "hardware": obj{"cores": 0, "sockets": 5, "memory": 1.5, "diskSize": "20", "vlanTag": 4095, "agent": "yes", "bios": "efi"}, "cloudInit": obj{"customFile": "../x", "customFileSlot": "meta"}, "isPublic": 1, "grantTenantIds": list{""}, "tags": list{}}, 400),
		post("add with a file in a folder", "admin", cloud("customFile", "local:snippets/a/b.yaml"), 400),
		post("add as a visitor", "", small, 401),
		post("add without the permission", "nobody", small, 403),
		post("add with a grant on another connection", "elsewhere", obj{"name": "theirs", "imageSlug": "x", "hardware": obj{}}, 201).pvRule1("database"),
		post("add as a tenant", "acme", full, 201).tnSave("mine", "data.id").tnBefore(pvForget("blueprints", "theirs")),
		tnGet("list", "admin", path, 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list as a tenant", "acme", path, 200),
		tnGet("list as another tenant", "other", path, 200),
		tnGet("list with a token", "", path, 200).tnWith("reader"),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("read", "admin", path+"/{{full}}", 200),
		tnGet("read what is not there", "admin", path+"/nope", 404),
		tnGet("read a tenant's as the provider", "admin", path+"/{{mine}}", 404),
		tnGet("read as a visitor", "", path+"/{{full}}", 401),
		tnGet("read without the permission", "nobody", path+"/{{full}}", 403),
		tnGet("read a shared one as a tenant", "acme", path+"/{{full}}", 200),
		tnGet("read a hidden one as a tenant", "acme", path+"/{{small}}", 404),
		tnGet("read with a token", "", path+"/{{small}}", 200).tnWith("reader"),
		tnGet("read one with a password as a tenant whose vDC has it", "acme", path+"/{{small}}", 200).tnBefore(tnSQL(
			`INSERT INTO catalog_grants (id, blueprint_id, vdc_id) VALUES ('cg1', '{{small}}', 'v-acme')`,
			`UPDATE blueprints SET cloud_init = '{"cipassword": "secret", "ciuser": "x"}' WHERE id = '{{small}}'`)),
		Step{Name: "read it while another vDC is chosen", As: "acme", Method: "GET", Path: path + "/{{small}}", Status: 200, Header: map[string]string{"Cookie": "pc_vdc_context=v-else"}},
	)
	change := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/"+id, body, status)
	}
	remove := func(name, as, id string, status int) Step {
		return tnSend(name, as, "DELETE", path+"/"+id, nil, status)
	}
	return append(steps,
		change("change", "admin", "{{full}}", obj{"name": "db", "imageSlug": "debian-12", "hardware": obj{"cores": 1}, "isShared": false, "grantTenantIds": list{"acme"}}, 200),
		change("change little", "admin", "{{full}}", small, 200),
		change("change badly", "admin", "{{full}}", obj{"name": "x"}, 400),
		tnRaw("change with broken JSON", "admin", "PUT", path+"/{{full}}", "{", 400),
		change("change what is not there", "admin", "nope", small, 404),
		change("change as a visitor", "", "{{full}}", small, 401),
		change("change without the permission", "nobody", "{{full}}", small, 403),
		change("change one of the provider as a tenant", "acme", "{{full}}", small, 404),
		change("change as a tenant", "acme", "{{mine}}", full, 200),
		change("change as another tenant", "other", "{{mine}}", small, 404),
		remove("remove as a visitor", "", "{{small}}", 401),
		remove("remove without the permission", "nobody", "{{small}}", 403),
		remove("remove one of the provider as a tenant", "acme", "{{small}}", 404),
		remove("remove as a tenant", "acme", "{{mine}}", 200),
		remove("remove", "admin", "{{full}}", 200),
		remove("remove again", "admin", "{{full}}", 404),
		tnLost("list without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}

func pvImages() []Step {
	const path = "/api/v1/templates/custom-images"
	image := func(more ...any) obj {
		o := obj{"name": "Golden Image!", "sourceType": "url", "downloadUrl": "https://images.example.test/a.qcow2"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	change := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/"+id, body, status)
	}
	remove := func(name, as, id string, status int) Step {
		return tnSend(name, as, "DELETE", path+"/"+id, nil, status)
	}
	return append(tnStage("nobody", "elsewhere", "acme", "other"),
		tnGet("none yet", "admin", path, 200).tnBefore(tnSQL(append(tnAcmeVDC, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'm-sp', 'Msp', 'msp', now(), now())`)...)),
		post("add", "admin", image(), 201).tnSave("one", "data.id"),
		post("add one of the same name", "admin", image(), 201),
		post("add a shared one with everything", "admin", image("name", " Ünïted ", "isShared", true, "vendor", " debian ", "version", "1", "arch", "arm64", "format", "raw", "checksumUrl", "https://images.example.test/SUMS", "insecureTls", true, "volumeId", "x", "sourceConnectionId", "c", "sourceNode", "n",
			"defaultDiskSize", "5G", "minMemory", 128, "recommendedMemory", 256, "minCores", 2, "recommendedCores", 4, "ostype", "win11", "tags", "a;b", "grantTenantIds", list{"acme"}), 201).tnSave("two", "data.id"),
		post("add one without letters", "admin", image("name", "!!!"), 201),
		post("add for an unknown tenant", "admin", image("name", "lost", "grantTenantIds", list{"nope"}), 500).tnBut("database.custom_images", pvTogether),
		post("add nothing", "admin", obj{}, 400).tnBefore(pvForget("custom_images", "lost")),
		post("add with much wrong", "admin", obj{"name": "", "vendor": 1, "format": "vdi", "sourceType": "disk", "downloadUrl": "not a url", "minMemory": 1, "extraLocations": list{obj{"connectionId": ""}}, "defaultDiskSize": "5", "tags": 5}, 400),
		post("add without an address", "admin", obj{"name": "x", "sourceType": "url"}, 400),
		post("add without a volume", "admin", obj{"name": "x", "sourceType": "volume"}, 400),
		tnRaw("add with broken JSON", "admin", "POST", path, "{", 400),
		post("add as a visitor", "", image(), 401),
		post("add without the permission", "nobody", image(), 403),
		post("add with a grant on another connection", "elsewhere", image("name", "theirs"), 201).pvRule1("database"),
		post("add as a vDC tenant", "acme", image(), 403).tnBefore(pvForget("custom_images", "theirs")),
		post("add as a tenant without a vDC", "other", image(), 403),
		tnGet("list", "admin", path, 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200).pvRule1(),
		tnGet("list as a tenant", "acme", path, 200),
		tnGet("read", "admin", path+"/{{two}}", 200),
		tnGet("read what is not there", "admin", path+"/nope", 404),
		tnGet("read as a visitor", "", path+"/{{two}}", 401),
		tnGet("read without the permission", "nobody", path+"/{{two}}", 403),
		tnGet("read a shared one as a tenant", "acme", path+"/{{two}}", 404),
		change("change", "admin", "{{one}}", obj{"name": " New ", "tags": nil, "isShared": true, "grantTenantIds": list{"acme", "globex"}, "minMemory": 512}, 200),
		change("change nothing", "admin", "{{one}}", obj{}, 200),
		change("change the address", "admin", "{{one}}", obj{"downloadUrl": "http://other.example.test/b.img", "insecureTls": true, "checksumUrl": nil}, 200),
		change("change badly", "admin", "{{one}}", obj{"name": "", "minCores": 0}, 400),
		tnRaw("change with broken JSON", "admin", "PUT", path+"/{{one}}", "{", 400),
		change("change what is not there", "admin", "nope", obj{}, 404),
		change("change as a visitor", "", "{{one}}", obj{}, 401),
		change("change without the permission", "nobody", "{{one}}", obj{}, 403),
		change("change one of the provider as a tenant", "acme", "{{two}}", obj{}, 404),
		change("change the name as a tenant", "acme", "ta", obj{"name": "mine", "isShared": true, "grantTenantIds": list{"globex"}}, 200).tnBefore(tnSQL(
			`INSERT INTO custom_images (id, tenant_id, slug, name, download_url, updated_at) VALUES ('ta', 'acme', 'custom-acme-a', 'a', 'https://a.example.test/a', now())`)),
		change("change the address as a tenant", "acme", "ta", obj{"downloadUrl": "https://b.example.test/b"}, 403),
		change("change it as another tenant", "other", "ta", obj{"name": "x"}, 404),
		remove("remove as a visitor", "", "{{one}}", 401),
		remove("remove without the permission", "nobody", "{{one}}", 403),
		remove("remove one of the provider as a tenant", "acme", "{{one}}", 404),
		remove("remove as a tenant", "acme", "ta", 200),
		remove("remove", "admin", "{{one}}", 200),
		remove("remove again", "admin", "{{one}}", 404),
		tnLost("list without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}

// pvContent is what the storages hold in the scenarios of images.
var pvContent = guAnswers(
	"GET /nodes/pve1/storage/local/content", list{
		obj{"volid": "local:import/golden.qcow2", "content": "import"}, obj{"volid": "local:iso/setup.iso", "content": "iso"},
		obj{"volid": "local:iso/custom-acme-own.iso", "content": "iso"}, obj{"volid": "local:iso/custom-globex-own.iso", "content": "iso"}, obj{"volid": "local:snippets/base.yaml", "content": "snippets"}},
	"GET /nodes/pve2/storage/local/content", list{},
	"GET /nodes/pve1/storage/local-lvm/content", list{
		obj{"volid": "local-lvm:vm-100-disk-0", "content": "images", "vmid": 100}, obj{"volid": "local-lvm:vm-300-disk-0", "content": "images", "vmid": 300},
		obj{"volid": "local-lvm:vm-200-disk-0", "content": "images", "vmid": 200}, obj{"volid": "local-lvm:odd", "content": "images"}, obj{"volid": "local-lvm:import/up.qcow2", "content": "import"}},
)

func pvVolumes() []Step {
	const path = "/api/v1/templates/custom-images"
	volume := func(name, volume string, more ...any) obj {
		o := obj{"name": name, "sourceType": "volume", "volumeId": volume, "sourceConnectionId": "{{conn}}", "sourceNode": "pve1"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	copyAt := func(conn, node, id string) obj { return obj{"connectionId": conn, "node": node, "volumeId": id} }
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		post("add a disk", "admin", volume("disk", "local-lvm:vm-100-disk-0"), 201).tnSave("one", "data.id").tnBefore(guAll(tnSQL(append(tnAcmeVDC, tnSecondConnection, `INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id) VALUES ('il1', 'v-acme', 'local')`)...), pvContent)),
		post("add an import", "admin", volume("import", "local:import/golden.qcow2", "insecureTls", true), 201),
		post("add an ISO", "admin", volume("iso", "local:iso/setup.iso", "format", "iso"), 201),
		post("add an ISO as a disk", "admin", volume("iso", "local:iso/setup.iso"), 400),
		post("add a disk as an ISO", "admin", volume("iso", "local:import/golden.qcow2", "format", "iso"), 400),
		post("add with a copy", "admin", volume("copy", "local:import/golden.qcow2", "extraLocations", list{copyAt("c-two", "pve1", "local-lvm:vm-100-disk-0")}), 201).tnSave("copy", "data.id"),
		post("add with a copy on the same cluster", "admin", volume("copy", "local:import/golden.qcow2", "extraLocations", list{copyAt("{{conn}}", "pve1", "local:import/golden.qcow2")}), 400),
		post("add with a copy that is not there", "admin", volume("copy", "local:import/golden.qcow2", "extraLocations", list{copyAt("c-two", "pve2", "local:import/golden.qcow2")}), 403),
		post("add without a source", "admin", obj{"name": "x", "sourceType": "volume", "volumeId": "local:x"}, 409),
		post("add with a comma", "admin", volume("x", "local:import/a,b"), 400),
		post("add with a path that climbs", "admin", volume("x", "local:../x"), 400),
		post("add from an unknown cluster", "admin", volume("x", "local:import/golden.qcow2", "sourceConnectionId", "nope"), 404),
		post("add what is not there", "admin", volume("x", "local:import/other"), 403),
		post("add the disk of a container", "admin", volume("x", "local-lvm:vm-200-disk-0"), 403),
		post("add a disk of no guest", "admin", volume("x", "local-lvm:odd"), 403),
		post("add from a node that does not answer", "admin", volume("x", "local:import/golden.qcow2", "sourceNode", "pve3"), 500),
		post("add a disk with a grant on another connection", "elsewhere", volume("x", "local-lvm:vm-100-disk-0"), 403).tnBut("body", pvTenantWide, "proxmox", pvTenantWide, "database.audit_logs.added.0.error_message", pvTenantWide),
		post("add a disk as the tenant", "acme", volume("mine", "local-lvm:vm-100-disk-0"), 201).tnSave("mine", "data.id"),
		post("add a disk of someone else as the tenant", "acme", volume("x", "local-lvm:vm-300-disk-0"), 403),
		post("add from its library as the tenant", "acme", volume("lib", "local:iso/setup.iso", "format", "iso"), 201),
		post("add its own upload as the tenant", "acme", volume("lib", "local:iso/custom-acme-own.iso", "format", "iso"), 201),
		post("add the upload of another tenant", "acme", volume("x", "local:iso/custom-globex-own.iso", "format", "iso"), 403),
		post("add a disk from the library", "acme", volume("x", "local:import/golden.qcow2"), 403),
		post("add an import from its storage", "acme", volume("up", "local-lvm:import/up.qcow2"), 201),
		post("add from a node outside the vDC", "acme", volume("x", "local-lvm:vm-100-disk-0", "sourceNode", "pve3"), 403),
		post("add as another tenant", "other", volume("x", "local-lvm:vm-100-disk-0"), 403),
		tnSend("change the name", "admin", "PUT", path+"/{{one}}", obj{"name": "new"}, 200),
		tnSend("change the volume", "admin", "PUT", path+"/{{one}}", obj{"volumeId": "local:import/golden.qcow2"}, 200),
		tnSend("change the volume to one that is not there", "admin", "PUT", path+"/{{one}}", obj{"volumeId": "local:import/none"}, 403),
		tnSend("change the copies", "admin", "PUT", path+"/{{copy}}", obj{"extraLocations": list{}}, 200),
		tnSend("change to an address", "admin", "PUT", path+"/{{copy}}", obj{"sourceType": "url", "downloadUrl": "https://a.example.test/x"}, 200),
		tnSend("change to an address as the tenant", "acme", "PUT", path+"/{{mine}}", obj{"sourceType": "url", "downloadUrl": "https://a.example.test/x"}, 403),
		tnSend("change the name as the tenant", "acme", "PUT", path+"/{{mine}}", obj{"name": "better"}, 200),
		post("add while Proxmox refuses", "acme", volume("x", "local-lvm:vm-100-disk-0"), 500).tnBefore(guAnswers("GET /nodes/pve1/storage/local-lvm/content", PVERefusal{500, "no such storage on pve1\n"})),
		post("add while Proxmox is down", "admin", volume("x", "local-lvm:vm-100-disk-0"), 500).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
	)
}

func pvCatalog() []Step {
	const path, settings = "/api/v1/templates/catalog", "/api/v1/templates/catalog/settings"
	set := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PUT", settings, body, status)
	}
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("the catalog", "admin", path, 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnTokens("reader: vms:read", "narrow: vms:read", "stranger: tenants:read"))),
		tnGet("one vendor", "admin", path+"?vendor=debian", 200),
		tnGet("with images", "admin", path, 200).tnBefore(tnSQL(
			`INSERT INTO custom_images (id, tenant_id, slug, name, vendor, source_type, download_url, volume_id, source_connection_id, source_node, extra_locations, tags, is_shared, insecure_tls, created_at, updated_at) VALUES
				('i1', 'default', 'custom-a', 'a', 'debian', 'url', 'https://a.example.test/a', NULL, NULL, NULL, '[]', 'x;;y', true, true, '2026-01-01', now()),
				('i2', 'default', 'custom-b', 'b', 'homemade', 'volume', NULL, 'local:x', 'c1', 'pve1', '[{"connectionId": "c2"}, 5, {"connectionId": 7}, null]', NULL, false, false, '2026-01-02', now()),
				('i3', 'acme', 'custom-acme-c', 'c', 'custom', 'volume', NULL, 'local:y', NULL, NULL, '{}', '', false, false, '2026-01-03', now()),
				('i4', 'default', 'custom-d', 'd', '', 'url', NULL, NULL, NULL, NULL, '[]', NULL, false, false, '2026-01-04', now())`,
			`INSERT INTO catalog_grants (id, image_id, vdc_id, grantee_tenant_id) VALUES ('g1', 'i2', 'v-acme', NULL), ('g2', 'i4', NULL, 'globex')`)),
		tnGet("as a visitor", "", path, 401),
		tnGet("without the permission", "nobody", path, 403),
		tnGet("with a grant on another connection", "elsewhere", path, 200).pvRule1(),
		tnGet("as a tenant", "acme", path, 200),
		tnGet("one vendor as a tenant", "acme", path+"?vendor=homemade", 200),
		tnGet("as another tenant", "other", path, 200),
		tnGet("as a tenant without the built-in images", "acme", path, 200).tnBefore(tnSQL(`UPDATE tenants SET built_in_catalog = false WHERE id = 'acme'`)),
		tnGet("with a token", "", path, 200).tnWith("reader"),
		tnGet("with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("with builds and a status", "admin", path, 200).tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES
			('templates.catalog.builds', 'default', '{"builds": {"debian-13": {"buildDate": "2026-09-01", "release": 5}, "ubuntu-24.04": {"release": "24.04"}, "debian-12": null, "rocky-9": {}}}'),
			('templates.catalog.status', 'default', '{"lastCheckedAt": "2026-09-02T00:00:00.000Z", "lastResult": "error", "lastError": "HTTP 500"}')`)),
		set("check certificates no more", "admin", obj{"nodeTlsVerify": false}, 200),
		tnGet("without the check", "admin", path+"?vendor=none", 200),
		tnGet("the status as a tenant", "other", path+"?vendor=none", 200),
		set("check certificates", "admin", obj{"nodeTlsVerify": true}, 200),
		set("set something else", "admin", obj{"nodeTlsVerify": 1}, 400),
		tnRaw("set with broken JSON", "admin", "PUT", settings, "{", 400),
		set("set as a visitor", "", obj{"nodeTlsVerify": true}, 401),
		set("set without the permission", "nobody", obj{"nodeTlsVerify": true}, 403),
		set("set with a grant on another connection", "elsewhere", obj{"nodeTlsVerify": true}, 403),
		set("set as a tenant", "acme", obj{"nodeTlsVerify": true}, 403).tnBut("body.error", pvProvider, "database.audit_logs.added.0.error_message", pvProvider),
		tnSend("refresh as a visitor", "", "POST", path+"/refresh", nil, 401),
		tnSend("refresh without the permission", "nobody", "POST", path+"/refresh", nil, 403),
		tnSend("refresh with a grant on another connection", "elsewhere", "POST", path+"/refresh", nil, 403),
		tnSend("refresh as a tenant", "acme", "POST", path+"/refresh", nil, 403),
		tnGet("with a damaged copy", "admin", path+"?vendor=none", 200).tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('templates.catalog.remote', 'default', '{"catalog": {"schemaVersion": 1}}')`)),
		tnGet("with a copy that points elsewhere", "admin", path, 200).tnBefore(tnSQL(`UPDATE settings SET value = '`+pvRemote+`' WHERE key = 'templates.catalog.remote'`)),
		tnLost("without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}

const pvProvider = "Go words the refusal of a tenant the same way for every setting of the provider."

// pvRemote is a stored copy of the catalog. Its first image may be served, the
// others name a host the build does not know, give no checksum or hide a host.
const pvRemote = `{"url": "https://raw.githubusercontent.com/adminsyspro/proxcenter-ui/main/frontend/src/data/cloudImages.json", "etag": "x", "fetchedAt": "2026-09-03T00:00:00.000Z", "catalog": {"schemaVersion": 1, "updatedAt": "2026-09-03",
	"vendors": [{"id": "debian", "name": "Debian", "icon": "ri-debian-line"}, {"id": "acme", "name": "Acme", "icon": "x"}], "images": [` +
	pvImage + `"slug": "new-debian", "downloadUrl": "https://cloud.debian.org/a/b.qcow2", "checksumUrl": "https://cloud.debian.org/a/SHA512SUMS"}, ` +
	pvImage + `"slug": "debian-13", "downloadUrl": "https://evil.example.test/b.qcow2", "checksumUrl": "https://cloud.debian.org/a/SHA512SUMS"}, ` +
	pvImage + `"slug": "no-sums", "downloadUrl": "https://cloud.debian.org/a/b.qcow2", "checksumUrl": null}, ` +
	pvImage + `"slug": "tricky", "downloadUrl": "https://cloud.debian.org\\@evil.example.test/b.qcow2", "checksumUrl": "https://cloud.debian.org/a/SHA512SUMS"}]}}`

const pvImage = `{"name": "N", "vendor": "debian", "version": "13", "arch": "amd64", "format": "qcow2", "defaultDiskSize": "20G", "minMemory": 512, "recommendedMemory": 1024, "minCores": 1, "recommendedCores": 2, "ostype": "l26", "tags": ["a"], "logoIcon": "x", `

// pvMirror starts a mirror of the catalog. It answers with what a step last
// posted to it, see pvServe.
func pvMirror(t testing.TB) map[string]string {
	var (
		mu     sync.Mutex
		answer = pvAnswer{Status: 200, ETag: `"one"`, Body: pvDocument("2026-10-01", pvMirrored)}
	)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "POST" {
			answer = pvAnswer{}
			if err := json.NewDecoder(r.Body).Decode(&answer); err != nil {
				t.Error(err)
			}
			return
		}
		if r.Header.Get("Accept") != "application/json" || !strings.HasPrefix(r.Header.Get("User-Agent"), "ProxCenter/") {
			t.Errorf("the catalog was asked for with %v", r.Header)
		}
		if answer.ETag != "" && r.Header.Get("If-None-Match") == answer.ETag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if answer.ETag != "" {
			w.Header().Set("ETag", answer.ETag)
		}
		w.WriteHeader(answer.Status)
		_, _ = w.Write([]byte(answer.Body))
	}))
	t.Cleanup(s.Close)
	return map[string]string{"TEMPLATE_CATALOG_URL": s.URL + "/catalog.json"}
}

type pvAnswer struct {
	Status     int
	ETag, Body string
}

// pvServe changes what the mirror answers.
func pvServe(a pvAnswer) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		res, err := http.Post(s.Setting("TEMPLATE_CATALOG_URL"), "application/json", strings.NewReader(encode(a)))
		if err != nil {
			t.Error(err)
			return
		}
		_ = res.Body.Close()
	}
}

const pvMirrored = `"slug": "mirror-1", "downloadUrl": "http://mirror.example.test/a.qcow2", "checksumUrl": null}`

func pvDocument(updated, images string) string {
	return `{"schemaVersion": 1, "updatedAt": "` + updated + `", "vendors": [{"id": "debian", "name": "Debian", "icon": "ri-debian-line"}], "images": [` + pvImage + images + `]}`
}

func pvRefresh() []Step {
	const path = "/api/v1/templates/catalog"
	refresh := func(name string, a pvAnswer) Step {
		return tnSend(name, "admin", "POST", path+"/refresh", nil, 200).tnBefore(pvServe(a))
	}
	doc := pvDocument("2026-10-02", `"slug": "mirror-2", "downloadUrl": "https://mirror.example.test/a.qcow2", "checksumUrl": null, "notes": "n", "more": 1}`)
	steps := append(tnStage("acme"),
		tnSend("first", "admin", "POST", path+"/refresh", nil, 200).tnBefore(func(_ testing.TB, s *Side) {
			s.AddStandIn("mirror", strings.TrimSuffix(s.Setting("TEMPLATE_CATALOG_URL"), "/catalog.json"), func() []string { return nil })
		}),
		tnGet("the catalog", "admin", path, 200),
		tnGet("the catalog as a tenant", "acme", path, 200),
		tnSend("nothing new", "admin", "POST", path+"/refresh", nil, 200),
		refresh("a new one", pvAnswer{200, "", doc}),
		refresh("the same without a tag", pvAnswer{200, "", doc}),
		refresh("another date", pvAnswer{200, "", strings.Replace(doc, "10-02", "10-03", 1)}),
		refresh("an error", pvAnswer{500, "", "no"}),
		tnGet("the catalog after an error", "admin", path, 200),
		refresh("no JSON", pvAnswer{200, "", "<html>"}),
		refresh("a list", pvAnswer{200, "", "[]"}),
		refresh("too long", pvAnswer{200, "", strings.Repeat(" ", 1048577)}),
		refresh("a newer version", pvAnswer{200, "", `{"schemaVersion": 2}`}),
	)
	for name, change := range map[string][2]string{
		"an older version":     {`"schemaVersion": 1`, `"schemaVersion": 0`},
		"a wrong date":         {"2026-10-02", "today"},
		"a wrong slug":         {"mirror-2", "Mirror"},
		"an unknown vendor":    {`"vendor": "debian"`, `"vendor": "suse"`},
		"a wrong address":      {"https://mirror", "ftp://mirror"},
		"a wrong size":         {`"20G"`, `"20"`},
		"half a core":          {`"minCores": 1`, `"minCores": 1.5`},
		"an unknown format":    {`"qcow2"`, `"vdi"`},
		"a field that is gone": {`"logoIcon": "x", `, ``},
	} {
		steps = append(steps, refresh(name, pvAnswer{200, "", strings.Replace(doc, change[0], change[1], 1)}))
	}
	sort.SliceStable(steps[len(steps)-9:], func(i, j int) bool { return steps[len(steps)-9+i].Name < steps[len(steps)-9+j].Name })
	return append(steps, refresh("a slug twice", pvAnswer{200, "", pvDocument("2026-10-02", pvMirrored+", "+pvImage+pvMirrored)}))
}

func pvProbes() []Step {
	const check, hints, options = "/api/v1/templates/check-image", "/api/v1/templates/hardware-hints", "/api/v1/templates/network-options"
	at := func(conn, node, storage, slug string) string {
		return check + "?connectionId=" + conn + "&node=" + node + "&storage=" + storage + "&imageSlug=" + slug
	}
	hint := func(slug, conn string) string { return hints + "?imageSlug=" + slug + "&connectionId=" + conn }
	const here = "{{conn}}"
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("an image", "admin", at(here, "pve1", "local", "debian-13"), 200).tnBefore(guAll(tnSQL(append(tnAcmeVDC, tnSecondConnection,
			`INSERT INTO custom_images (id, tenant_id, slug, name, source_type, download_url, volume_id, source_connection_id, source_node, extra_locations, is_shared, updated_at) VALUES
				('i1', 'default', 'golden', 'a', 'volume', NULL, 'local-lvm:vm-100-disk-0', '{{conn}}', 'pve1', '[{"connectionId": "c-two", "node": "pve1", "volumeId": "local:9940/base-9940-disk-1.qcow2"}]', true, now()),
				('i2', 'default', 'by-url', 'b', 'url', 'https://a.example.test/x/golden.qcow2', NULL, NULL, NULL, '[]', false, now()),
				('i3', 'default', 'odd-volume', 'c', 'volume', NULL, 'local:import/golden.qcow2', '{{conn}}', 'pve1', '[]', false, now()),
				('i4', 'default', 'gone', 'd', 'volume', NULL, 'local:vm-999-disk-0', '{{conn}}', 'pve1', '[]', false, now())`,
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n1', 'v-acme', 'aa000001', 'web', 5001), ('n2', 'v-acme', 'aa000002', NULL, 5002), ('n3', 'v-acme', 'aa000003', 'Db', 5003)`,
			`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers) VALUES ('sn1', 'n1', '10.0.0.0/24', '10.0.0.1', '1.1.1.1, ,9.9.9.9'), ('sn2', 'n2', '10.0.1.0/24', '10.0.1.1', NULL)`)...), pvContent, guAnswers(
			"GET /nodes/pve1/qemu/100/config", obj{"bios": "ovmf", "machine": "pc-q35-9.0", "tpmstate0": "x", "vga": "virtio,memory=64", "ostype": "win11", "scsihw": "virtio-scsi-pci", "sata0": "none", "virtio3": "local-lvm:vm-100-disk-0,size=32G"}))),
		tnGet("an image that is there", "admin", at(here, "pve1", "local", "by-url"), 200),
		tnGet("an image without an address", "admin", at(here, "pve1", "local-lvm", "golden"), 200),
		tnGet("an image that has no name", "admin", at(here, "pve1", "local", "nope"), 400),
		tnGet("an image on another node", "admin", at(here, "pve3", "local", "by-url"), 200),
		tnGet("an image without a place", "admin", check+"?imageSlug=golden", 400),
		tnGet("an image on an unknown cluster", "admin", at("nope", "pve1", "local", "golden"), 500),
		tnGet("an image as a visitor", "", at(here, "pve1", "local", "golden"), 401),
		tnGet("an image without the permission", "nobody", at(here, "pve1", "local", "golden"), 403),
		tnGet("an image with a grant on another connection", "elsewhere", at(here, "pve1", "local", "golden"), 200).tnBut("status", tnRule1, "body", tnRule1, "proxmox", tnRule1),
		tnGet("an image as the tenant", "acme", at(here, "pve1", "local-lvm", "golden"), 200),
		tnGet("an image on a storage of someone else", "acme", at(here, "pve1", "local", "golden"), 403),
		tnGet("a hidden image as the tenant", "acme", at(here, "pve1", "local-lvm", "by-url"), 400),
		tnGet("a built-in image without the catalog", "acme", at(here, "pve1", "local-lvm", "debian-13"), 403).tnBefore(tnSQL(`UPDATE tenants SET built_in_catalog = false WHERE id = 'acme'`)),
		tnGet("hints", "admin", hint("golden", here), 200),
		tnGet("hints of a copy whose guest is gone", "admin", hint("golden", "c-two"), 200),
		tnGet("hints where there is no copy", "admin", hint("odd-volume", "c-two"), 200),
		tnGet("hints of an address", "admin", hint("by-url", here), 200),
		tnGet("hints of a file", "admin", hint("odd-volume", here), 200),
		tnGet("hints of a guest that is gone", "admin", hint("gone", here), 200),
		tnGet("hints without a cluster", "admin", hints+"?imageSlug=golden", 400),
		tnGet("hints as a visitor", "", hint("golden", here), 401),
		tnGet("hints without the permission", "nobody", hint("golden", here), 403),
		tnGet("hints with a grant on another connection", "elsewhere", hint("golden", here), 200).tnBut("status", tnRule1, "body", tnRule1, "proxmox", tnRule1),
		tnGet("hints as the tenant", "acme", hint("golden", here), 200),
		tnGet("hints of a guest that says little", "admin", hint("golden", here), 200).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/config", obj{"vga": "cirrus", "scsi0": "local-lvm:vm-100-disk-0/vm-7-disk-0,size=1G"})),
		tnGet("hints while Proxmox refuses", "admin", hint("golden", here), 200).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/config", PVERefusal{500, "no"})),
		tnGet("networks", "acme", options, 200),
		tnGet("networks as the provider", "admin", options, 200),
		tnGet("networks as a visitor", "", options, 401),
		tnGet("networks without the permission", "nobody", options, 403),
		tnGet("networks with a grant on another connection", "acme-else", options, 200).pvRule1(),
		tnGet("networks as another tenant", "other", options, 200),
		tnGet("networks of a disabled vDC", "acme", options, 200).tnBefore(tnSQL(`UPDATE vdcs SET enabled = false`)),
		tnGet("an image while Proxmox is down", "admin", at(here, "pve1", "local", "by-url"), 200).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		tnLost("networks without a database", "admin", options).tnBut("body.error", tnHidden),
	)
}

func pvDeployments() []Step {
	const path = "/api/v1/templates/deployments"
	const scope = "Node shows every deployment of the tenant to someone whose grant covers none of them. See docs/security-fixes.md."
	remove := func(name, as, id string, status int) Step {
		return tnSend(name, as, "DELETE", path+"/"+id, nil, status)
	}
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("none yet", "admin", path, 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnTokens("reader: vms:read", "narrow: vms:read", "stranger: tenants:read"))),
		tnGet("list", "admin", path, 200).tnBefore(tnSQL(
			`INSERT INTO deployments (id, tenant_id, connection_id, node, vmid, vm_name, image_slug, config, status, current_step, error, created_at, updated_at, completed_at) VALUES
				('d1', 'default', '{{conn}}', 'pve1', 501, 'one', 'debian-13', '{"storage": "local", "cloudInit": {"ciuser": "x", "cipassword": "secret"}}', 'completed', NULL, NULL, '2026-01-01', now(), now()),
				('d2', 'default', '{{conn}}', 'pve2', 502, NULL, NULL, NULL, 'downloading', 'half', NULL, '2026-01-02', now(), NULL),
				('d3', 'default', 'c-else', 'pve1', 503, NULL, NULL, '[1]', 'failed', NULL, 'no space on pve1', '2026-01-03', now(), now()),
				('d4', 'acme', '{{conn}}', 'pve1', 504, NULL, NULL, '{"cloudInit": null}', 'failed', NULL, 'no space on pve1 and pve10', '2026-01-04', now(), now())`)),
		tnGet("list the active", "admin", path+"?activeOnly=true", 200),
		tnGet("list the failed", "admin", path+"?status=failed&activeOnly=true", 200),
		tnGet("list one", "admin", path+"?limit=1", 200),
		tnGet("list the last one", "admin", path+"?limit=-1", 200),
		tnGet("list none", "admin", path+"?limit=0", 200),
		tnGet("list with a wrong limit", "admin", path+"?limit=x", 500).tnBut("body.error", tnHidden),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200).tnBut("body.data", scope),
		tnGet("list as the tenant", "acme", path, 200),
		tnGet("list as the tenant with a grant on another connection", "acme-else", path, 200).tnBut("body.data", scope),
		tnGet("list as another tenant", "other", path, 200),
		tnGet("read", "admin", path+"/d1", 200),
		tnGet("read what is not there", "admin", path+"/nope", 404),
		tnGet("read one of a tenant", "admin", path+"/d4", 404),
		tnGet("read as a visitor", "", path+"/d1", 401),
		tnGet("read without the permission", "nobody", path+"/d1", 403),
		tnGet("read with a grant on another connection", "elsewhere", path+"/d1", 200).tnBut("status", scope, "body", scope),
		tnGet("read as the tenant", "acme", path+"/d4", 200),
		tnGet("read one of the provider", "acme", path+"/d1", 404),
		tnGet("read with a token", "", path+"/d1", 200).tnWith("reader"),
		tnGet("read with a token for the connection", "", path+"/d2", 200).tnWith("narrow"),
		tnGet("read with a token for another connection", "", path+"/d3", 404).tnWith("narrow"),
		tnGet("read with a token for something else", "", path+"/d1", 403).tnWith("stranger"),
		remove("remove as a visitor", "", "d1", 401),
		remove("remove without the permission", "nobody", "d1", 403),
		remove("remove with a grant on another connection", "elsewhere", "d3", 200).tnBut("status", scope, "body", scope, "database", scope),
		remove("remove one of a tenant", "admin", "d4", 200),
		remove("remove what is not there", "admin", "nope", 200),
		remove("remove", "admin", "d1", 200),
		remove("remove as the tenant", "acme", "d4", 200),
		tnLost("list without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}
