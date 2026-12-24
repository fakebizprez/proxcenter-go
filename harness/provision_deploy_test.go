package harness

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"
)

func init() {
	for name, steps := range map[string][]Step{"template-deploy": pvDeploy(), "template-deploy-fails": pvDeployFails(), "template-deploy-iso": pvDeployISO(), "template-deploy-vdc": pvDeployVDC()} {
		scenarios[name], licensed[name] = steps, true
		scenarioSettings[name] = func(testing.TB) map[string]string {
			return map[string]string{"TEMPLATE_CATALOG_URL": pvMirrorURL, "PROXCENTER_OFFLINE": "true"}
		}
	}
	scenarioSettings["template-deploy-iso"] = func(testing.TB) map[string]string {
		return map[string]string{"TEMPLATE_CATALOG_URL": pvMirrorURL, "PROXCENTER_OFFLINE": "true", "TEMPLATE_CATALOG_INSECURE_TLS": "yes"}
	}
}

const (
	pvDeployPath = "/api/v1/templates/deploy"
	pvMirrorURL  = "http://mirror.example.test/catalog.json"
)

const (
	pvTarget   = "Node checks vm.create on nothing in particular, and vm.start only for API tokens. See docs/security-fixes.md."
	pvGrown    = "Go counts what the guest will use until its disk has grown. It looks at the task to see when that is."
	pvMade     = "The guest exists and has the address, so Go keeps it. Node gives it to the next one."
	pvOrphan   = "Node leaves a record that stays pending for ever."
	pvBare     = "Node checks the network only when a bridge is named, although the model of the card can name one."
	pvImageBig = "The disk starts as a copy of the image, so Go counts at least the size of that. Node counts the size asked for."
	pvSource   = "Go reads the image before it checks the limits, to know its size."
)

// pvRefused marks a step that only Go refuses.
func (s Step) pvRefused(reason string) Step {
	return s.tnBut("status", reason, "body", pvFollow, "database", pvFollow, "proxmox", pvFollow)
}

// pvImagesSQL adds images of every kind, blueprints, and a catalog of a mirror,
// because the checksums of the usual one are on the internet.
var pvImagesSQL = []string{
	`INSERT INTO settings (key, tenant_id, value) VALUES ('templates.catalog.remote', 'default', '{"url": "` + pvMirrorURL + `", "etag": null, "fetchedAt": "2026-09-03T00:00:00.000Z", "catalog": {"schemaVersion": 1, "updatedAt": "2026-09-03",
		"vendors": [{"id": "debian", "name": "Debian", "icon": "ri-debian-line"}], "images": [` +
		pvImage + `"slug": "mirror", "downloadUrl": "https://mirror.example.test/base.img", "checksumUrl": null}, ` +
		pvImage + `"slug": "sums", "downloadUrl": "https://mirror.example.test/sums.qcow2", "checksumUrl": "https://127.0.0.1:2/SUMS"}]}}')`,
	`INSERT INTO custom_images (id, tenant_id, slug, name, format, source_type, download_url, insecure_tls, volume_id, source_connection_id, source_node, extra_locations, is_shared, updated_at) VALUES
		('url', 'default', 'custom-url', 'Url', 'raw', 'url', 'https://images.example.test/a.raw', true, NULL, NULL, NULL, '[]', false, now()),
		('disk', 'default', 'custom-disk', 'Disk', 'qcow2', 'volume', NULL, false, 'gold:base-9000-disk-0', '{{conn}}', 'pve1', '[]', true, now()),
		('import', 'default', 'custom-import', 'Import', 'qcow2', 'volume', NULL, false, 'gold:import/base.qcow2', '{{conn}}', 'pve1', '[]', false, now()),
		('away', 'default', 'custom-away', 'Away', 'qcow2', 'volume', NULL, false, 'gold:import/base.qcow2', 'c-other', 'pve1', '[]', true, now()),
		('copy', 'default', 'custom-copy', 'Copy', 'qcow2', 'volume', NULL, false, 'gold:import/x.qcow2', 'c-other', 'pve1', '[{"connectionId": "{{conn}}", "node": "pve1", "volumeId": "gold:import/base.qcow2"}]', true, now()),
		('gone', 'default', 'custom-gone', 'Gone', 'qcow2', 'volume', NULL, false, 'gold:import/gone.qcow2', '{{conn}}', 'pve1', '[]', true, now()),
		('old', 'default', 'custom-old', 'Old', 'qcow2', 'volume', NULL, false, 'gold:import/base.qcow2', NULL, NULL, '[]', true, now()),
		('mine', 'acme', 'custom-acme-mine', 'Mine', 'qcow2', 'volume', NULL, false, 'gold:vm-100-disk-1', '{{conn}}', 'pve1', '[]', false, now()),
		('mineurl', 'acme', 'custom-acme-url', 'Mine too', 'qcow2', 'url', 'https://a.example.test/a', false, NULL, NULL, NULL, '[]', false, now()),
		('isourl', 'default', 'iso-url', 'Setup', 'iso', 'url', 'https://images.example.test/setup.iso', false, NULL, NULL, NULL, '[]', true, now()),
		('isovol', 'default', 'iso-volume', 'Setup', 'iso', 'volume', NULL, false, 'isos:iso/debian.iso', '{{conn}}', 'pve1', '[]', true, now())`,
	`INSERT INTO blueprints (id, tenant_id, name, image_slug, hardware, cloud_init, is_shared, updated_at) VALUES
		('bp', 'default', 'Web', 'mirror', '{"cpu": "EPYC,flags=+aes"}', '{"customFile": "san:snippets/base.yaml"}', true, now()),
		('hidden', 'default', 'Hidden', 'mirror', '{}', NULL, false, now()),
		('own', 'acme', 'Own', 'mirror', '{"cpu": "EPYC"}', '{"customFile": "san:snippets/base.yaml"}', false, now())`,
}

// pvStorages lets Proxmox download to "local" and "isos".
func pvStorages(_ testing.TB, s *Side) {
	p := s.PVE
	rights := obj{"Datastore.AllocateTemplate": 1, "Sys.AccessNetwork": 1}
	p.Answer("GET /access/permissions", obj{"/": obj{}, "/nodes/pve1": rights, "/storage/local": rights, "/storage/isos": rights})
	p.Answer("GET /storage/local", obj{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup,import,images"})
	p.Answer("GET /storage/plain", obj{"storage": "plain", "type": "dir", "content": "iso,backup"})
	p.Answer("GET /storage/files", obj{"storage": "files", "type": "cephfs", "content": "iso"})
	row := func(name, kind, content string, active int) obj {
		return obj{"storage": name, "type": kind, "content": content, "active": active, "enabled": 1}
	}
	p.Answer("GET /nodes/pve1/storage", list{row("off", "dir", "import", 0), row("local", "dir", "iso,import,images", 1), row("gold", "rbd", "images,import", 1), row("isos", "nfs", "iso, import", 1), row("local-lvm", "lvmthin", "images", 1)})
	p.Answer("GET /nodes/pve1/storage/local/content", list{obj{"volid": "local:import/debian-13-generic-amd64.qcow2", "content": "import"}, obj{"volid": "local:snippets/base.yaml", "content": "snippets"}})
	p.Answer("GET /nodes/pve1/storage/isos/content", list{obj{"volid": "isos:iso/debian.iso", "content": "iso", "size": 1048576}})
	p.Answer("GET /nodes/pve1/storage/san/content", list{obj{"volid": "san:snippets/base.yaml", "content": "snippets"}})
	p.Answer("GET /nodes/pve1/storage/gold/content", list{obj{"volid": "gold:base-9000-disk-0", "content": "images", "vmid": 9000, "size": 5368709120}, obj{"volid": "gold:vm-100-disk-1", "content": "images", "vmid": "100", "size": 10737418240},
		obj{"volid": "gold:import/base.qcow2", "content": "import", "size": 5368709120}})
	for _, storage := range []string{"local", "isos"} {
		p.Answer("POST /nodes/pve1/storage/"+storage+"/download-url", pvDone+"download:1:root@pam!harness:")
	}
	p.Answer("PUT /nodes/pve1/qemu/300/config", nil)
	p.Answer("PUT /nodes/pve1/qemu/300/resize", pvDone+"resize:1:root@pam!harness:")
	p.Answer("POST /nodes/pve1/qemu/300/status/start", pvDone+"qmstart:1:root@pam!harness:")
}

func pvDeployReady(more ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return pvReady(append([]func(testing.TB, *Side){tnSQL(pvImagesSQL...), pvTokens, pvStorages, pvDeployed}, more...)...)
}

// pvDeployed lets the deployment of a step end before the next one starts.
func pvDeployed(_ testing.TB, s *Side) {
	s.mask.learn = func() {
		for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(50 * time.Millisecond) {
			var open int
			if s.DB.QueryRow(context.Background(), `SELECT count(*) FROM deployments WHERE status NOT IN ('completed', 'failed') AND created_at > now() AT TIME ZONE 'UTC' - interval '1 minute'`).Scan(&open) != nil || open == 0 {
				return
			}
		}
	}
}

// pvOut deploys an image. more are fields of the body; one that starts with "hw."
// is about the hardware.
func pvOut(name, as string, status int, image string, more ...any) Step {
	hw := obj{}
	body := obj{"connectionId": "{{conn}}", "node": "pve1", "storage": "local-lvm", "vmid": 300, "imageSlug": image, "hardware": hw}
	for key, v := range guTest(more) {
		if field, ok := strings.CutPrefix(key, "hw."); ok {
			hw[field] = v
		} else {
			body[key] = v
		}
	}
	return guPost(name, as, pvDeployPath, body, status)
}

func pvDeploy() []Step {
	all := obj{"ciuser": "ops", "cipassword": "s3 cret&=é", "sshKeys": "ssh-ed25519 AAAA+/= me@x\nssh-rsa BBBB", "ipconfig0": "ip=10.1.0.5/24, gw=10.1.0.1 ,", "nameserver": "1.1.1.1 8.8.8.8", "searchdomain": "lab", "customFile": " local:snippets/base.yaml ", "customFileSlot": "user"}
	target := func(name, as string, status int, vdc, storage string, more ...any) Step {
		return pvOut(name, as, status, "mirror", append([]any{"targetVdcId", vdc, "storage", storage, "hw.networkBridge", "vmbr1"}, more...)...)
	}
	return append(tnStage("nobody", "elsewhere", "acme"),
		pvOut("deploy", "admin", 200, "mirror", "vmName", "web-1", "cloudInit", all, "blueprintName", "Named").tnBefore(pvDeployReady()),
		pvOut("deploy what is downloaded", "admin", 200, "debian-13", "cloudInit", obj{}, "storage", "local"),
		pvOut("deploy with odd hardware", "admin", 200, "mirror", "start", false, "hw.cores", 4, "hw.sockets", 2, "hw.memory", 8192, "hw.diskSize", "0G", "hw.scsihw", "lsi", "hw.networkModel", "e1000", "hw.networkBridge", "vmbr1", "hw.vlanTag", 7,
			"hw.ostype", "win11", "hw.agent", false, "hw.cpu", "x86-64-v3", "hw.bios", "ovmf", "hw.machine", "q35", "hw.tpm", true, "hw.diskBus", "sata", "hw.vga", "qxl", "more", 5, "hw.more", 5),
		pvOut("deploy from an address", "admin", 200, "custom-url", "cloudInit", nil, "hw.vlanTag", nil),
		pvOut("deploy a disk", "admin", 200, "custom-disk", "cloudInit", obj{"ipconfig0": ""}),
		pvOut("deploy an import", "admin", 200, "custom-import"),
		pvOut("deploy the copy of this cluster", "admin", 200, "custom-copy"),
		pvOut("deploy an image of another cluster", "admin", 400, "custom-away"),
		pvOut("deploy an image that is gone", "admin", 403, "custom-gone"),
		pvOut("deploy an image without a source", "admin", 409, "custom-old"),
		pvOut("deploy on another node than the image", "admin", 400, "custom-import", "node", "pve2").tnBefore(guAnswers("GET /storage/gold", obj{"type": "dir"})),
		pvOut("deploy and save", "admin", 200, "mirror", "saveAsBlueprint", true, "blueprintName", "Saved", "cloudInit", obj{"cipassword": "x", "ciuser": "y"}).tnBefore(guAll(pvLab, pvStorages)),
		pvOut("deploy and save without a name", "admin", 200, "mirror", "saveAsBlueprint", true),
		pvOut("deploy from a blueprint", "admin", 200, "mirror", "blueprintId", "bp", "blueprintName", "Web"),
		pvOut("deploy from an unknown blueprint", "admin", 403, "mirror", "blueprintId", "nope"),
		pvOut("deploy an unknown image", "admin", 400, "nope"),
		guPost("deploy nothing", "admin", pvDeployPath, obj{}, 400),
		pvOut("deploy with much wrong", "admin", 400, "", "vmid", 99, "vmName", "-x", "hw.cores", 0, "hw.diskSize", "5", "hw.bios", "efi", "ha", "yes", "start", nil, "cloudInit", obj{"customFile": "x"}, "staticMac", "x", "blueprintName", strings.Repeat("x", 101), "targetVdcId", ""),
		tnRaw("deploy broken JSON", "admin", "POST", pvDeployPath, "{", 400),
		tnRaw("deploy null", "admin", "POST", pvDeployPath, "null", 400),
		pvOut("deploy with a file that is not there", "admin", 400, "mirror", "cloudInit", obj{"customFile": "local:snippets/other.yaml"}),
		pvOut("deploy with a file on a storage that fails", "admin", 500, "mirror", "cloudInit", obj{"customFile": "none:snippets/other.yaml"}),
		pvOut("deploy under high availability", "admin", 200, "mirror", "ha", true, "storage", "gold"),
		pvOut("deploy stopped under high availability", "admin", 200, "mirror", "ha", true, "storage", "gold", "start", false),
		pvOut("deploy under high availability on a local storage", "admin", 400, "mirror", "ha", true),
		pvOut("deploy when high availability fails", "admin", 200, "mirror", "ha", true, "storage", "gold").tnBefore(guAnswers("POST /cluster/ha/resources", PVERefusal{500, "no quorum"})),
		pvOut("deploy on a network with addresses", "admin", 200, "mirror", "hw.networkBridge", "acmenet", "cloudInit", obj{"ciuser": "x"}, "vmName", "wired").tnBut(onlyMACs, pvRandom, "database.vdc_ipam_allocations.added.0.mac", pvRandom),
		pvOut("deploy on a network with addresses without cloud-init", "admin", 200, "mirror", "hw.networkBridge", "acmenet").tnBut(onlyMACs, pvRandom, "database.vdc_ipam_allocations.added.0.mac", pvRandom),
		pvOut("deploy with an address", "admin", 200, "mirror", "hw.networkBridge", "acmenet", "cloudInit", obj{"ipconfig0": "ip=10.0.0.9/28,gw=10.0.0.1", "nameserver": "8.8.8.8"}).tnBut(onlyMACs, pvRandom, "database.vdc_ipam_allocations.added.0.mac", pvRandom),
		pvOut("deploy as a visitor", "", 401, "mirror"),
		pvOut("deploy without the permission", "nobody", 403, "mirror"),
		pvOut("deploy with a grant on another connection", "elsewhere", 200, "mirror").pvRefused(pvTarget),
		pvOut("deploy with a grant on the node", "elsewhere", 200, "mirror").tnBefore(pvProviderGrant("node", "{{conn}}:pve1")),
		pvOut("deploy and save with a grant on the node", "elsewhere", 200, "mirror", "saveAsBlueprint", true, "blueprintName", "Theirs").pvRefused(pvTenantWide),
		pvOut("deploy without the right to start", "elsewhere", 200, "mirror").tnBefore(pvOnly("vm.create")).pvRefused(pvTarget),
		pvOut("deploy stopped without the right to start", "elsewhere", 200, "mirror", "start", false),
		pvOut("deploy under high availability without the right", "elsewhere", 403, "mirror", "start", false, "ha", true),
		pvOut("deploy with a file without the right", "elsewhere", 403, "mirror", "start", false, "cloudInit", obj{"customFile": "local:snippets/base.yaml"}),
		pvOut("deploy a disk without the right", "elsewhere", 200, "custom-disk", "start", false),
		pvOut("deploy an import without the right", "elsewhere", 200, "custom-import", "start", false),
		pvOut("deploy with a token", "", 200, "mirror").tnWith("writer"),
		pvOut("deploy with a token that may not start", "", 403, "mirror").tnWith("mute"),
		pvOut("deploy stopped with a token that may not start", "", 200, "mirror", "start", false).tnWith("mute"),
		pvOut("deploy and save with a token", "", 400, "mirror", "saveAsBlueprint", true).tnWith("writer"),
		pvOut("deploy with a token that reads", "", 403, "mirror").tnWith("reader"),
		target("deploy into a vDC with a token", "", 403, "v-acme", "local-lvm").tnWith("writer"),
		target("deploy into a vDC", "admin", 200, "v-acme", "local-lvm").tnBut(onlyReads, pvGrown),
		target("deploy into a vDC on a policy", "admin", 200, "v-acme", "gold", "hw.vlanTag", 12, "hw.diskSize", "5G").tnBut(onlyReads, pvGrown),
		target("deploy into a vDC past its limits", "admin", 409, "v-acme", "gold", "hw.diskSize", "900G", "hw.cores", 100),
		target("deploy into a vDC on a foreign storage", "admin", 403, "v-acme", "san"),
		target("deploy into a vDC on a foreign network", "admin", 403, "v-acme", "local-lvm", "hw.networkBridge", "vmbr0"),
		target("deploy into a vDC on a foreign node", "admin", 403, "v-acme", "local-lvm", "node", "pve9"),
		target("deploy into an unknown vDC", "admin", 404, "nope", "local-lvm"),
		target("deploy into a vDC of another connection", "admin", 400, "v-acme", "local-lvm", "connectionId", "c-else"),
		target("deploy into a vDC as its tenant", "acme", 403, "v-acme", "local-lvm"),
		target("deploy into a vDC without the right", "elsewhere", 403, "v-acme", "local-lvm"),
	)
}

// pvOnly limits elsewhere to one permission, on the connection.
func pvOnly(permission string) func(testing.TB, *Side) {
	return guAll(pvRole(permission), pvProviderGrant("connection", "{{conn}}"), tnSQL(`UPDATE rbac_user_roles SET role_id = 'r_little' WHERE id = 'g2'`))
}

func pvDeployFails() []Step {
	task := func(kind string, more obj) []any {
		state := obj{"status": "stopped", "exitstatus": "OK"}
		maps.Copy(state, more)
		return []any{"GET /nodes/pve1/tasks/" + pvDone + kind + ":1:root@pam!harness:/status", state}
	}
	but := func(pairs ...any) func(testing.TB, *Side) { return guAll(pvLab, pvStorages, guAnswers(pairs...)) }
	wired := []any{"hw.networkBridge", "acmenet", "cloudInit", obj{"ipconfig0": "ip=10.0.0.9/28,gw=10.0.0.1"}}
	return append(tnStage(),
		pvOut("no checksum", "admin", 200, "sums").tnBefore(pvDeployReady()),
		pvOut("no checksum for what is there", "admin", 200, "sums").tnBefore(but("GET /nodes/pve1/storage/isos/content", list{obj{"volid": "isos:import/sums.qcow2"}})),
		pvOut("a storage that holds no disks", "admin", 200, "mirror", "storage", "files").tnBefore(but()),
		pvOut("a storage that is not set up for disks", "admin", 200, "mirror", "storage", "plain"),
		pvOut("an unknown storage", "admin", 200, "mirror", "storage", "nope"),
		pvOut("nowhere to download to", "admin", 200, "mirror").tnBefore(but("GET /nodes/pve1/storage", list{obj{"storage": "local", "type": "dir", "content": "iso", "active": 1, "enabled": 1}})),
		pvOut("a list that fails", "admin", 200, "mirror").tnBefore(but("GET /nodes/pve1/storage/isos/content", PVERefusal{500, "no"})),
		pvOut("no right to download", "admin", 200, "mirror").tnBefore(but("GET /access/permissions", obj{"/": obj{"Sys.Audit": 1}, "/nodes/pve1": nil})),
		pvOut("the right to download from the root", "admin", 200, "mirror").tnBefore(but("GET /access/permissions", obj{"/": obj{"Sys.Audit": 1, "Sys.Modify": 0}, "/storage/isos": obj{"Datastore.AllocateTemplate": 1}})),
		pvOut("a download that is refused", "admin", 200, "mirror").tnBefore(but("POST /nodes/pve1/storage/isos/download-url", PVERefusal{403, "Permission check failed"})),
		pvOut("a download that cannot start", "admin", 200, "mirror").tnBefore(but("POST /nodes/pve1/storage/isos/download-url", PVERefusal{500, "bad url"})),
		pvOut("a download that fails", "admin", 200, "mirror").tnBefore(but(task("download", obj{"exitstatus": "checksum mismatch"})...)),
		pvOut("a download without a task", "admin", 200, "mirror").tnBefore(but("POST /nodes/pve1/storage/isos/download-url", nil)),
		pvOut("a machine that is refused", "admin", 200, "mirror", wired...).tnBefore(but("POST /nodes/pve1/qemu", PVERefusal{500, "VM 300 already exists"})).tnBut(onlyMACs, pvRandom),
		pvOut("a machine whose task fails", "admin", 200, "mirror", wired...).tnBefore(but(task("qmcreate", obj{"exitstatus": "no space"})...)).tnBut(onlyMACs, pvRandom),
		pvOut("a machine that is made at once", "admin", 200, "mirror").tnBefore(but("POST /nodes/pve1/qemu", nil)),
		pvOut("a setting that is refused", "admin", 200, "mirror", wired...).tnBefore(but("PUT /nodes/pve1/qemu/300/config", PVERefusal{400, "invalid format"})).tnBut(onlyMACs, pvRandom, "database.vdc_ipam_allocations", pvMade),
		pvOut("a disk that cannot grow", "admin", 200, "mirror").tnBefore(but("PUT /nodes/pve1/qemu/300/resize", PVERefusal{500, "shrinking disks is not supported"})),
		pvOut("a machine that does not start", "admin", 200, "mirror").tnBefore(but("POST /nodes/pve1/qemu/300/status/start", PVERefusal{500, "no memory"})),
		pvOut("a full network", "admin", 200, "mirror", "hw.networkBridge", "acmetiny").tnBefore(but()),
		pvOut("an address in use", "admin", 200, "mirror", "hw.networkBridge", "acmenet", "cloudInit", obj{"ipconfig0": "ip=10.0.0.2/28"}),
		pvOut("a file on a storage with an odd name", "admin", 400, "mirror", "cloudInit", obj{"customFile": "9x:snippets/a.yaml"}),
		pvOut("an unknown connection", "admin", 500, "mirror", "connectionId", "nope"),
		pvOut("Proxmox is down", "admin", 200, "mirror").tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		pvOut("no database", "admin", 0, "mirror").tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
	)
}

func pvDeployISO() []Step {
	iso := func(name, as string, status int, image string, more ...any) Step {
		return pvOut(name, as, status, image, append([]any{"isoStorage", "isos"}, more...)...)
	}
	wired := func(more ...any) []any {
		return append([]any{"hw.networkBridge", "acmenet", "staticIp", "10.0.0.9", "staticMac", pvMAC + "51"}, more...)
	}
	return append(tnStage("elsewhere", "acme", "acme-else"),
		iso("an ISO from an address", "admin", 200, "iso-url", "vmName", "setup", "cloudInit", obj{"customFile": "nope:snippets/x.yaml"}).tnBefore(pvDeployReady()),
		iso("an ISO on a storage", "admin", 200, "iso-volume", "hw.bios", "ovmf", "hw.tpm", true, "hw.diskBus", "virtio", "hw.agent", false, "hw.vlanTag", 4),
		iso("an ISO that is there", "admin", 200, "iso-url").tnBefore(guAnswers("GET /nodes/pve1/storage/isos/content", list{obj{"volid": "isos:iso/custom-isourl.iso", "content": "iso"}, obj{"volid": "isos:iso/debian.iso", "content": "iso"}})),
		pvOut("an ISO without a storage for it", "admin", 400, "iso-url").tnBut("database.deployments", pvOrphan),
		iso("an ISO on a storage for something else", "admin", 200, "iso-url", "isoStorage", "local-lvm"),
		iso("an ISO on an unknown storage", "admin", 200, "iso-url", "isoStorage", "nope"),
		iso("an ISO that cannot be downloaded", "admin", 200, "iso-url", "ha", true, "storage", "gold").tnBefore(guAll(pvStorages, guAnswers("POST /nodes/pve1/storage/isos/download-url", PVERefusal{500, "no"}))),
		iso("an ISO under high availability", "admin", 200, "iso-url", "ha", true, "storage", "gold").tnBefore(pvStorages),
		iso("an ISO when high availability fails", "admin", 200, "iso-volume", "ha", true, "storage", "gold").tnBefore(guAnswers("POST /cluster/ha/resources", PVERefusal{500, "no quorum"})),
		iso("an ISO with an address", "admin", 200, "iso-volume", wired("vmName", "wired")...).tnBefore(pvLab),
		iso("an ISO with the same address", "admin", 200, "iso-volume", wired()...).tnBut(onlyReads, pvOwnRead),
		iso("an ISO that is refused with the same address", "admin", 200, "iso-volume", wired()...).tnBefore(guAnswers("POST /nodes/pve1/qemu", PVERefusal{500, "no"})),
		iso("an ISO that is refused with a new address", "admin", 200, "iso-volume", wired("staticIp", "10.0.0.10", "staticMac", pvMAC+"52")...).tnBut(onlyReads, pvOwnRead),
		iso("an ISO without an address", "admin", 200, "iso-volume", "hw.networkBridge", "acmenet").tnBefore(pvLab),
		iso("an ISO with an address in use", "admin", 200, "iso-volume", wired("staticIp", "10.0.0.2", "staticMac", pvMAC+"53")...),
		iso("an ISO with the address of another card", "admin", 200, "iso-volume", wired("staticIp", "10.0.0.11")...),
		iso("an ISO with an address and no card", "admin", 200, "iso-volume", "hw.networkBridge", "acmenet", "staticIp", "10.0.0.12").tnBut(onlyReads, pvOwnRead, onlyMACs, pvRandom, "database.vdc_ipam_allocations.added.0.mac", pvRandom),
		iso("an image through a mirror", "admin", 200, "mirror"),
		iso("an ISO without the right to start", "elsewhere", 200, "iso-volume").tnBefore(pvOnly("vm.create")),
		iso("an ISO of a tenant", "acme", 200, "iso-volume", "hw.networkBridge", "vmbr1"),
		iso("an ISO of a tenant from an address", "acme", 200, "iso-url", "hw.networkBridge", "vmbr1", "isoStorage", "local-lvm"),
		iso("an ISO of a tenant to a library", "acme", 403, "iso-url", "hw.networkBridge", "vmbr1"),
		iso("an ISO of a tenant to a foreign storage", "acme", 403, "iso-url", "hw.networkBridge", "vmbr1", "isoStorage", "san"),
		iso("an ISO of a tenant from a foreign storage", "acme", 403, "iso-volume", "hw.networkBridge", "vmbr1", "isoStorage", "san").tnBut(onlyReads, pvSource),
		iso("an ISO of a tenant with a card", "acme", 200, "iso-volume", wired("staticIp", "10.0.0.13", "staticMac", pvMAC+"54")...),
		iso("an ISO of a tenant with a card without the right", "acme-else", 403, "iso-volume", wired("staticIp", "10.0.0.14", "staticMac", pvMAC+"55")...).tnBefore(pvRole("vm.create")).tnBut(onlyReads, pvSource),
	)
}

func pvDeployVDC() []Step {
	out := func(name, as string, status int, image string, more ...any) Step {
		return pvOut(name, as, status, image, append([]any{"hw.networkBridge", "vmbr1", "hw.cores", 1, "hw.memory", 512, "hw.diskSize", "5G"}, more...)...)
	}
	cpu := func(mode, models, standard string, advanced string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE vdcs SET cpu_model_mode = '` + mode + `', cpu_allowed_models = '{` + models + `}', cpu_default_model = ` + standard + `, cpu_advanced_settings = ` + advanced)
	}
	file := func(name string) obj { return obj{"customFile": name} }
	return append(tnStage("acme", "acme-else", "other"),
		out("deploy", "acme", 200, "mirror", "vmName", "mine", "cloudInit", obj{"ciuser": "x"}).tnBefore(pvDeployReady()).tnBut(onlyReads, pvGrown),
		out("deploy on a policy and a network", "acme", 200, "mirror", "storage", "gold", "hw.networkBridge", "acmenet", "cloudInit", obj{}).tnBut(onlyReads, pvGrown, onlyMACs, pvRandom, "database.vdc_ipam_allocations.added.0.mac", pvRandom),
		out("deploy a shared disk", "acme", 200, "custom-disk").tnBut(onlyReads, pvGrown),
		out("deploy its own disk", "acme", 200, "custom-acme-mine", "hw.diskSize", "10G").tnBut(onlyReads, pvGrown),
		out("deploy its own disk with little room", "acme", 200, "custom-acme-mine", "storage", "gold", "hw.diskSize", "1G").tnBefore(tnSQL(`UPDATE vdc_storage_policies SET quota_mb = 20000`)).pvRefused(pvImageBig),
		out("deploy its own address", "acme", 403, "custom-acme-url").tnBefore(tnSQL(`UPDATE vdc_storage_policies SET quota_mb = 40960`)),
		out("deploy an image that is not given", "acme", 403, "custom-import"),
		out("deploy an unknown image", "acme", 400, "nope"),
		out("deploy an image that is given to its vDC", "acme", 200, "custom-import").tnBefore(tnSQL(`INSERT INTO catalog_grants (id, image_id, vdc_id) VALUES ('cg1', 'import', 'v-acme')`)).tnBut(onlyReads, pvGrown),
		out("deploy the image of another tenant", "other", 403, "custom-acme-mine"),
		out("deploy as another tenant", "other", 403, "mirror"),
		out("deploy from the catalog when it is hidden", "acme", 403, "mirror").tnBefore(tnSQL(`UPDATE tenants SET built_in_catalog = false WHERE id = 'acme'`)),
		out("deploy from a hidden blueprint", "acme", 403, "mirror", "blueprintId", "hidden").tnBefore(tnSQL(`UPDATE tenants SET built_in_catalog = true WHERE id = 'acme'`)),
		out("deploy a foreign network", "acme", 403, "mirror", "hw.networkBridge", "vmbr0"),
		out("deploy without a network", "acme", 200, "mirror", "hw.networkBridge", "").pvRefused(pvBare),
		out("deploy a foreign VLAN", "acme", 403, "mirror", "hw.vlanTag", 30),
		out("deploy a VLAN", "acme", 200, "mirror", "hw.vlanTag", 12).tnBut(onlyReads, pvGrown),
		out("deploy a hidden VLAN", "acme", 403, "mirror", "hw.networkModel", "virtio,tag=30"),
		out("deploy a hidden bridge", "acme", 403, "mirror", "hw.networkModel", "virtio,bridge=vmbr0"),
		out("deploy on a foreign storage", "acme", 403, "mirror", "storage", "san"),
		out("deploy on a library", "acme", 403, "mirror", "storage", "isos"),
		out("deploy with a file of its library", "acme", 400, "mirror", "cloudInit", file("isos:snippets/base.yaml")),
		out("deploy with a foreign file", "acme", 403, "mirror", "cloudInit", file("san:snippets/base.yaml")),
		out("deploy with the file of its own blueprint", "acme", 403, "mirror", "blueprintId", "own", "cloudInit", file("san:snippets/base.yaml")),
		out("deploy with the file of a blueprint", "acme", 200, "mirror", "blueprintId", "bp", "cloudInit", file("san:snippets/base.yaml")).tnBut(onlyReads, pvGrown),
		out("deploy with the file of a blueprint that is gone", "acme", 400, "mirror", "blueprintId", "bp", "cloudInit", file("san:snippets/base.yaml")).tnBefore(guAnswers("GET /nodes/pve1/storage/san/content", list{})),
		out("deploy and save", "acme", 200, "mirror", "saveAsBlueprint", true, "blueprintName", "Mine", "ha", false).tnBefore(pvStorages).tnBut(onlyReads, pvGrown),
		out("deploy under high availability", "acme", 403, "mirror", "ha", true),
		out("deploy past the limits", "acme", 409, "mirror", "storage", "gold", "hw.diskSize", "900G", "hw.cores", 100, "hw.memory", 999999),
		out("deploy while the pool cannot be read", "acme", 503, "mirror").tnBefore(guAnswers("GET /pools/apps", PVERefusal{500, "no"})),
		out("deploy on a busy node", "acme", 503, "mirror").tnBefore(guAll(pvLab, guAnswers("GET /cluster/resources", list{obj{"type": "node", "node": "pve1", "status": "offline"}}))),
		out("deploy a foreign processor", "acme", 200, "mirror", "hw.cpu", "EPYC").tnBefore(guAll(pvLab, cpu("selected", "x86-64-v3,host", "'x86-64-v3'", "true"))).tnBut(onlyReads, pvGrown),
		out("deploy an allowed processor", "acme", 200, "mirror").tnBut(onlyReads, pvGrown),
		out("deploy the processor of a blueprint", "acme", 200, "mirror", "blueprintId", "bp", "hw.cpu", "EPYC,flags=+aes").tnBut(onlyReads, pvGrown),
		out("deploy the processor of its own blueprint", "acme", 200, "mirror", "blueprintId", "own", "hw.cpu", "EPYC").tnBut(onlyReads, pvGrown),
		out("deploy flags", "acme", 400, "mirror", "hw.cpu", "host,flags=+aes").tnBefore(cpu("selected", "host", "NULL", "false")),
		out("deploy a processor of the provider", "acme", 200, "mirror", "hw.cpu", "").tnBefore(cpu("custom", "", "'custom-big'", "true")).tnBut(onlyReads, pvGrown),
		out("deploy when there is no processor", "acme", 400, "mirror").tnBefore(cpu("selected", "", "NULL", "true")),
		out("deploy a number outside the range", "acme", 400, "mirror").tnBefore(tnSQL(`UPDATE vdcs SET cpu_model_mode = 'unrestricted'`, `UPDATE tenants SET vmid_range_start = 100, vmid_range_end = 299 WHERE id = 'acme'`)),
		out("deploy a number in use", "acme", 409, "mirror", "vmid", 104),
		out("deploy without the permission", "acme-else", 403, "mirror").tnBefore(tnSQL(`UPDATE tenants SET vmid_range_start = NULL, vmid_range_end = NULL WHERE id = 'acme'`)),
		out("deploy a VLAN without the right", "acme-else", 403, "mirror", "hw.vlanTag", 12, "start", false).tnBefore(pvRole("vm.create")),
		out("deploy without the right to start", "acme-else", 200, "mirror").pvRefused(pvTarget),
		out("deploy stopped without the right to start", "acme-else", 200, "mirror", "start", false).tnBut(onlyReads, pvGrown),
		out("deploy its own disk without the right", "acme-else", 403, "custom-acme-mine", "start", false).tnBut(onlyReads, pvSource),
		out("deploy a machine that is refused", "acme", 200, "mirror", "hw.networkBridge", "acmenet", "cloudInit", obj{"ipconfig0": "ip=10.0.0.9/28"}).tnBefore(guAnswers("POST /nodes/pve1/qemu", PVERefusal{500, "no room on pve1"})).tnBut(onlyMACs, pvRandom),
		tnGet("read why", "acme", "/api/v1/templates/deployments?limit=1", 200),
		out("deploy on a foreign node", "acme", 403, "mirror", "node", "pve9"),
	)
}
