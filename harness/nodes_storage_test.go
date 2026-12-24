package harness

import (
	"strings"
	"testing"
	"time"
)

func init() {
	scenarios["nodes-storages"] = ndStorages()
	scenarios["nodes-content"], licensed["nodes-content"] = ndContent(), true
	scenarios["nodes-download"], licensed["nodes-download"] = ndDownload(), true
	scenarios["nodes-scan"], licensed["nodes-scan"] = ndScan(), true
	scenarios["nodes-upload"] = ndUpload()
	scenarios["nodes-backup"], licensed["nodes-backup"] = ndBackup(), true
}

// ndLibraries gives the vDC of acme an ISO library it may fill, one it may only
// read and a storage policy.
var ndLibraries = append(append([]string{}, tnAcmeVDC...),
	`DELETE FROM vdc_nodes WHERE id = 'vn2'`,
	`INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads) VALUES ('vi1', 'v-acme', 'local', true), ('vi2', 'v-acme', 'nfs-iso', false)`,
	`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vs2', 'v-acme', 'ceph'), ('vs3', 'v-acme', 'pbs-acme')`,
	`INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd) VALUES ('sp1', '{{conn}}', 'Fast', 'local-lvm', 5000)`,
	`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('vsp1', 'v-acme', 'sp1')`,
)

func ndStorages() []Step {
	const path, target = ndNode + "/storages", ndNode + "/storages?targetVdcId=v-acme"
	return append(ndStage("nobody", "elsewhere", "acme", "other"),
		tnGet("storages", "admin", path, 200).tnBefore(ndRefuser),
		tnGet("storages for disks", "admin", path+"?content=images", 200),
		tnGet("storages for backups", "admin", path+"?content=backup", 200),
		tnGet("no storages", "admin", ndBad+"/good/storages", 200),
		tnGet("storages refused", "admin", ndBad+"/s403/storages", 500),
		tnGet("storages as a visitor", "", path, 401),
		tnGet("storages without the permission", "nobody", path, 403),
		tnGet("storages with a grant on another connection", "elsewhere", path, 403),
		tnGet("storages with a grant on the node", "elsewhere", path, 200).tnBefore(ndScope("node", "{{conn}}:pve1")),
		tnGet("storages for backups with a grant on the node", "elsewhere", path+"?content=backup", 200),
		tnGet("storages with a grant on a storage", "elsewhere", path, 403).tnBefore(ndScope("storage", "{{conn}}:local")),
		ndWarm("admin"),
		tnGet("storages with a grant on a guest", "elsewhere", path, 403).tnBefore(ndScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("storages for images with a grant on a guest", "elsewhere", path+"?content=iso", 200).tnBut("proxmox", ndLive),
		tnGet("storages of another node with a grant on a guest", "elsewhere", ndConn+"/pve2/storages?content=iso", 403).tnBut("proxmox", ndLive),
		tnGet("storages for images with a grant on an empty pool", "elsewhere", path+"?content=iso", 403).tnBefore(ndScope("pool", "none")).tnBut("proxmox", ndLive),
		tnGet("storages without a vDC", "other", path, 500),
		tnGet("storages for images without a vDC", "other", path+"?content=iso", 403),
		tnGet("storages of a vDC", "acme", path, 200).tnBefore(tnSQL(ndLibraries...)),
		tnGet("storages of a vDC for images", "acme", path+"?content=iso", 200),
		tnGet("storages of a vDC for backups", "acme", path+"?content=backup", 200),
		tnGet("storages of a node outside the vDC for images", "acme", ndConn+"/pve2/storages?content=iso", 403),
		tnGet("storages of a node outside the vDC", "acme", ndConn+"/pve2/storages", 500),
		tnGet("storages for a tenant", "admin", target, 200),
		tnGet("storages for a tenant without the permission", "elsewhere", target, 403).tnBefore(ndScope("node", "{{conn}}:pve1")),
		tnGet("storages for a tenant as that tenant", "acme", target, 403),
		tnGet("storages for an unknown vDC", "admin", path+"?targetVdcId=nope", 404),
		tnGet("storages of another connection for a tenant", "admin", ndBad+"/good/storages?targetVdcId=v-acme", 400),
		tnGet("storages as the owner of a cluster", "other", "/api/v1/connections/c-msp/nodes/pve1/storages", 200).tnBefore(tnSQL(ndMSP...)),
		tnGet("storages while Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("storages without a database", "admin", path).tnBefore(breakPVE(Healthy)).tnBut("body.error", tnHidden),
	)
}

func ndContent() []Step {
	const (
		path    = ndNode + "/storage"
		local   = path + "/local/content"
		lvm     = path + "/local-lvm/content"
		library = path + "/nfs-iso/content"
		owner   = "Node lets a tenant delete a disk or backup of anyone on its storages. Go finds out whose it is, see docs/security-fixes.md."
		outside = "Node lets a tenant delete its files on nodes outside its vDC. Go refuses."
	)
	del := func(name, as, path string, status int) Step { return tnSend(name, as, "DELETE", path, nil, status) }
	files := func(_ testing.TB, s *Side) {
		s.PVE.Answer("GET /nodes/pve1/storage/local/content", list{obj{"volid": "local:iso/debian.iso", "content": "iso", "size": 5}, obj{"volid": "local:iso/custom-acme-own.iso", "content": "iso"}, obj{"volid": "local:iso/custom-acme-prod-x.iso", "content": "iso"},
			obj{"volid": "local:iso/custom-gone-x.iso", "content": "iso"}, obj{"volid": "local:import/custom-acme-x.qcow2", "content": "import"}, obj{"volid": "odd", "content": "iso"}, obj{"volid": "local:vztmpl/x.tar.zst", "content": "vztmpl"}, obj{"volid": "local:backup/vzdump-qemu-300.vma", "content": "backup", "vmid": 300}})
		s.PVE.Answer("GET /nodes/pve1/storage/local-lvm/content", list{obj{"volid": "local-lvm:vm-100-disk-0", "content": "images", "vmid": "100"}, obj{"volid": "local-lvm:vm-300-disk-0", "content": "images", "vmid": 300}, obj{"volid": "local-lvm:vm-200-disk-0", "content": "rootdir", "vmid": 200}, obj{"volid": "local-lvm:base", "content": "images"}})
		s.PVE.Answer("GET /nodes/pve1/storage/nfs-iso/content", list{obj{"volid": "nfs-iso:iso/x.iso", "content": "iso"}, obj{"volid": "nfs-iso:import/x.qcow2", "content": "import"}})
		for _, volume := range []string{"local/content/local:iso/debian.iso", "local/content/local:iso/a%20b.iso", "local/content/local:iso/custom-acme-own.iso", "local-lvm/content/local-lvm:vm-100-disk-0", "local-lvm/content/local-lvm:vm-300-disk-0", "local-lvm/content/local-lvm:gone"} {
			s.PVE.Answer("DELETE /nodes/pve1/storage/"+volume, nil)
		}
		s.PVE.Answer("DELETE /nodes/pve2/storage/local/content/local:iso/custom-acme-own.iso", nil)
		s.PVE.Answer("DELETE /nodes/pve1/storage/local/content/local:backup/slow.vma", ndTask("pve1", "imgdel"))
	}
	return append(ndStage("nobody", "elsewhere", "acme", "other"),
		tnGet("content", "admin", local, 200).tnBefore(ndDo(files, ndRefuser, tnTokens("writer: storage:write", "narrow: storage:delete", "reader: storage:read"))),
		tnGet("images only", "admin", local+"?content=iso,import", 200),
		tnGet("no content", "admin", ndBad+"/good/storage/x/content", 200),
		tnGet("content refused", "admin", ndBad+"/s500/storage/x/content", 500),
		tnGet("content as a visitor", "", local, 401),
		tnGet("content without the permission", "nobody", local, 403),
		tnGet("content with a grant on another connection", "elsewhere", local, 403),
		tnGet("content with a grant on the storage", "elsewhere", local, 200).tnBefore(ndScope("storage", "{{conn}}:local")),
		tnGet("content of another storage", "elsewhere", lvm, 403).tnBut("proxmox", ndLive),
		ndWarm("admin"),
		tnGet("content with a grant on a tag", "elsewhere", local, 200).tnBefore(ndScope("tag", "prod")).tnBut("proxmox", ndLive),
		tnGet("content without a vDC", "other", local, 403),
		tnGet("content of a library of a vDC", "acme", local, 200).tnBefore(tnSQL(append(append([]string{}, ndLibraries...), `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t-prod', 'acme-prod', 'Prod', 'iaas', now(), now())`)...)).tnBut(onlyReads, ndAsksGuests),
		tnGet("content of a library to read", "acme", library, 200),
		tnGet("content of a storage of a vDC", "acme", lvm, 200).tnBut(onlyReads, ndAsksGuests, "body.data.1", ndForeign, "body.data.2", ndForeign, "body.data.3", ndForeign),
		tnGet("content of a storage outside the vDC", "acme", path+"/thick/content", 403),
		tnGet("content of a node outside the vDC", "acme", ndConn+"/pve2/storage/local/content", 403),

		del("delete", "admin", local+"/local%3Aiso%2Fdebian.iso", 200),
		del("delete a name with a percent sign", "admin", local+"/local%3Aiso%2Fa%2520b.iso", 200),
		del("delete slowly", "admin", local+"/local%3Abackup%2Fslow.vma", 200),
		del("delete an unknown volume", "admin", local+"/local%3Aiso%2Fnope.iso", 500),
		del("delete a protected volume", "admin", ndBad+"/s500/storage/x/content/x%3Ay", 500),
		del("delete with wrong fields", "admin", ndBad+"/s400e/storage/x/content/x%3Ay", 500),
		del("delete as a visitor", "", local+"/local%3Aiso%2Fdebian.iso", 401),
		del("delete without the permission", "nobody", local+"/local%3Aiso%2Fdebian.iso", 403),
		del("delete with a grant on another storage", "elsewhere", local+"/local%3Aiso%2Fdebian.iso", 403).tnBefore(ndScope("storage", "{{conn}}:local-lvm")),
		del("delete with a grant on the storage", "elsewhere", lvm+"/local-lvm%3Avm-100-disk-0", 200),
		del("delete with a token", "", local+"/local%3Aiso%2Fdebian.iso", 200).tnWith("writer"),
		del("delete with a token for one connection", "", local+"/local%3Aiso%2Fdebian.iso", 200).tnWith("narrow"),
		del("delete with a token elsewhere", "", ndBad+"/good/storage/x/content/x%3Ay", 403).tnWith("narrow"),
		del("delete with a token that reads", "", local+"/local%3Aiso%2Fdebian.iso", 403).tnWith("reader"),
		del("a tenant deletes its file", "acme", local+"/local%3Aiso%2Fcustom-acme-own.iso", 200),
		del("a tenant deletes its file on another node", "acme", ndConn+"/pve2/storage/local/content/local%3Aiso%2Fcustom-acme-own.iso", 200).tnBut("status", outside, "body", outside, "proxmox", outside, "database", outside),
		del("a tenant deletes a file of the provider", "acme", local+"/local%3Aiso%2Fdebian.iso", 403),
		del("a tenant deletes a file of a similar tenant", "acme", local+"/local%3Aiso%2Fcustom-acme-prod-x.iso", 403),
		del("a tenant deletes from a library to read", "acme", library+"/nfs-iso%3Aiso%2Fcustom-acme-x.iso", 403),
		del("a tenant deletes from a shared storage", "acme", path+"/ceph/content/ceph%3Avm-100-disk-0", 403),
		del("a tenant deletes a disk of its guest", "acme", lvm+"/local-lvm%3Avm-100-disk-0", 200).tnBut("proxmox", owner),
		del("a tenant deletes a disk of someone else", "acme", lvm+"/local-lvm%3Avm-300-disk-0", 200).tnBut("status", owner, "body", owner, "proxmox", owner, "database", owner),
		del("a tenant deletes a disk that is not listed", "acme", lvm+"/local-lvm%3Agone", 200).tnBut("status", owner, "body", owner, "proxmox", owner, "database", owner),
		del("another tenant deletes", "other", lvm+"/local-lvm%3Avm-100-disk-0", 403),
		del("delete while Proxmox is down", "admin", local+"/local%3Aiso%2Fdebian.iso", 500).tnBefore(breakPVE(Down)),
		del("a tenant deletes while Proxmox is down", "acme", lvm+"/local-lvm%3Avm-100-disk-0", 403),
		tnGet("content while Proxmox is down", "admin", local, 500),
		tnLost("content without a database", "admin", local).tnBefore(breakPVE(Healthy)).tnBut("body.error", tnHidden),
	)
}

func ndDownload() []Step {
	const url, oci, tags, templates = ndNode + "/storage/local/download-url", ndNode + "/storage/local/oci-pull", ndNode + "/storage/local/oci-tags", ndNode + "/aplinfo"
	iso := func(more ...any) obj {
		o := obj{"url": "https://example.test/x.iso", "content": "iso", "filename": "x.iso"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	post := func(name, as, path string, body any, status int) Step {
		return tnSend(name, as, "POST", path, body, status)
	}
	rights := func(root, node, storage obj) func(testing.TB, *Side) {
		return tnAnswer("GET /access/permissions", obj{"/": root, "/nodes/pve1": node, "/storage/local": storage})
	}
	start := func(_ testing.TB, s *Side) {
		s.PVE.Answer("POST /nodes/pve1/storage/local/download-url", ndTask("pve1", "download"))
		s.PVE.Answer("POST /nodes/pve1/storage/local/oci-registry-pull", ndTask("pve1", "ocipull"))
		s.PVE.Answer("GET /nodes/pve1/query-oci-repo-tags", list{"latest", "1.29", 5})
	}
	digest := strings.Repeat("AB", 32)
	return append(ndStage("nobody", "elsewhere", "acme", "other"),
		post("download", "admin", url, iso(), 200).tnBefore(ndDo(start, ndRefuser, rights(obj{}, obj{"Sys.AccessNetwork": 0}, obj{"Datastore.AllocateTemplate": 1}), tnTokens("writer: storage:write", "narrow: storage:upload", "reader: storage:read", "viewer: storage:read vms:read"))),
		post("download with a checksum", "admin", url, iso("checksum", digest, "checksumAlgorithm", "SHA256", "verifyCertificates", false), 200),
		post("download with a short checksum", "admin", url, iso("checksum", "abcd", "checksumAlgorithm", "sha256"), 400),
		post("download with half a checksum", "admin", url, iso("checksum", digest), 400),
		post("download without a name", "admin", url, iso("filename", ""), 400),
		tnRaw("download with broken JSON", "admin", "POST", url, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		post("download with the rights of an administrator", "admin", url, iso("verifyCertificates", "false"), 200).tnBefore(rights(obj{"Sys.Audit": 1, "Sys.Modify": 1}, obj{}, obj{"Datastore.AllocateTemplate": 0})),
		post("download without any right in Proxmox", "admin", url, iso(), 403).tnBefore(rights(obj{"Sys.Audit": 1}, nil, obj{})),
		post("download that cannot read the rights", "admin", ndBad+"/s403/storage/local/download-url", iso(), 403),
		post("download as a visitor", "", url, iso(), 401),
		post("download without the permission", "nobody", url, iso(), 403),
		post("download with a grant on another connection", "elsewhere", url, iso(), 403),
		post("download with a grant on the storage", "elsewhere", url, iso(), 200).tnBefore(ndDo(rights(nil, obj{"Sys.AccessNetwork": 1}, obj{"Datastore.AllocateTemplate": 1}), ndScope("storage", "{{conn}}:local"))),
		post("download as a tenant", "acme", url, iso(), 403).tnBefore(tnSQL(ndLibraries...)),
		post("download with a token", "", url, iso(), 200).tnWith("writer"),
		post("download with a token from elsewhere", "", url, iso("url", "ftp://example.test/x.iso"), 403).tnWith("narrow"),
		post("download with a token from nowhere", "", url, iso("url", "x"), 403).tnWith("narrow"),
		post("download with a token that reads", "", url, iso(), 403).tnWith("reader"),
		post("download with an FTP address", "admin", url, iso("url", "ftp://example.test/x.iso"), 200),

		post("pull an image", "admin", oci, obj{"reference": " registry.example.test:5000/team/app:1.2 ", "filename": "app-1.2"}, 200),
		post("pull an image without a name", "admin", oci, obj{"reference": "nginx:latest"}, 200),
		post("pull without a tag", "admin", oci, obj{"reference": "registry.example.test:5000/nginx"}, 400),
		post("pull to a wrong name", "admin", oci, obj{"reference": "nginx:latest", "filename": "../x"}, 400),
		tnRaw("pull with broken JSON", "admin", "POST", oci, `{`, 400),
		post("pull with an old Proxmox", "admin", ndBad+"/s501/storage/local/oci-pull", obj{"reference": "nginx:latest"}, 501),
		post("pull that Proxmox refuses", "admin", ndBad+"/s403/storage/local/oci-pull", obj{"reference": "nginx:latest"}, 403),
		post("pull that fails", "admin", ndBad+"/s500/storage/local/oci-pull", obj{"reference": "nginx:latest"}, 502),
		post("pull with wrong fields", "admin", ndBad+"/s400e/storage/local/oci-pull", obj{"reference": "nginx:latest"}, 500),
		post("pull with a grant on the storage", "elsewhere", oci, obj{"reference": "nginx:latest"}, 200),
		post("pull with a token", "", oci, obj{"reference": "nginx:latest"}, 200).tnWith("narrow"),
		tnGet("tags", "admin", tags+"?reference=library/nginx", 200),
		tnGet("tags of an image with a tag", "admin", tags+"?reference=nginx:latest", 400),
		tnGet("no tags", "admin", ndBad+"/good/storage/local/oci-tags?reference=nginx", 200),
		tnGet("tags that cannot be read", "admin", ndBad+"/s500/storage/local/oci-tags?reference=nginx", 502),
		tnGet("tags with a token", "", tags+"?reference=nginx", 200).tnWith("writer"),
		tnGet("tags with a token that reads", "", tags+"?reference=nginx", 403).tnWith("reader"),

		post("download a container", "admin", templates, obj{"storage": "local", "template": "debian-13"}, 200),
		post("download a container to nowhere", "admin", templates, obj{"template": "debian-13"}, 400),
		tnRaw("download a container with broken JSON", "admin", "POST", templates, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		post("download a container that Proxmox refuses", "admin", ndBad+"/s400e/aplinfo", obj{"storage": "local", "template": "x"}, 500),
		post("download a container with a grant on the storage", "elsewhere", templates, obj{"storage": "local", "template": "debian-13"}, 200),
		post("download a container to another storage", "elsewhere", templates, obj{"storage": "ceph", "template": "debian-13"}, 403),
		post("download a container with a token", "", templates, obj{"storage": "local", "template": "debian-13"}, 200).tnWith("narrow"),
		tnGet("containers as a visitor", "", templates, 401),
		tnGet("containers without the permission", "nobody", templates, 403),
		tnGet("containers with a grant on a storage", "elsewhere", templates, 403),
		tnGet("containers as a tenant", "acme", templates, 200),
		tnGet("containers with a token that reads storages", "", templates, 403).tnWith("reader"),
		tnGet("containers with a token", "", templates, 200).tnWith("viewer"),
		post("download while Proxmox is down", "admin", url, iso(), 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		post("pull while Proxmox is down", "admin", oci, obj{"reference": "nginx:latest"}, 500),
	)
}

func ndScan() []Step {
	const scan, luns = ndNode + "/storage-scan", ndNode + "/san-luns"
	post := func(name, as, path string, body any, status int) Step {
		return tnSend(name, as, "POST", path, body, status)
	}
	answers := func(_ testing.TB, s *Side) {
		const n = "GET /nodes/pve1/scan/"
		s.PVE.Answer(n+"nfs", list{obj{"path": "/export", "options": "10.0.0.0/8"}, obj{"path": "/other"}})
		s.PVE.Answer(n+"cifs", list{obj{"share": "backup", "description": "Backups"}, obj{"share": "x", "description": ""}})
		s.PVE.Answer(n+"iscsi", list{obj{"target": "iqn.2025-12.test:t1", "portal": "10.0.0.9:3260"}})
		s.PVE.Answer(n+"lvm", list{obj{"vg": "pve", "free": 0}, obj{"vg": "data"}})
		s.PVE.Answer("GET /nodes/pve1/san/luns", list{obj{"iscsi-target": "iqn.2025-12.test:t1", "wwid": "3600", "state": "optimal", "paths-active": "2", "paths-total": 2, "usage": "unused"},
			obj{"iscsi-target": "iqn.2025-12.test:t1", "wwid": 5, "state": "", "paths-active": "", "paths-total": "x"}, obj{"iscsi-target": "other", "wwid": "1"}, obj{"iscsi-target": "iqn.2025-12.test:t1"}})
	}
	return append(ndStage("other"),
		post("scan a file server", "admin", scan, obj{"type": "nfs", "server": " 10.0.0.9 "}, 200).tnBefore(ndDo(answers, ndRefuser, tnTokens("writer: storage:config", "reader: storage:read", "narrow: storage:write"))),
		post("scan a Windows server", "admin", scan, obj{"type": "cifs", "server": "10.0.0.9", "username": "u", "password": "p&ss word", "domain": ""}, 200),
		post("scan a SAN", "admin", scan, obj{"type": "iscsi", "portal": "10.0.0.9"}, 200),
		post("scan the volume groups", "admin", scan, obj{"type": "lvm"}, 200),
		post("scan something else", "admin", scan, obj{"type": "zfs"}, 400),
		post("scan no server", "admin", scan, obj{"type": "nfs"}, 400),
		post("scan a server with a control character", "admin", scan, obj{"type": "nfs", "server": "a\u0001b"}, 400),
		post("scan a server with a long name", "admin", scan, obj{"type": "nfs", "server": strings.Repeat("a", 1025)}, 400),
		post("scan from an odd node", "admin", ndConn+"/-x/storage-scan", obj{"type": "lvm"}, 400),
		tnRaw("scan with broken JSON", "admin", "POST", scan, `{`, 400),
		tnRaw("scan a list", "admin", "POST", scan, `[]`, 400),
		post("scan that Proxmox refuses", "admin", ndBad+"/s500/storage-scan", obj{"type": "cifs", "server": "s", "password": "refused"}, 422),
		post("scan with wrong fields", "admin", ndBad+"/s400e/storage-scan", obj{"type": "lvm"}, 422),
		post("scan an unknown connection", "admin", "/api/v1/connections/nope/nodes/pve1/storage-scan", obj{"type": "lvm"}, 500),
		post("scan with a token", "", scan, obj{"type": "lvm"}, 200).tnWith("writer"),
		post("scan with a token that reads", "", scan, obj{"type": "lvm"}, 403).tnWith("reader"),
		tnGet("LUNs", "admin", luns+"?storage=san", 200),
		tnGet("LUNs of a storage that is no SAN", "admin", luns+"?storage=ceph", 400),
		tnGet("LUNs of a wrong name", "admin", luns+"?storage=a/b", 400),
		tnGet("LUNs of nothing", "admin", luns, 400),
		tnGet("LUNs of an unknown storage", "admin", luns+"?storage=nope", 500),
		tnGet("LUNs from an old node", "admin", ndConn+"/pve2/san-luns?storage=san", 200),
		tnGet("LUNs from an odd node", "admin", ndConn+"/-x/san-luns?storage=san", 400),
		tnGet("LUNs with a token that reads", "", luns+"?storage=san", 403).tnWith("reader"),
		tnGet("LUNs with a token", "", luns+"?storage=san", 200).tnWith("writer"),
		tnGet("LUNs with a token for another connection", "", ndBad+"/good/san-luns?storage=san", 403).tnWith("narrow"),
		post("scan as the owner of a cluster", "other", "/api/v1/connections/c-msp/nodes/pve1/storage-scan", obj{"type": "lvm"}, 200).tnBefore(tnSQL(ndMSP...)),
		post("scan the provider's cluster as a tenant", "other", scan, obj{"type": "lvm"}, 500),
		tnGet("LUNs while Proxmox is down", "admin", luns+"?storage=san", 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		post("scan while Proxmox is down", "admin", scan, obj{"type": "lvm"}, 504),
		post("scan again while the first may still run", "admin", scan, obj{"type": "lvm"}, 409).tnBefore(breakPVE(Healthy)),
		post("scan without a database", "admin", scan, obj{"type": "lvm"}, 0).ndLost().tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
	)
}

func ndUpload() []Step {
	const path, wrong, progress = ndBad + "/good/storage/local/upload", ndBad + "/s400e/storage/local/upload", "/api/v1/upload-progress/"
	const (
		stranger = "Node lets anyone who may upload to a storage go on with, or stop, the upload of someone else. Go ties it to its user and storage, see docs/security-fixes.md."
		outside  = "Node lets a tenant upload to nodes outside its vDC. Go refuses."
	)
	send := func(name, as, method, path, id, body string, status int, headers ...string) Step {
		return Step{Name: name, As: as, Method: method, Path: path, Raw: body, Status: status}.ndHeader(append([]string{"Content-Type", "application/octet-stream", "X-Upload-Id", id}, headers...)...)
	}
	chunk := func(name, as, path, id, index, size, body string, status int, more ...string) Step {
		return send(name, as, "POST", path, id, body, status, append([]string{"X-Chunk-Index", index, "X-Total-Size", size, "X-File-Name", "x y.iso"}, more...)...)
	}
	end := func(name, as, path, id string, status int, more ...string) Step {
		return send(name, as, "POST", path, id, "", status, append([]string{"X-Finalize", "1"}, more...)...)
	}
	stop := func(name, as, path, id string, status int) Step {
		return send(name, as, "DELETE", path, id, "", status)
	}
	big := strings.Repeat("0123456789abcdef", 5<<16)
	pause := func(testing.TB, *Side) { time.Sleep(200 * time.Millisecond) }
	return append(ndStage("nobody", "elsewhere", "acme", "other"),
		chunk("first part", "admin", path, "u1", "0", "5242890", big, 200).tnBefore(ndRefuser),
		tnGet("progress", "admin", progress+"u1", 200),
		tnGet("progress as a visitor", "", progress+"u1", 401),
		tnGet("progress of someone else", "nobody", progress+"u1", 200),
		chunk("first part again", "admin", path, "u1", "0", "5242890", big, 200),
		chunk("a part too far", "admin", path, "u1", "2", "5242890", "x", 409),
		chunk("a part that is too large", "admin", path, "u1", "1", "5242890", "0123456789a", 413),
		chunk("second part", "admin", path, "u1", "1", "5242890", "\x00\xff34567890", 200),
		end("the end", "admin", path, "u1", 200),
		tnGet("progress at the end", "admin", progress+"u1", 200),
		end("the end again", "admin", path, "u1", 400),
		tnGet("progress of nothing", "admin", progress+"nope", 200),
		chunk("a late part without a start", "admin", path, "u2", "1", "10", "x", 409),
		chunk("a part over the limit", "admin", path, "u2", "0", "9999999", big+"x", 413),
		chunk("a snippet", "admin", path, "u2", "0", "1", "x", 400, "X-Content-Type", "snippets"),
		chunk("a container template", "admin", path, "u2", "0", "3", "abc", 200, "X-Content-Type", "vztmpl", "X-Mime-Type", "application/zstd"),
		end("the end of the template", "admin", path, "u2", 200),
		send("neither a part nor the end", "admin", "POST", path, "u3", "x", 400),
		chunk("a file Proxmox refuses", "admin", wrong, "u3", "0", "3", "abc", 200),
		end("the end of the refused file", "admin", wrong, "u3", 400),
		tnGet("progress of the refused file", "admin", progress+"u3", 200),
		chunk("a file to stop", "admin", path, "u4", "0", "30", "abc", 200),
		stop("stop it", "admin", path, "u4", 200),
		tnGet("progress of the stopped file", "admin", progress+"u4", 200),
		stop("stop it again", "admin", path, "u4", 404),
		chunk("a part after the stop", "admin", path, "u4", "1", "30", "abc", 409),
		send("stop nothing", "admin", "DELETE", path, "", "", 400),
		chunk("a file as a visitor", "", path, "u5", "0", "3", "abc", 401),
		chunk("a file without the permission", "nobody", path, "u5", "0", "3", "abc", 403),
		chunk("a file with a grant on another connection", "elsewhere", path, "u5", "0", "3", "abc", 403),
		stop("stop without the permission", "nobody", path, "u5", 403),
		stop("stop as a visitor", "", path, "u5", 401),
		end("the end without the permission", "nobody", path, "u5", 403),
		chunk("a file with a grant on the storage", "elsewhere", path, "u5", "0", "6", "abc", 200).tnBefore(ndScope("storage", "c-bad:local")),
		chunk("a file for another storage", "elsewhere", ndBad+"/good/storage/other/upload", "u6", "0", "3", "abc", 403),
		stop("stop the file of someone else", "admin", path, "u5", 200).tnBut("status", stranger, "body", stranger, "database", stranger, "bad", stranger),
		stop("the owner stops it", "elsewhere", path, "u5", 404).tnBut("status", stranger, "body", stranger, "database", stranger, "bad", stranger),
		chunk("a file without a vDC", "other", path, "u7", "0", "3", "abc", 403),
		chunk("a file of a tenant", "acme", path, "u7", "0", "3", "abc", 200).tnBefore(tnSQL(
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-bad', 'acme', 'c-bad', 'Bad', 'bad', 'apps')`,
			`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vb1', 'v-bad', 'good')`,
			`INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads) VALUES ('vb1', 'v-bad', 'local', true), ('vb2', 'v-bad', 'ro', false)`, tnNoSampler)),
		end("the end of the file of a tenant", "acme", path, "u7", 200),
		chunk("a template of a tenant", "acme", path, "u8", "0", "3", "abc", 403, "X-Content-Type", "vztmpl"),
		chunk("a file of a tenant to read-only", "acme", ndBad+"/good/storage/ro/upload", "u8", "0", "3", "abc", 403),
		chunk("a file of a tenant for another node", "acme", ndBad+"/other/storage/local/upload", "u8", "0", "3", "abc", 200).tnBut("status", outside, "body", outside, "database", outside),
		end("the end of the file on another node", "acme", ndBad+"/other/storage/local/upload", "u8", 200).tnBefore(pause).tnBut("status", outside, "body", outside, "database", outside, "bad", outside),
		chunk("a file for an unknown connection", "admin", "/api/v1/connections/nope/nodes/x/storage/local/upload", "u9", "0", "3", "abc", 409),
	)
}

func ndBackup() []Step {
	const path = ndNode + "/vzdump"
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	backup := func(vmid, storage any, more ...any) obj {
		o := obj{"vmid": vmid, "storage": storage}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	steps := ndStage("nobody", "elsewhere", "acme", "other")
	steps = append(steps, Step{Name: "add a backup server", As: "admin", Method: "POST", Path: "/api/v1/connections", Status: 201, Save: map[string]string{"pbs conn": "data.id"},
		JSON: obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}})
	snapshots := func(_ testing.TB, s *Side) {
		s.PVE.Answer("GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 100}, obj{"type": "storage"}}})
		s.PBS.Answer("GET /admin/datastore/main/snapshots?ns=tenant-a", list{obj{"backup-id": "100", "backup-type": "vm", "backup-time": pbsDay1}, obj{"backup-id": "100", "backup-type": "vm", "backup-time": pbsDay2}, obj{"backup-id": "300", "backup-type": "vm", "backup-time": pbsDay1}})
	}
	quota := func(most string) func(testing.TB, *Side) {
		return tnSQL(`INSERT INTO vdc_quotas (id, vdc_id, max_backups) VALUES ('vq', 'v-acme', ` + most + `) ON CONFLICT (vdc_id) DO UPDATE SET max_backups = excluded.max_backups`)
	}
	return append(steps,
		post("back up", "admin", backup(100, "local"), 200).tnBefore(ndDo(ndRefuser, tnTokens("writer: backups:write", "reader: backups:read", "narrow: backups:write"))),
		post("back up some guests", "admin", backup("100, 200,100,", "local", "mode", "stop", "compress", nil, "notes", "before {{guestname}} & after"), 200),
		post("back up no guest", "admin", backup("", "local"), 400),
		post("back up to nowhere", "admin", backup(100, nil), 400),
		tnRaw("back up with broken JSON", "admin", "POST", path, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("back up null", "admin", "POST", path, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("back up what Proxmox refuses", "admin", "POST", ndBad+"/s400e/vzdump", backup(100, "local"), 500),
		post("back up as a visitor", "", backup(100, "local"), 401),
		post("back up without the permission", "nobody", backup(100, "local"), 403),
		post("back up with a grant on another connection", "elsewhere", backup(100, "local"), 403),
		post("back up with a grant on the node only", "elsewhere", backup(100, "local"), 403).tnBefore(ndScope("node", "{{conn}}:pve1")),
		post("back up with a token", "", backup(100, "local"), 200).tnWith("writer"),
		post("back up with a token for one connection", "", backup(100, "local"), 200).tnWith("narrow"),
		post("back up with a token that reads", "", backup(100, "local"), 403).tnWith("reader"),
		post("back up without a vDC", "other", backup(100, "local"), 500),
		post("back up a guest of a vDC", "acme", backup(100, "pbs-acme"), 200).tnBefore(ndDo(snapshots, tnSQL(ndLibraries...), tnSQL(
			`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a')`,
			`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name) VALUES ('bs1', 'b1', '{{conn}}', 'pbs-acme')`))),
		post("back up a guest of someone else", "acme", backup("100,200", "pbs-acme"), 404),
		post("back up all guests", "acme", backup(100, "pbs-acme", "all", 1), 403),
		post("back up to a storage outside the vDC", "acme", backup(100, "thick"), 403),
		post("back up to a library", "acme", backup(100, "nfs-iso"), 403),
		post("back up within the quota", "acme", backup(100, "pbs-acme"), 200).tnBefore(quota("3")),
		post("back up over the quota", "acme", backup(100, "pbs-acme"), 409).tnBefore(quota("2")),
		post("back up elsewhere over the quota", "acme", backup(100, "local-lvm"), 200),
		post("back up while the backup server is down", "acme", backup(100, "pbs-acme"), 503).tnBefore(func(_ testing.TB, s *Side) { s.PBS.Break(Down) }).tnBut("backup server", tnRepeated),
		post("back up as the owner of a cluster", "other", backup(100, "local"), 500).tnBefore(tnSQL(ndMSP...)),
		tnSend("back up in the own cluster", "other", "POST", "/api/v1/connections/c-msp/nodes/pve1/vzdump", backup(100, "local"), 200),
		post("back up while Proxmox is down", "admin", backup(100, "local"), 500).tnBefore(breakPVE(Down)),
		post("back up a guest of a vDC while Proxmox is down", "acme", backup(100, "pbs-acme"), 503),
		post("back up without a database", "admin", backup(100, "local"), 0).tnBefore(breakPVE(Healthy)).ndLost().tnBut("body.error", tnHidden),
	)
}
