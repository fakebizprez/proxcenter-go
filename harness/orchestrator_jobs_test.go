package harness

func init() {
	scenarios["orchestrator-jobs"] = ojJobs()
}

const (
	ojPath   = "/api/v1/orchestrator/jobs"
	ojNarrow = "Node shows every migration to someone with a grant on any one object. Go shows those the grant reaches. See docs/security-fixes.md."
)

// ojRows are migrations of every kind of tenant, in every state.
var ojRows = []string{
	`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c-mia', 'mia', 'theirs', 'pve', 'https://mia.test:8006', 'x', now())`,
	`WITH c AS (INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c-two', 'default', 'second', 'pve', 'not an address', 'x', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
	`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-second', 'acme', 'c-two', 'Second', 'second', 'second')`,
	`INSERT INTO migration_batches (id, source_connection_id, target_connection_id, updated_at) VALUES ('b-1', 'src', '{{conn}}', now())`,
	`INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, source_vm_name, source_host, target_connection_id, target_node, target_storage, target_vmid, config, status, current_step, progress,
			total_disks, current_disk, transfer_speed, projected_downtime_sec, error, started_at, completed_at, created_at, updated_at, batch_id) VALUES
		('j-run', 'default', 'src', 'vm-1', 'web', 'esx1', '{{conn}}', 'pve1', 'local', 120, '{"sourceType": "vcenter", "cutoverMode": "manual", "migrationType": "warm"}', 'transferring', 'disk 1/2', 42, 2, 1, '50 MB/s', 60, NULL, '2026-01-05 10:00', NULL, '2026-01-01', now(), NULL),
		('j-wait', 'default', 'src', 'vm-2', '', NULL, '{{conn}}', 'pve2', 'local', NULL, '{"sourceType": "nutanix"}', 'queued', NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '2026-01-06', now(), 'b-1'),
		('j-pending', 'default', 'src', 'vm-3', NULL, NULL, '{{conn}}', 'pve1', 'local', 0, NULL, 'pending', 'soon', 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '2026-01-07', now(), NULL),
		('j-done', 'acme', 'src', 'vm-4', 'mail', NULL, '{{conn}}', 'pve1', 'local', 100, '{"sourceType": "odd", "cutoverMode": null}', 'completed', 'completed', 100, NULL, NULL, NULL, NULL, NULL, '2026-01-04 10:00', '2026-01-04 11:00:00.5', '2026-01-04', now(), NULL),
		('j-failed', 'default', 'src', 'vm-5', 'db', NULL, 'c-two', 'n1', 'local', NULL, '{"sourceType": ""}', 'failed', 'verify', 3, NULL, NULL, NULL, NULL, 'no room', '2026-01-03 10:00', '2026-01-03 11:00', '2026-01-03', now(), NULL),
		('j-second', 'acme', 'src', 'vm-6', 'shop', NULL, 'c-two', 'n1', 'local', NULL, '{"sourceType": "xcpng"}', 'delta_sync', '', 50, NULL, NULL, NULL, NULL, NULL, '2026-01-02 10:00', NULL, '2026-01-02', now(), NULL),
		('j-stopped', 'default', 'src', 'vm-7', 'old', NULL, 'c-gone-with-a-long-id', 'n1', 'local', NULL, '{}', 'cancelled', NULL, 7, NULL, NULL, NULL, NULL, NULL, NULL, '2026-01-02 11:00', '2026-01-02 09:00', now(), NULL),
		('j-mia', 'mia', 'src', 'vm-8', 'hers', NULL, 'c-mia', 'their', 'local', NULL, '{"sourceType": "hyperv"}', 'completed', NULL, 100, NULL, NULL, NULL, NULL, NULL, '2026-01-01 10:00', '2026-01-01 11:00', '2026-01-01', now(), NULL)`,
}

func ojJobs() []Step {
	get := func(name, as, query string) Step { return tnGet(name, as, ojPath+query, 200) }
	narrow := []string{"body.data", ojNarrow, "body.stats", ojNarrow}
	// More than a page of finished migrations, all newer than the rest.
	const many = `INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, progress, started_at, created_at, updated_at)
		SELECT 'j-many-' || n, 'default', 'src', 'vm-many-' || n, '{{conn}}', 'pve1', 'local', 'completed', 100, '2026-02-01'::timestamp + make_interval(mins => n), '2026-02-01'::timestamp + make_interval(mins => n), now() FROM generate_series(1, 60) n`
	inView := get("list in the view of one vDC", "acme", "")
	inView.Header = map[string]string{"Cookie": "pc_vdc_context=v-second"}
	return cnJoin(cnStage("nobody", "elsewhere", "scoped", "member", "acme", "acme-else", "other", "mia"),
		get("list none", "admin", ""),
		get("list", "admin", "").tnBefore(guAll(tnSQL(tnAcmeVDC...), tnSQL(ojRows...))),
		get("list migrations", "admin", "?type=migration"), get("list another type", "admin", "?type=drs"), get("list all types", "admin", "?type=all&status=all"),
		get("list running ones", "admin", "?status=running"), get("list failed ones", "admin", "?status=failed"), get("list pending ones", "admin", "?status=pending"), get("list an unknown state", "admin", "?status=nope"),
		get("list with a limit", "admin", "?limit=1"), get("list with a limit of nothing", "admin", "?limit=0"), get("list with a limit and more", "admin", "?limit=2x"), get("list with a limit that is no number", "admin", "?limit=x"), get("list with a limit below nothing", "admin", "?limit=-1"),
		tnGet("list as a visitor", "", ojPath, 401), tnGet("list without the permission", "nobody", ojPath, 403),
		get("list with a grant on another connection", "elsewhere", "").tnBut(narrow...),
		get("list with a grant on the connection", "scoped", "").tnBut(narrow...),
		get("list with a grant on a pool", "member", "").tnBut(narrow...),
		get("list with a grant on a guest", "member", "").tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_type = 'vm', scope_target = '{{conn}}:pve1:qemu:120' WHERE id = 'h3'`)).tnBut(narrow...),
		get("list as an IaaS tenant", "acme", ""), inView, get("list as an IaaS tenant with a grant elsewhere", "acme-else", "").tnBut(narrow...), get("list as a tenant without a vDC", "other", ""), get("list as an MSP tenant", "mia", ""),
		get("list many", "admin", "").tnBefore(tnSQL(many)), get("list more", "admin", "?limit=55"),
		tnLost("the database is lost", "admin", ojPath).tnBut("body.error", tnHidden),
	)
}
