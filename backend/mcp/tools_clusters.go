package mcp

func init() {
	aConnection := arg{name: "connection", at: "id", about: "The id of the connection, from get_inventory or list_guests."}
	add(
		tool{name: "get_inventory", entry: "inventory-tree", foreign: true, list: "data.clusters", drop: []string{"data.clusters.nodes.guests"},
			about: "Show the clusters with their nodes, and the Backup Servers. The guests are in list_guests."},
		tool{name: "list_storage", entry: "storage-list", foreign: true, list: "data",
			about: "List the storages with their size, what is free, and what they are for."},
		tool{name: "list_backups", entry: "pbs-backups", foreign: true, list: "data.backups", pages: "data.pagination.totalItems", drop: []string{"data.pagination"}, fixed: map[string]any{"slim": "1"},
			about: "List the backups on a Backup Server that this token can see.",
			args: []arg{{name: "server", at: "id", about: "The id of the Backup Server, from \"pbsServers\" of get_inventory."},
				{name: "search", optional: true, about: "Only backups whose number, name, comment or place has this text."}}},
		tool{name: "list_backup_jobs", entry: "backup-jobs-list", foreign: true, list: "data.jobs", args: []arg{aConnection},
			about: "List the backup jobs of a connection: when they run, for which guests and where the backups go."},
		tool{name: "get_task", entry: "task-status", foreign: true,
			about: "Show how far a task is that another tool started, and how it ended, with the end of its log.",
			args: []arg{{name: "connection", at: "connectionId", about: "The id of the connection."},
				{name: "node", about: "The node the task runs on, which is the second part of its id."},
				{name: "task", at: "upid", about: "The id of the task, which starts with UPID."}}},
	)
	without("it changes nodes, clusters or their storages, or shows what only their administrators need",
		"storage-connection-list", "storage-attach-pbs", "storage-detach", "storage-config-read", "storage-update", "storage-scan", "storage-san-luns", "storage-content-delete",
		"ha-resource-get", "ha-resource-upsert", "ha-resource-delete", "ha-groups-list", "ha-group-create", "ha-group-get", "ha-group-update", "ha-group-delete",
		"ha-affinity-list", "ha-affinity-create", "ha-affinity-get", "ha-affinity-update", "ha-affinity-delete", "ha-auto-get", "ha-auto-update", "ha-auto-sync",
		"pools-list", "pool-create", "pool-update", "pool-delete",
		"node-network-list", "node-network-create", "node-network-apply", "node-network-revert", "node-iface-get", "node-iface-update", "node-iface-delete", "sdn-apply",
		"fw-aliases-list", "fw-alias-create", "fw-alias-update", "fw-alias-delete", "fw-cluster-get", "fw-cluster-options-update", "fw-cluster-rule-add", "fw-cluster-rule-create", "fw-cluster-rule-update", "fw-cluster-rule-delete",
		"fw-groups-list", "fw-group-create", "fw-group-delete", "fw-group-rule-create", "fw-group-rule-update", "fw-group-rule-delete",
		"fw-ipsets-list", "fw-ipset-create", "fw-ipset-delete", "fw-ipset-entry-create", "fw-ipset-entry-delete",
		"fw-node-get", "fw-node-options-update", "fw-node-rule-add", "fw-node-rule-create", "fw-node-rule-update", "fw-node-rule-delete")
	without("it fetches from or sends to an address that the caller chooses", "storage-download-url", "storage-oci-tags", "storage-oci-pull")
	without("it fills the storages of a node", "aplinfo-list", "aplinfo-download")
	without("it can replace a guest or put files into one", "vm-restore", "gfr-probe", "gfr-jobs-list", "gfr-job-create", "gfr-job-cancel")
	without("it removes backups, or stops that they are made", "pbs-backup-delete", "backup-job-update", "backup-job-delete",
		"pbs-job-prune-create", "pbs-job-prune-update", "pbs-job-prune-delete", "pbs-job-gc-run")
	without("not there yet: jobs are set up in the app", "backup-job-create", "backup-job-get", "backup-job-run", "backup-job-guests", "pbs-backup-verify",
		"pbs-job-sync-create", "pbs-job-sync-update", "pbs-job-sync-delete", "pbs-job-verify-create", "pbs-job-verify-update", "pbs-job-verify-delete",
		"pbs-job-tape-create", "pbs-job-tape-update", "pbs-job-tape-delete", "pbs-job-sync-run", "pbs-job-verify-run", "pbs-job-tape-run")
	without("it is for programs that watch the server", "public-backups", "public-metrics", "public-health")
}
