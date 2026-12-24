// Mutating route files (POST/PUT/PATCH/DELETE) that are deliberately NOT wrapped
// with withAudit() because they change nothing: connectivity tests, previews,
// metrics queries sent as POST for their body size, per-user UI preferences.
// Every other mutating route must be wrapped; routeCoverage.test.ts enforces it.
// Keys are route directories relative to src/app/api.
export const READ_ONLY_MUTATION_ROUTES: Readonly<Record<string, string>> = {
  'v1/auth/ldap/diagnose': 'LDAP diagnostics, read-only',
  'v1/auth/ldap/test': 'LDAP connectivity test',
  'v1/backups/restore-drills/preflight': 'Preflight checks, read-only',
  'v1/k8s/clusters/[id]/helm/chart/inspect': 'Reads a chart from Artifact Hub, changes nothing',
  'v1/k8s/clusters/[id]/metrics/source/test': 'Tries the Prometheus source typed in the metrics Source window, stores nothing',
  'v1/connections/[id]/log-collection/preflight': 'Log forwarder preflight of each node, read-only',
  'v1/connections/[id]/log-collection/check': 'Compares the log forwarder of each node with what was installed, changes nothing on the nodes',
  'v1/cve/[connectionId]': 'Triggers a read-only package vulnerability scan',
  'v1/ha/validate': 'Validates a ProxCenter HA configuration, read-only',
  'v1/incidents/for-outages': 'Lookup of the incidents matching a list of outages (POST for a large body), read-only',
  'v1/pbs/[id]/update/preflight': 'Backup server update preflight, read-only',
  'v1/orchestrator/alerts/events': 'Forwards Proxmox events to the orchestrator for analysis',
  'v1/orchestrator/alerts/backup-coverage/check': 'Backup coverage check, read-only',
  'v1/orchestrator/drs/evaluate': 'Recomputes DRS recommendations, executes nothing',
  'v1/orchestrator/drs/recommendations': 'Recomputes DRS recommendations, executes nothing',
  'v1/orchestrator/host-drains/plan': 'Drain plan preview, read-only',
  'v1/orchestrator/notifications/channels/test': 'Sends a test notification',
  'v1/orchestrator/notifications/test-connection': 'SMTP connectivity test',
  'v1/orchestrator/notifications/test': 'Sends a test notification',
  'v1/orchestrator/replication/check-ssh': 'SSH connectivity test',
  'v1/orchestrator/replication/preflight': 'Replication preflight, read-only',
  'v1/orchestrator/reports/preview': 'Report preview, read-only',
  'v1/orchestrator/rolling-updates/preflight': 'Rolling update preflight, read-only',
  'v1/orchestrator/sflow/health/check': 'sFlow health check, read-only',
  'v1/firewall/microseg/[connectionId]/[...path]': 'Not read-only, audited without withAudit(): the lifecycle actions are audited by the orchestrator, the draft writes (and lifecycle calls refused before the orchestrator) inline by the relay through audit(), per the audit flag of lib/microseg/proxyRoutes.ts',
}
