# Security gaps to fix in the Go port

The port copies behavior faithfully, except for the gaps below. Go fixes each one when its route is ported. The frozen Node code stays as it is.

For each fix, the harness records the Node behavior, marks the Go result as an intended difference, and tests both an allowed and a refused user.

**Checked** means the code was read a second time to confirm the gap. The others come from one review pass, so confirm them when porting. Nothing here was tested on a running system. Paths are relative to `legacy/frontend/src/`.

## The general rules

1. A permission check always names the resource it protects. A check that names none needs a global grant.
2. If a permission, tenant or scope lookup fails, the request fails. It never falls back to showing or allowing more.
3. Every connection, cluster or owner id in a request body is checked against the caller's tenant.
4. Anything that changes a node, returns a credential or deletes data writes an audit record.
5. A GET does not change Proxmox, Kubernetes or a guest. That work moves to a background job or an explicit action.

## Phase 1

| Gap | Source | Fix | Checked |
|---|---|---|---|
| A check with no resource passes for a grant on any single VM, node or connection, except for permissions that need a global grant. | `lib/rbac/index.ts:622` | Rule 1. | Yes |
| Someone who manages one connection can create new ones. | `app/api/v1/connections/route.ts:261` | Need a global `connection.manage` grant. | Yes |
| Template deployment does not check the target for `vm.create`, and checks `vm.start` only for API tokens. | `app/api/v1/templates/deploy/route.ts:82` | Check both on the target, for every caller. | Yes |
| Migration preflight can install packages as root with only `vm.migrate`, and leaves no audit record. | `app/api/v1/migrations/preflight/route.ts:68` | Move installs to their own action, need `node.manage` on the target node, and audit it. | Yes |
| Preparing a node for warm migration also installs as root with only `vm.migrate`. | `app/api/v1/migrations/warm-node-setup/route.ts` | Need `node.manage` on the node. | No |
| Hypervisor inventory routes do not name the connection they read. | `app/api/v1/vmware/[id]/vms/route.ts:21` and the Hyper-V, Nutanix and XCP-ng equivalents | Check `connection.view` on that connection. | Nutanix only |
| Deleting storage content checks the owner only for ISO and import files. | `app/api/v1/connections/[id]/nodes/[node]/storage/[storage]/content/[volid]/route.ts:61` | Check that a disk or backup belongs to one of the tenant's guests. | Yes |
| Cancelling an upload does not check who started it. | `app/api/v1/connections/[id]/nodes/[node]/storage/[storage]/upload/route.ts:155` | Tie the upload to its user and storage. | No |
| Restoring into a virtual datacenter checks only the GPU quota. | `app/api/v1/connections/[id]/nodes/[node]/restore/route.ts:373` | Check CPU, memory, VM count and storage too. | No |
| The node upgrade route returns a raw terminal ticket with only `node.manage`. | `app/api/v1/connections/[id]/nodes/[node]/apt/upgrade/route.ts:30` | Need `node.console`, and never return the ticket. | Permission only |
| The virtual datacenter list and usage history show everything in the tenant when the grant lookup fails. | `app/api/v1/vdcs/route.ts:58`, `app/api/v1/vdcs/[id]/usage/history/route.ts:55` | Rule 2. | List only |
| Backup Server binding routes check for a super admin but not for the provider tenant. | `app/api/v1/admin/vdcs/[id]/pbs-bindings/route.ts:14` | Add the provider tenant check. | No |
| Deleting a Backup Server binding ignores the virtual datacenter in the URL. | `app/api/v1/admin/vdcs/[id]/pbs-bindings/[bindingId]/route.ts:18` | Check that the binding belongs to it. | No |
| Deleting a virtual datacenter continues when the check for remaining guests fails. | `lib/vdc/index.ts:994` | Rule 2. | No |
| Revoking one session leaves the user's kubectl access in place. | `lib/auth/sessions.ts:183` | Decide what one session should revoke, then make it consistent. | No |
| The repeated check of console rights keeps the console open when the lookup fails. | `lib/console/rightsCheck.ts:314` | Retry briefly, then close the console. | No |
| First-run setup is open to anyone who can reach the server until a user exists. | `app/api/v1/auth/setup/route.ts:35` | Always need the setup token. | No |
| Login lockouts can be listed and lifted across all tenants. | `lib/auth/loginLockout.ts:306` | Limit to the caller's tenant, except for the provider. | No |
| Someone limited to some machines can lift any alert silence in the tenant. | `app/api/v1/alerts/silence/route.ts:100` | Use the same scope check as creating one. | No |
| Running tasks, storage and resource overviews are not narrowed to the caller's scope. | `app/api/v1/tasks/running/route.ts:194`, `app/api/v1/storage/route.ts:58`, `lib/resources/overviewBuilder.ts:824` | Filter by infrastructure scope. | No |
| Favorites use a shared "anonymous" user when there is no session. | `app/api/v1/favorites/route.ts:17` | Refuse without a session. | No |
| Compliance profiles trust the connection and author sent in the body. | `app/api/v1/compliance/profiles/route.ts:41`, `app/api/v1/compliance/profiles/[profileId]/activate/route.ts:30` | Rule 3, and take the author from the session. | No |
| Anyone with `connection.view` can read the cluster join information. | `app/api/v1/connections/[id]/cluster/config/route.ts:26` | Need `connection.manage` for the join details. | No |
| Deleting a Velero schedule needs only `backup.view`. | `app/api/v1/k8s/clusters/[id]/velero/schedules/route.ts` | Need `backup.delete`. | No |
| Reading a finished task can unlock a VM over SSH. | `app/api/v1/tasks/[connectionId]/[node]/[upid]/route.ts:850` | Rule 5. | Yes |
| Reading Kubernetes workers or infrastructure can delete objects with only `k8s.view`. | `app/api/v1/k8s/clusters/[id]/workers/route.ts:60`, `lib/k8s/infra/install.ts:293` | Rule 5. | No |

## Phase 3

These routes are replaced by our own designs. The new designs must not repeat these gaps.

- Rolling updates and DRS rules accept a grant on any one cluster for work on another (`lib/rolling/relayRequest.ts:15`).
- Failover, failback and emergency actions share one general permission. They need their own (`app/api/v1/orchestrator/replication/plans/[id]/failover/route.ts:13`).
- Updates to replication jobs, recovery plans and alert rules do not check a changed cluster against the tenant (`app/api/v1/orchestrator/replication/jobs/[id]/route.ts:61`).
- Several tenant checks are skipped when the cluster is missing from the request, or pass when the lookup fails (`lib/orchestrator/executionScope.ts:41`).
- The migration check answers "safe" on any error (`app/api/v1/orchestrator/drs/check-migration/[vmid]/route.ts:95`).
- The recovery plan list shows two sample plans when the orchestrator fails (`app/api/v1/orchestrator/replication/plans/route.ts:12`).
- Vulnerability scans need only `node.view` and write no audit record on the Node side (`app/api/v1/cve/[connectionId]/route.ts:66`).
- The Kubernetes provisioning status returns the cluster's admin credentials without an audit record in the handler. Checked (`app/api/v1/k8s/clusters/provision/[runId]/route.ts:21`).
