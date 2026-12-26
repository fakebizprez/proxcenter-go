# API route list

Every API route in ProxCenter at commit `8e9b48f6`, with what it needs and where it goes in the rewrite. One row is one handler, meaning one HTTP method of one route file.

`routes.json` holds the same list in full, with the source file and line of every call. Tables here show the first few calls and say how many more there are.

## Our own instead

These paths belong to designs of our own. The routes of Node beside them only forwarded to the closed service, and are deleted.

- `balance`, `balance/{id}/empty`: `orchestrator/drs` in part, see `docs/balancing.md`
- `cluster-runs` and what is below it: `orchestrator/rolling-updates` and `orchestrator/host-drains`, see `docs/updates.md`
- `availability/overview`, `availability/settings`, and GET of `sla/policies` and `sla/policies/{id}`: the routes of the same names, with other answers, see `docs/availability.md`
- `incidents` and what is below it: the routes of the same names, with other answers, see `docs/incidents.md`
- `reports` and what is below it: `orchestrator/reports`, see `docs/reports.md`
- `change-log`: `changes`, `changes/recent` and `changes/settings`, see `docs/changes.md`
- `weaknesses` and what is below it: `cve/{connectionId}`, see `docs/weaknesses.md`
- `gpu/load`, `gpu/load/history` and `gpu/load/places`: `gpu/metrics/*`, see `docs/cards.md`
- `task-history/settings`: `events/archive/settings`. `events/archive` now also shows the own copy, see `docs/task-history.md`
- `servers`: `ha/*`, with a server that stands by instead of a cluster of three, see `docs/standby.md`
- `cluster-runs` with the kind `backup-server`, and `cluster-runs/backup-server`: `pbs/{id}/update` and `pbs/{id}/update/preflight`, see `docs/updates.md`
- `zones` and what is below it: `firewall/microseg/{connectionId}/*` and `connections/{id}/log-collection` with all below it, see `docs/zones.md`
- `connections/{id}/sdn/waiting`: new. It lists what an apply would take. `connections/{id}/sdn/apply` refuses with 409 until it gets the digest of that list, when somebody else put something aside. Routes that change a network answer 409 while the cluster is paused, 503 while it does not say what waits, or `notApplied` beside their data, see `docs/network-guard.md`

These have no route of Node beside them:

- `invites`: GET (`admin.users.view`) and POST (`admin.users` and `admin.rbac`), `invites/{id}/resend`: POST (the same), `invites/{id}`: DELETE (`admin.users`), and `invites/accept`: GET and POST (public, with the token of a link), see `docs/invites.md`
- `auth/password/forgot`: POST, and `auth/password/reset`: GET and POST (public, with the token of a link), see `docs/invites.md`
- `auth/password`: POST (signed-in user, own account only, with the old password and a code of the second factor), see `docs/portal.md`

Node has nothing like these:

- `connections/{id}/guests/{type}/{node}/{vmid}/walls`: GET, PUT, which with `look` only says what it would change, see `docs/guest-walls.md`
- `connections/{id}/guests/{type}/{node}/{vmid}/walls`: GET, PUT, see `docs/guest-walls.md`. The GET takes an order in its query, such as `?outbound.blocked=true`, and says what that would do. Like the PUT it needs `vm.walls` then, but for the short `?outbound=blocked` and `?outbound=open`
- `vdcs/{id}/walls`: GET, the walls of the guests of a virtual datacenter
- `admin/balancer-platforms`: GET, what the provider set for load balancers on each cluster, see `docs/load-balancers.md`
- `admin/balancer-platforms/{connection}`: PUT
- `admin/balancer-platforms/{connection}/prepare`: GET, POST, the template that the machines of load balancers are cloned from
- `admin/balancer-platforms/{connection}/prepare/{action}`: POST, with `continue`, `undo` or `stop`
- `admin/balancer-platforms/{connection}/compare`: GET, the rows beside the machines, after an import. `admin/balancer-platforms/{connection}/resume`: POST, `{"seen"}` ends the pause
- `admin/balancers` and `admin/balancers/{balancer}`: GET, all load balancers with their machines, and the log of the last work, `?after=` a line
- `admin/balancers/{balancer}/start`: POST, starts its machines that are off
- `admin/balancer-limits/{vdc}`: PUT, how many load balancers one virtual datacenter may have
- `admin/vdcs/{id}/walls`: GET, PUT, the same for the provider, with the switch for new guests and the go-ahead after an import
- `vdcs/{id}/costs` and `vdcs/{id}/costs/export`: GET, with `costs.view` over the whole vDC. The provider needs `admin.settings.view` and `reports.view`. `vdcs/{id}/costs/budget`: PUT, for a tenant with `costs.manage`. See `docs/tenant-costs.md`
- `admin/showback/tenants`: GET, `admin/showback/tenants/{tenantId}`: PUT, `admin/showback/tenants/{tenantId}/months/{month}/rework`: POST, and `admin/showback/meters`: GET, PUT. The provider with `admin.settings`. See `docs/tenant-costs.md`
- `admin/dns-servers`: GET, POST, `admin/dns-servers/{id}`: GET, PUT, DELETE, and `admin/dns-servers/{id}/test`: POST. The PowerDNS servers of the provider, with `admin.settings.view` to look and `admin.settings` to change. See `docs/tenant-dns.md`
- `admin/dns-servers/{id}/grants/{vdcId}`: PUT, DELETE, `admin/dns-servers/{id}/zones`: GET, POST, and `admin/dns-servers/{id}/held/{name}`: DELETE. Who may use a server, a zone on the word of the provider, and the end of a hold, with `admin.settings.vdcs`
- `vdcs/{id}/dns/zones`: GET, POST, `vdcs/{id}/dns/zones/{zoneId}`: GET, DELETE, with `prove` and `look` (POST) and `file` (GET) below it. With `dns.view` and `dns.manage` over the whole vDC
- `vdcs/{id}/dns/zones/{zoneId}/records`: GET, and `vdcs/{id}/dns/zones/{zoneId}/records/{type}/{name}`: GET, PUT, DELETE. With `follow`, a set follows a public address or a balancer
- `vdcs/{id}/dns/reverse/{address}`: GET, PUT, DELETE. The reverse name of a public address that the vDC has

Node has nothing like these:

- `admin/database-platforms`: GET, POST, see `docs/databases.md`
- `admin/database-platforms/check`: POST
- `admin/database-platforms/{id}`: GET, PUT, DELETE
- `admin/database-platforms/{id}/grants/{vdcId}`: PUT, DELETE
- `admin/database-platforms/{id}/databases`: GET
- `admin/database-platforms/{id}/databases/{database}`: GET, DELETE
- `admin/database-platforms/{id}/databases/{database}/backups`: DELETE
- `admin/database-platforms/{id}/databases/{database}/settle`: POST
- `vdcs/{id}/databases`: GET, POST. The GET takes an order in its query, such as `?platform=…&size=small`, and says in words what it comes to. Like the POST it needs `database.manage` then
- `vdcs/{id}/databases/{database}`: GET, PATCH, DELETE. The GET takes a change in its query, such as `?storageGb=30`, with `database.manage` too
- `vdcs/{id}/databases/{database}/continue`: POST
- `vdcs/{id}/databases/{database}/backups`: GET, POST, DELETE
- `vdcs/{id}/databases/{database}/password/show` and `…/reset`: POST

The portal for tenants has pages and files below `/portal`. They are no routes of the API, and are in `docs/portal.md`.

AI agents use `/mcp` with an API token. It is no route of the API either: each of its tools calls one that is, see `docs/mcp.md`. What agents may do with a token is `settings/api-tokens/{id}/mcp` (GET, PUT), for `admin.apitokens` and a signed-in person only.

- `vdcs/{id}/costs` and `vdcs/{id}/costs/export`: GET, with `costs.view` over the whole vDC. The provider needs `admin.settings.view` and `reports.view`. `vdcs/{id}/costs/budget`: PUT, for a tenant with `costs.manage`. See `docs/tenant-costs.md`
- `admin/showback/tenants`: GET, `admin/showback/tenants/{tenantId}`: PUT, `admin/showback/tenants/{tenantId}/months/{month}/rework`: POST, and `admin/showback/meters`: GET, PUT. The provider with `admin.settings`. See `docs/tenant-costs.md`
- `admin/public-ip-pools`: GET, POST, and `admin/public-ip-pools/{id}`: GET, PUT, DELETE. `admin/public-ip-pools/{id}/grants/{vdcId}`: PUT, DELETE. `admin/public-ip-pools/{id}/addresses`: GET. `admin/public-ip-pools/{id}/look`: POST. The provider with `admin.settings.view` to look and `admin.settings.vdcs` to change. See `docs/public-addresses.md`
- `vdcs/{id}/balancer-certificates`: GET, POST, and `vdcs/{id}/balancer-certificates/{certificate}`: PUT, DELETE. With the same two permissions
- `vdcs/{id}/balancers`: GET, POST, and `vdcs/{id}/balancers/{balancer}`: GET, PUT, DELETE with `?name=`. `vdcs/{id}/balancers/{balancer}/health`: GET. `vdcs/{id}/balancers/{balancer}/continue` and `vdcs/{id}/balancers/{balancer}/renew`: POST. With `balancer.view` to look and `balancer.manage` to change, see `docs/load-balancers.md`
- `vdcs/{id}/public-ips`: GET, POST, and `vdcs/{id}/public-ips/{ipId}`: GET, PUT, DELETE. `vdcs/{id}/public-ips/{ipId}/plan`: GET, and `/attach` and `/detach`: POST, which also need `vm.config.nic` on the guest. With `publicip.view` to look and `publicip.manage` to change over the whole vDC, also as a role for its pool alone. See `docs/public-addresses.md`
For the portal, three routes do more than those of Node:
- `admin/public-ip-pools`: GET, POST, and `admin/public-ip-pools/{id}`: GET, PUT, DELETE. `admin/public-ip-pools/{id}/grants/{vdcId}`: PUT, DELETE. `admin/public-ip-pools/{id}/addresses`: GET. `admin/public-ip-pools/{id}/look`: POST, and `admin/public-ip-pools/{id}/addresses/{ipId}/settle`: POST. The provider with `admin.settings.view` to look and `admin.settings.vdcs` to change. See `docs/public-addresses.md`
- `vdcs/{id}/public-ips`: GET, POST, and `vdcs/{id}/public-ips/{ipId}`: GET, PUT, DELETE. `vdcs/{id}/public-ips/{ipId}/plan`: GET, and `/attach` and `/detach`: POST, which also need `vm.config.nic` on the guest. With `publicip.view` to look and `publicip.manage` to change over the whole vDC, also as a role for its pool alone. API tokens reach all of them with `publicips:read` and `publicips:write`. See `docs/public-addresses.md`

  In a cluster with a pool, some routes refuse with 409 `PUBLIC_ADDRESS` what would move, copy or change a public card: PUT `config`, `restore` with `live`, `template`, `start`, `reboot` and `resume`, a rollback, `migrate`, `move-vdc`, `remote-migrate` and `handover`. DELETE of a guest answers with `publicAddress` and `notice` when its vDC keeps an address.

For the portal, three routes do more than those of Node:
For the portal, some routes do more than those of Node:

- GET `connections/{id}/guests/{type}/{node}/{vmid}/config` has in `pendingDelete` what is out of the configuration, but in use until the next start of the guest, such as a card that is still connected.
- GET, POST and PUT `firewall/vms/{connectionId}/{node}/{vmType}/{vmid}`, and PUT and DELETE of its `rules/{pos}`, also work for somebody of a tenant with virtual datacenters who holds `vm.firewall` on the guest, with narrower rules, see “What tenants cannot do today” in `docs/portal.md`.
- PUT `connections/{id}/guests/{type}/{node}/{vmid}/config` takes `seen`, the digest of the configuration that somebody saw. If it is another one now, it answers 409 and changes nothing.
- GET `connections/{id}/guests/{type}/{node}/{vmid}/status` answers `paused: true` for a machine that was paused. Its `status` stays `running`, as Proxmox has it.
- GET `vdcs` and GET `admin/vdcs/{id}/usage` keep the figures of before while a cluster does not answer, with their `lastSyncedAt`. Node writes zeros then. A vDC that was never counted has no `usage`.
- GET `vdcs` and GET `admin/vdcs/{id}` have in `offers` what the provider has opened for a vDC besides machines and networks. So far that is `public-ips`, `dns` and `databases`. Without any, there is no such field. The list is in `backend/vdc/offers.go`.

## Requests that can be sent again

These POST routes take a key in the header `Idempotency-Key`. The same request sent again with the same key never makes a second one, see `docs/safe-retries.md`. `TestOnceRoutes` in `backend/server` holds the list.

- `admin/public-ip-pools`
- `admin/dns-servers`, `admin/dns-servers/{id}/zones` and `vdcs/{id}/dns/zones`
- `admin/database-platforms`
- `connections/{id}/backup-jobs`
- `connections/{id}/guests/{type}/{node}`
- `connections/{id}/guests/{type}/{node}/{vmid}/clone`
- `connections/{id}/nodes/{node}/restore`
- `templates/deploy`
- `vdcs/{id}/public-ips`
- `vdcs/{id}/balancers` and `vdcs/{id}/balancer-certificates`
- `vdcs/{id}/databases`

## What Go says besides

Node leaves these out without a word. They are there only when something is missing.

- `meta.unavailable` of `events` and `tasks/running`: the clusters and nodes whose tasks could not be read, as `events/archive` has it. All three also name a cluster that did not list its guests, when the caller sees only the tasks of some. A tenant with virtual datacenters gets no node.
- `unread` of `connections/{id}/backup-jobs/runs`, for a tenant: a node of its own did not tell everything. `runsHidden` of a job: it has runs that the tenant does not see, because of a guest that is not in its pool.
- `guestsUnread` of `vdcs/{id}/vnets/{vnet}/ipam`: the cluster did not list its guests, so `vm` is null for all addresses.

`audit` takes several categories with commas between them. Its `search` takes small letters for capital ones and also finds a whole `resource_id`. `vdcs/{id}/evpn-networks/{networkId}` accepts a virtual datacenter that is switched off when the network is there already.

## Moved to Go

Node's version of these is deleted, and what it did is recorded in `harness/testdata/`. The `/api/internal` routes for consoles, terminals and the kubectl relay are gone, because only Node's own sockets and relay called them.

- `/api/acme/challenge/{token}`: GET
- `/api/auth/[...nextauth]`: GET, POST
- `/api/health`: GET
- `/api/health/live`: GET
- `/api/internal/ws/k8s-exec/{session}`: GET
- `/ws/k8s-exec/{session}`: GET
- `admin/config-backup/export`: POST
- `admin/config-backup/import`: POST
- `admin/config-backup/inspect`: POST
- `admin/connections`: GET
- `admin/connections/{id}/available-resources`: GET
- `admin/connections/{id}/green-config`: GET, PUT
- `admin/connections/{id}/node-addresses`: GET
- `admin/connections/{id}/nodes/{node}/green-config`: PUT, DELETE
- `admin/connections/{id}/provider-bridges`: GET
- `admin/connections/{id}/storage-policies`: GET, POST
- `admin/connections/{id}/storage-policies/{policyId}`: PUT, DELETE
- `admin/connections/{id}/storage-policies/{policyId}/apply`: POST
- `admin/connections/{id}/storage-policies/{policyId}/disks`: GET
- `admin/datacenters`: GET, POST
- `admin/datacenters/{id}`: GET, PUT, DELETE
- `admin/datacenters/{id}/assignments`: GET, PUT
- `admin/evpn-zones`: GET, POST
- `admin/evpn-zones/collisions`: GET, POST
- `admin/evpn-zones/discover`: GET
- `admin/evpn-zones/{id}`: GET, PUT, DELETE
- `admin/evpn-zones/{id}/members`: POST, PUT, DELETE
- `admin/green-assignments`: GET
- `admin/pbs-connections/{id}/datastores`: GET
- `admin/pbs-connections/{id}/fingerprint`: POST
- `admin/sessions`: GET, DELETE
- `admin/sessions/{sid}`: DELETE
- `admin/showback`: GET
- `admin/showback/export`: GET
- `admin/showback/settings`: GET, PUT
- `admin/tenant-networks`: GET, POST
- `admin/tenant-networks/{id}`: GET, PUT, DELETE
- `admin/tenant-networks/{id}/members`: POST, DELETE
- `admin/tenant-networks/{id}/reachability`: POST
- `admin/tenant-networks/{id}/sync`: POST
- `admin/users/{id}/2fa/clear-requirement`: POST
- `admin/users/{id}/2fa/disable`: POST
- `admin/users/{id}/2fa/require`: POST
- `admin/users/{id}/sessions`: DELETE
- `admin/vdc-usage-history/deleted`: GET
- `admin/vdcs`: GET, POST
- `admin/vdcs/{id}`: GET, PUT, DELETE
- `admin/vdcs/{id}/pbs-bindings`: GET, POST
- `admin/vdcs/{id}/pbs-bindings/{bindingId}`: DELETE
- `admin/vdcs/{id}/pbs-bindings/{bindingId}/retry-pve-storage`: POST
- `admin/vdcs/{id}/shared-bridges`: GET, PUT
- `admin/vdcs/{id}/transport/provision`: GET, POST
- `admin/vdcs/{id}/usage`: GET
- `admin/vdcs/{id}/usage/history`: GET
- `admin/vdcs/{id}/zone`: GET, POST
- `ai/actions/execute`: POST
- `ai/chat`: POST
- `ai/chat/stream`: POST
- `ai/models`: POST
- `ai/status`: GET
- `ai/test`: POST
- `alert-rules`: GET, POST
- `alert-rules/{id}`: GET, PUT, PATCH, DELETE
- `alerts`: GET, POST, PATCH, DELETE
- `alerts/batch`: DELETE
- `alerts/silence`: GET, POST, DELETE
- `alerts/sync`: POST
- `app/status`: GET
- `audit`: GET
- `audit/retention`: GET
- `auth/2fa/disable`: POST
- `auth/2fa/enroll/start`: POST
- `auth/2fa/enroll/verify`: POST
- `auth/2fa/recovery-codes/regenerate`: POST
- `auth/2fa/status`: GET
- `auth/ldap`: GET, PUT
- `auth/ldap/test`: POST (it answers what `auth/ldap/diagnose` did too)
- `auth/me/tenants`: GET. A tenant that sees its costs in this month has `costsShown: true` (`docs/tenant-costs.md`)
- `auth/oidc`: GET, PUT
- `auth/oidc/connections`: GET
- `auth/oidc/connections/[tenantId]`: GET, PUT, DELETE
- `auth/oidc/logout-url`: GET
- `auth/oidc/test`: POST
- `auth/providers`: GET
- `auth/sessions`: GET, DELETE
- `auth/sessions/[sid]`: DELETE
- `auth/setup`: GET, POST
- `auth/switch-tenant`: POST
- `backups/coverage`: GET
- `broadcasts/active`: GET
- `clusters`: GET
- `compliance/frameworks`: GET
- `compliance/frameworks/{frameworkId}/report`: GET
- `compliance/hardening/{connectionId}`: GET
- `compliance/hardening/{connectionId}/acceptances`: GET, POST, DELETE
- `compliance/kubernetes`: GET
- `compliance/kubernetes/{clusterId}`: GET
- `compliance/kubernetes/{clusterId}/acceptances`: GET, POST, DELETE
- `compliance/kubernetes/{clusterId}/frameworks`: GET
- `compliance/login-lockouts`: GET, DELETE
- `compliance/policies`: GET, PUT
- `compliance/profiles`: GET, POST
- `compliance/profiles/{profileId}`: GET, PUT, DELETE
- `compliance/profiles/{profileId}/activate`: POST
- `compliance/report-jobs`: POST
- `compliance/report-jobs/{jobId}`: GET
- `compliance/report-jobs/{jobId}/download`: GET
- `connections`: GET, POST
- `connections/{id}`: GET, PATCH, DELETE
- `connections/{id}/backup-jobs`: GET, POST
- `connections/{id}/backup-jobs/runs`: GET
- `connections/{id}/backup-jobs/runs/{node}/{upid}`: GET
- `connections/{id}/backup-jobs/{jobId}`: GET, POST, PUT, DELETE
- `connections/{id}/backup-jobs/{jobId}/guests`: POST
- `connections/{id}/ceph`: GET
- `connections/{id}/ceph/crush`: GET
- `connections/{id}/ceph/exporter`: GET
- `connections/{id}/ceph/flags`: GET, PUT, DELETE
- `connections/{id}/ceph/init`: POST
- `connections/{id}/ceph/live`: GET
- `connections/{id}/ceph/log`: GET
- `connections/{id}/ceph/pools`: POST
- `connections/{id}/ceph/pools/{pool}`: PUT, DELETE
- `connections/{id}/ceph/preflight`: GET
- `connections/{id}/ceph/status`: GET
- `connections/{id}/check`: POST
- `connections/{id}/cluster`: GET
- `connections/{id}/cluster/config`: GET, POST
- `connections/{id}/cluster/mapping/{kind}`: GET
- `connections/{id}/cluster/metrics/server`: GET, POST
- `connections/{id}/cluster/metrics/server/{serverId}`: GET, PUT, DELETE
- `connections/{id}/cluster/nextid`: GET
- `connections/{id}/cluster/notifications/endpoints/{type}/{name}`: GET, POST, PUT, DELETE
- `connections/{id}/cluster/notifications/matchers`: GET, POST
- `connections/{id}/cluster/notifications/matchers/{name}`: GET, POST, PUT, DELETE
- `connections/{id}/cluster/notifications/targets`: GET
- `connections/{id}/cluster/options`: GET, PUT
- `connections/{id}/detect-ceph`: POST
- `connections/{id}/diagnostics`: GET
- `connections/{id}/file-restore`: GET
- `connections/{id}/file-restore/download`: GET
- `connections/{id}/file-restore/preview`: GET
- `connections/{id}/fingerprint`: GET
- `connections/{id}/firewall/aliases`: GET
- `connections/{id}/firewall/groups`: GET
- `connections/{id}/firewall/ipset`: GET
- `connections/{id}/firewall/options`: GET
- `connections/{id}/firewall/rules`: GET
- `connections/{id}/guests/trends`: POST
- `connections/{id}/guests/{type}/{node}`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}`: DELETE
- `connections/{id}/guests/{type}/{node}/{vmid}/clone`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/config`: GET, PUT
- `connections/{id}/guests/{type}/{node}/{vmid}/console`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/disk/move`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/disk/resize`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/disk/snapshot-refs`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/green`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/guest`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/migrate`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/migrate/pending-check`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/migrate/snapshot-check`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/migrate/storage-check`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/move-vdc`: GET, POST
- `connections/{id}/guests/{type}/{node}/{vmid}/remote-migrate`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/remote-migrate/check`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/remote-migrate/handover`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/remote-migrate/prepare`: GET, POST
- `connections/{id}/guests/{type}/{node}/{vmid}/remote-migrate/shared-storage`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/screenshot`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/spice`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/status`: GET
- `connections/{id}/guests/{type}/{node}/{vmid}/template`: POST
- `connections/{id}/guests/{type}/{node}/{vmid}/unlock`: GET, POST
- `connections/{id}/guests/{type}/{node}/{vmid}/{action}`: POST
- `connections/{id}/ha`: GET
- `connections/{id}/ha/affinity-rules`: GET, POST
- `connections/{id}/ha/affinity-rules/{ruleId}`: GET, PUT, DELETE
- `connections/{id}/ha/auto-ha`: GET, PUT
- `connections/{id}/ha/auto-ha/sync`: POST
- `connections/{id}/ha/{sid}`: GET, POST, DELETE
- `connections/{id}/network-choices`: GET
- `connections/{id}/networks`: GET
- `connections/{id}/nodes`: GET
- `connections/{id}/nodes/trends`: POST
- `connections/{id}/nodes/{node}/aplinfo`: GET, POST
- `connections/{id}/nodes/{node}/apt`: GET, POST
- `connections/{id}/nodes/{node}/apt/repositories`: GET
- `connections/{id}/nodes/{node}/apt/upgrade`: POST
- `connections/{id}/nodes/{node}/ceph`: GET
- `connections/{id}/nodes/{node}/ceph/create`: POST
- `connections/{id}/nodes/{node}/ceph/disks`: GET
- `connections/{id}/nodes/{node}/ceph/exporter`: GET
- `connections/{id}/nodes/{node}/ceph/install`: GET, POST
- `connections/{id}/nodes/{node}/ceph/noout`: GET, POST, DELETE
- `connections/{id}/nodes/{node}/ceph/osd`: POST
- `connections/{id}/nodes/{node}/ceph/osd/{osdid}`: POST, DELETE
- `connections/{id}/nodes/{node}/ceph/osd/{osdid}/ok-to-stop`: POST
- `connections/{id}/nodes/{node}/ceph/service`: POST
- `connections/{id}/nodes/{node}/check-sshfs`: GET
- `connections/{id}/nodes/{node}/cpu-models`: GET
- `connections/{id}/nodes/{node}/disks`: GET
- `connections/{id}/nodes/{node}/hardware/pci`: GET
- `connections/{id}/nodes/{node}/hardware/usb`: GET
- `connections/{id}/nodes/{node}/local-vms`: GET
- `connections/{id}/nodes/{node}/machines`: GET
- `connections/{id}/nodes/{node}/maintenance`: GET, POST, DELETE
- `connections/{id}/nodes/{node}/network`: GET, POST, PUT, DELETE
- `connections/{id}/nodes/{node}/network/{iface}`: GET, PUT, DELETE
- `connections/{id}/nodes/{node}/notes`: GET, PUT
- `connections/{id}/nodes/{node}/replication`: GET, POST, PUT, DELETE
- `connections/{id}/nodes/{node}/replication/{jobId}`: GET, POST, DELETE
- `connections/{id}/nodes/{node}/replication/{jobId}/schedule_now`: POST
- `connections/{id}/nodes/{node}/report`: GET
- `connections/{id}/nodes/{node}/restore`: POST
- `connections/{id}/nodes/{node}/san-luns`: GET
- `connections/{id}/nodes/{node}/sensors`: GET
- `connections/{id}/nodes/{node}/status`: GET, POST
- `connections/{id}/nodes/{node}/storage-scan`: POST
- `connections/{id}/nodes/{node}/storage/{storage}/content`: GET
- `connections/{id}/nodes/{node}/storage/{storage}/content/{volid}`: DELETE
- `connections/{id}/nodes/{node}/storage/{storage}/download-url`: POST
- `connections/{id}/nodes/{node}/storage/{storage}/oci-pull`: POST
- `connections/{id}/nodes/{node}/storage/{storage}/oci-tags`: GET
- `connections/{id}/nodes/{node}/storage/{storage}/upload`: POST, DELETE
- `connections/{id}/nodes/{node}/storages`: GET
- `connections/{id}/nodes/{node}/subscription`: GET, POST, PUT, DELETE
- `connections/{id}/nodes/{node}/syslog`: GET
- `connections/{id}/nodes/{node}/system`: GET, PUT
- `connections/{id}/nodes/{node}/terminal`: POST
- `connections/{id}/nodes/{node}/updates`: GET
- `connections/{id}/nodes/{node}/upgrade`: GET, POST
- `connections/{id}/nodes/{node}/upgrade/reboot`: POST
- `connections/{id}/nodes/{node}/vzdump`: POST
- `connections/{id}/owner`: PUT
- `connections/{id}/pools`: GET, POST, PUT, DELETE
- `connections/{id}/replicable-vms`: GET
- `connections/{id}/replication-storages`: GET
- `connections/{id}/resources`: GET
- `connections/{id}/rrd`: GET
- `connections/{id}/rrd/batch`: POST
- `connections/{id}/sdn/apply`: POST
- `connections/{id}/sdn/controllers`: GET
- `connections/{id}/sdn/dns`: GET
- `connections/{id}/sdn/fabrics`: GET
- `connections/{id}/sdn/ipams`: GET
- `connections/{id}/sdn/ipams/{ipam}/status`: GET
- `connections/{id}/sdn/status`: GET
- `connections/{id}/sdn/vnets`: GET, POST
- `connections/{id}/sdn/vnets/{vnet}`: PUT, DELETE
- `connections/{id}/sdn/vnets/{vnet}/firewall/rules`: GET
- `connections/{id}/sdn/vnets/{vnet}/subnets`: GET, POST
- `connections/{id}/sdn/vnets/{vnet}/subnets/{subnet}`: PUT, DELETE
- `connections/{id}/sdn/waiting`: GET, our own
- `connections/{id}/sdn/zone-options`: GET
- `connections/{id}/sdn/zones`: GET, POST
- `connections/{id}/sdn/zones/{zone}`: PUT, DELETE
- `connections/{id}/snapshots`: GET
- `connections/{id}/storage`: GET, POST
- `connections/{id}/storage/{storage}`: GET, PUT, DELETE
- `connections/{id}/tag-access`: GET
- `connections/{id}/test-ssh`: POST
- `connections/{id}/tls`: GET, POST
- `connections/{id}/usage`: GET
- `connections/{id}/vdc-placement`: GET
- `connections/{id}/version`: GET
- `dashboard`: GET
- `dashboard/layout`: GET, POST, PUT, PATCH, DELETE
- `events`: GET
- `events/archive`: GET
- `favorites`: GET, POST, DELETE
- `firewall`: GET
- `firewall/aliases/{connectionId}`: GET, POST
- `firewall/aliases/{connectionId}/{name}`: PUT, DELETE
- `firewall/cluster/{connectionId}`: GET, POST, PUT
- `firewall/cluster/{connectionId}/rules`: POST
- `firewall/cluster/{connectionId}/rules/{pos}`: PUT, DELETE
- `firewall/coverage/{connectionId}`: GET
- `firewall/group-usage/{connectionId}`: GET
- `firewall/groups/{connectionId}`: GET, POST
- `firewall/groups/{connectionId}/{groupName}`: DELETE
- `firewall/groups/{connectionId}/{groupName}/rules`: POST
- `firewall/groups/{connectionId}/{groupName}/rules/{pos}`: PUT, DELETE
- `firewall/ipsets/{connectionId}`: GET, POST
- `firewall/ipsets/{connectionId}/{ipsetName}`: PUT, DELETE
- `firewall/ipsets/{connectionId}/{ipsetName}/entries`: POST
- `firewall/ipsets/{connectionId}/{ipsetName}/entries/{cidr}`: DELETE
- `firewall/logs/{connectionId}`: GET
- `firewall/nodes/{connectionId}/{node}`: GET, POST, PUT
- `firewall/nodes/{connectionId}/{node}/rules`: POST
- `firewall/nodes/{connectionId}/{node}/rules/{pos}`: PUT, DELETE
- `firewall/publish/{connectionId}`: POST
- `firewall/vms/{connectionId}/{node}/{vmType}/{vmid}`: GET, POST, PUT
- `firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/log`: GET
- `firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/nic-firewall`: PUT
- `firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/rules/{pos}`: PUT, DELETE
- `gpu`: GET
- `gpu/actions`: POST
- `gpu/actions/candidates`: GET
- `gpu/actions/profiles`: GET
- `gpu/billing`: GET
- `gpu/billing/export`: GET
- `gpu/billing/settings`: GET, PUT
- `guest-file-restore/jobs`: GET, POST
- `guest-file-restore/jobs/{id}`: GET
- `guest-file-restore/jobs/{id}/cancel`: POST
- `guest-file-restore/probe`: POST
- `guests/{vmid}/backups`: GET
- `guests/{vmid}/features`: GET
- `guests/{vmid}/notes`: GET, PUT
- `guests/{vmid}/snapshots`: GET, POST, DELETE
- `guests/{vmid}/snapshots/{snapname}`: POST, PUT
- `guests/{vmid}/tasks`: GET
- `hosts`: GET
- `hosts/tags`: PATCH
- `hosts/{id}`: PATCH, DELETE
- `hyperv/{id}/status`: GET
- `hyperv/{id}/vms`: GET
- `hyperv/{id}/vms/{vmid}`: GET
- `inventory`: GET
- `inventory/events`: GET
- `inventory/poll`: POST
- `inventory/stream`: GET
- `job`: background
- `k8s/backup-targets`: GET, POST
- `k8s/backup-targets/test`: POST
- `k8s/backup-targets/{targetId}`: PATCH, DELETE
- `k8s/clusters`: GET, POST
- `k8s/clusters/counts`: GET
- `k8s/clusters/provision`: POST
- `k8s/clusters/provision/{runId}`: GET
- `k8s/clusters/provision/{runId}/logs`: GET
- `k8s/clusters/validate`: POST
- `k8s/clusters/{id}`: GET, PATCH, DELETE
- `k8s/clusters/{id}/access`: GET
- `k8s/clusters/{id}/actions`: POST
- `k8s/clusters/{id}/applications`: GET
- `k8s/clusters/{id}/certificates`: GET
- `k8s/clusters/{id}/costs`: GET
- `k8s/clusters/{id}/costs/rates`: GET, PUT, DELETE
- `k8s/clusters/{id}/custom-resources`: GET
- `k8s/clusters/{id}/deploy-options`: GET
- `k8s/clusters/{id}/etcd`: GET, PUT
- `k8s/clusters/{id}/etcd/rebuild`: POST
- `k8s/clusters/{id}/etcd/restore`: POST
- `k8s/clusters/{id}/etcd/snapshot`: POST, DELETE
- `k8s/clusters/{id}/events`: GET
- `k8s/clusters/{id}/exec`: POST
- `k8s/clusters/{id}/files`: GET
- `k8s/clusters/{id}/files/download`: GET
- `k8s/clusters/{id}/gitops`: GET
- `k8s/clusters/{id}/gitops/{kind}/{namespace}/{name}`: GET, POST
- `k8s/clusters/{id}/helm/catalog/package`: GET
- `k8s/clusters/{id}/helm/catalog/search`: GET
- `k8s/clusters/{id}/helm/chart/inspect`: POST
- `k8s/clusters/{id}/helm/operations/{opId}`: GET
- `k8s/clusters/{id}/helm/releases`: GET, POST
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}`: GET
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}/progress`: GET
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}/proxmox`: GET
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}/revisions/{revision}`: GET
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}/rollback`: POST
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}/source`: GET
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}/uninstall`: POST
- `k8s/clusters/{id}/helm/releases/{namespace}/{name}/upgrade`: POST
- `k8s/clusters/{id}/history`: GET
- `k8s/clusters/{id}/infra`: GET, POST, DELETE
- `k8s/clusters/{id}/infra/sync`: POST
- `k8s/clusters/{id}/infra/volumes`: GET
- `k8s/clusters/{id}/integrations`: GET
- `k8s/clusters/{id}/kubeconfig`: GET
- `k8s/clusters/{id}/logs`: GET
- `k8s/clusters/{id}/manifest`: GET, POST
- `k8s/clusters/{id}/metrics`: GET
- `k8s/clusters/{id}/metrics/series`: GET
- `k8s/clusters/{id}/metrics/source`: GET, PUT, DELETE
- `k8s/clusters/{id}/metrics/source/test`: POST
- `k8s/clusters/{id}/metrics/top`: GET
- `k8s/clusters/{id}/namespaces`: POST
- `k8s/clusters/{id}/namespaces/{name}`: GET, PATCH, DELETE
- `k8s/clusters/{id}/node-backups`: GET
- `k8s/clusters/{id}/node-vms`: GET
- `k8s/clusters/{id}/nodes/{node}/cordon`: POST
- `k8s/clusters/{id}/nodes/{node}/drain`: POST
- `k8s/clusters/{id}/policies`: GET, PUT
- `k8s/clusters/{id}/policies/network`: GET, POST, DELETE
- `k8s/clusters/{id}/policies/violations`: GET
- `k8s/clusters/{id}/projects`: GET, POST
- `k8s/clusters/{id}/projects/exposure`: PATCH
- `k8s/clusters/{id}/projects/{projectId}`: PATCH, DELETE
- `k8s/clusters/{id}/projects/{projectId}/isolation`: POST
- `k8s/clusters/{id}/projects/{projectId}/namespaces`: POST, DELETE
- `k8s/clusters/{id}/pull-secrets`: POST, DELETE
- `k8s/clusters/{id}/relay`: GET, POST, DELETE
- `k8s/clusters/{id}/relay/sessions`: GET
- `k8s/clusters/{id}/relay/sessions/{tokenId}`: DELETE
- `k8s/clusters/{id}/relay/settings`: PATCH
- `k8s/clusters/{id}/resources`: GET
- `k8s/clusters/{id}/revisions`: GET
- `k8s/clusters/{id}/shells`: POST
- `k8s/clusters/{id}/topology`: GET
- `k8s/clusters/{id}/traffic`: GET
- `k8s/clusters/{id}/traffic/policy`: GET, POST, DELETE
- `k8s/clusters/{id}/upgrade`: GET, POST
- `k8s/clusters/{id}/user-access`: GET, POST, DELETE
- `k8s/clusters/{id}/user-access/limits`: GET, PUT
- `k8s/clusters/{id}/user-access/settings`: PATCH
- `k8s/clusters/{id}/velero`: GET, PUT, DELETE
- `k8s/clusters/{id}/velero/backups`: POST, DELETE
- `k8s/clusters/{id}/velero/restores`: POST
- `k8s/clusters/{id}/velero/schedules`: PUT, DELETE
- `k8s/clusters/{id}/vulnerabilities`: GET
- `k8s/clusters/{id}/vulnerabilities/{namespace}/{name}`: GET
- `k8s/clusters/{id}/workers`: GET, POST, DELETE
- `k8s/fleet`: GET
- `k8s/fleet/search`: GET
- `k8s/projects`: GET
- `k8s/registries`: GET, POST
- `k8s/registries/{id}`: PATCH, DELETE
- `k8s/registries/{id}/check`: POST
- `k8s/registries/{id}/pull-secrets`: GET
- `k8s/registries/{id}/repositories`: GET
- `k8s/registries/{id}/tags`: GET
- `k8s/registries/{id}/usage`: GET
- `k8s/runs`: GET
- `k8s/runs/{run}`: GET
- `k8s/runs/{run}/continue`: POST
- `k8s/runs/{run}/stop`: POST
- `k8s/runs/{run}/undo`: POST
- `k8s/settings/audit`: GET, PUT
- `k8s/settings/pod-access`: GET, PUT
- `k8s/versions`: GET
- `methods /k8s-relay/{cluster}/...`: all
- `migrations`: GET, POST
- `migrations/batches`: GET, POST
- `migrations/batches/cold-source-check`: POST
- `migrations/batches/copy-check`: POST
- `migrations/batches/space-check`: POST
- `migrations/batches/{id}`: GET
- `migrations/batches/{id}/cancel-queued`: POST
- `migrations/batches/{id}/copy-rate`: GET, POST
- `migrations/batches/{id}/cutover`: POST
- `migrations/batches/{id}/pause`: POST
- `migrations/batches/{id}/resume`: POST
- `migrations/batches/{id}/sync-interval`: POST
- `migrations/{id}/cancel`: POST
- `migrations/{id}/retry`: POST
- `migrations/network-maps`: GET, PUT
- `migrations/preflight`: POST
- `migrations/stats`: GET
- `migrations/sync-interval`: GET
- `migrations/warm-node-setup`: POST
- `migrations/{id}`: GET
- `migrations/{id}/copy-rate`: GET, PATCH
- `migrations/{id}/cutover`: POST
- `migrations/{id}/force-poweroff`: POST
- `migrations/{id}/root-choice`: POST
- `migrations/{id}/sync-interval`: GET, PATCH
- `migrations/{id}/test`: GET, POST, DELETE
- `nutanix/{id}/status`: GET
- `nutanix/{id}/vms`: GET
- `nutanix/{id}/vms/{vmid}`: GET
- `orchestrator/jobs`: GET
- `orchestrator/sflow/agents`: GET, POST
- `pbs-storages`: GET
- `pbs/{id}/access/acl`: GET
- `pbs/{id}/access/roles`: GET
- `pbs/{id}/access/users`: GET
- `pbs/{id}/backups`: GET
- `pbs/{id}/backups/trends`: GET
- `pbs/{id}/backups/{backupId}`: DELETE
- `pbs/{id}/backups/{backupId}/content`: GET
- `pbs/{id}/backups/{backupId}/download`: GET
- `pbs/{id}/backups/{backupId}/verify`: POST
- `pbs/{id}/certificates`: GET
- `pbs/{id}/datastores`: GET
- `pbs/{id}/datastores/{store}/rrd`: GET
- `pbs/{id}/disks`: GET
- `pbs/{id}/disks/directory`: GET
- `pbs/{id}/disks/zfs`: GET
- `pbs/{id}/info`: GET
- `pbs/{id}/jobs`: GET
- `pbs/{id}/jobs/gc/{jobId}/run`: POST
- `pbs/{id}/jobs/prune`: POST
- `pbs/{id}/jobs/prune/{jobId}`: PUT, DELETE
- `pbs/{id}/jobs/sync`: POST
- `pbs/{id}/jobs/sync/{jobId}`: PUT, DELETE
- `pbs/{id}/jobs/sync/{jobId}/run`: POST
- `pbs/{id}/jobs/tape`: POST
- `pbs/{id}/jobs/tape/{jobId}`: PUT, DELETE
- `pbs/{id}/jobs/tape/{jobId}/run`: POST
- `pbs/{id}/jobs/verify`: POST
- `pbs/{id}/jobs/verify/{jobId}`: PUT, DELETE
- `pbs/{id}/jobs/verify/{jobId}/run`: POST
- `pbs/{id}/notes`: GET, PUT
- `pbs/{id}/notifications/endpoints`: GET
- `pbs/{id}/notifications/matchers`: GET
- `pbs/{id}/notifications/targets`: GET
- `pbs/{id}/pve-storages`: GET
- `pbs/{id}/remotes`: GET
- `pbs/{id}/repositories`: GET, POST
- `pbs/{id}/rrd`: GET
- `pbs/{id}/s3-endpoints`: GET
- `pbs/{id}/services`: GET
- `pbs/{id}/services/{service}/{action}`: POST
- `pbs/{id}/status`: GET
- `pbs/{id}/subscription`: GET
- `pbs/{id}/syslog`: GET
- `pbs/{id}/tape/changers`: GET
- `pbs/{id}/tape/drives`: GET
- `pbs/{id}/tape/jobs`: GET
- `pbs/{id}/tape/media`: GET
- `pbs/{id}/tape/media-pools`: GET
- `pbs/{id}/tasks`: GET
- `pbs/{id}/tasks/{upid}/log`: GET
- `pbs/{id}/traffic-control`: GET
- `pbs/{id}/updates`: GET
- `pbs/{id}/updates/changelog`: GET
- `pbs/{id}/updates/refresh`: POST
- `public/backups`: GET
- `public/health`: GET
- `public/metrics`: GET
- `rbac/assignments`: GET, POST
- `rbac/assignments/{id}`: GET, PATCH, DELETE
- `rbac/effective`: GET
- `rbac/permissions`: GET
- `rbac/roles`: GET, POST
- `rbac/roles/{id}`: GET, PATCH, DELETE
- `rbac/service-desk-assignments`: GET, POST
- `rbac/service-desk-assignments/{id}`: PATCH, DELETE
- `resources/forecast-insights`: GET
- `resources/optimization-plan`: GET
- `resources/overview`: GET
- `resources/report`: GET
- `secure-notes/key`: GET, POST, PUT, DELETE
- `service-accounts`: GET, POST
- `service-accounts/{id}`: GET, PATCH, DELETE
- `service-accounts/{id}/tokens`: GET, POST
- `service-accounts/{id}/tokens/{tokenId}`: DELETE
- `service-accounts/{id}/tokens/{tokenId}/rotate`: POST
- `settings/ai`: GET, PUT
- `settings/ai-actions`: GET, PUT
- `settings/alerts/thresholds`: GET, PUT
- `settings/api-tokens`: GET, POST
- `settings/api-tokens/grantable-scopes`: GET
- `settings/api-tokens/{id}`: DELETE
- `settings/api-tokens/{id}/rotate`: POST
- `settings/appearance`: GET, PUT
- `settings/branding`: GET, PUT
- `settings/branding/logo`: POST, DELETE
- `settings/branding/public`: GET
- `settings/branding/uploads/[filename]`: GET
- `settings/broadcast`: GET, POST
- `settings/broadcast/[id]`: PUT, DELETE
- `settings/encryption`: GET
- `settings/encryption/kek`: PUT
- `settings/encryption/recover`: POST
- `settings/encryption/recovery-key`: POST
- `settings/encryption/rotate`: POST
- `settings/green`: GET, PUT
- `settings/guest-file-restore`: GET, PUT
- `settings/login-background`: GET, POST, DELETE
- `settings/login-background/serve/[filename]`: GET
- `settings/map`: GET, PUT
- `settings/reports-template`: GET, PUT
- `settings/syslog`: GET, PUT
- `settings/syslog/test`: POST
- `settings/tls`: GET, PUT
- `settings/tls/acme/dns-test`: POST
- `settings/tls/acme/order`: POST
- `settings/tls/certificates`: GET
- `settings/tls/certificates/{id}/activate`: POST
- `settings/tls/self-signed`: POST
- `settings/tls/upload`: POST
- `settings/vdc-moves`: GET, PUT
- `settings/vdc-usage-history`: GET, PUT
- `sla/maintenance-windows`: GET, POST
- `sla/maintenance-windows/{id}`: PUT, DELETE
- `sla/policies`: POST
- `sla/policies/{id}`: PUT, DELETE
- `ssh/host-keys`: GET
- `ssh/host-keys/confirm`: POST
- `ssh/host-keys/{host}`: DELETE
- `ssh/sudo-rules`: GET
- `storage`: GET
- `system/status`: GET
- `system/status/history`: GET
- `tags`: GET
- `tags/entities`: GET
- `tasks/running`: GET
- `tasks/shared`: GET
- `tasks/shared/{id}`: GET
- `tasks/{connectionId}/{node}/{upid}`: GET, DELETE
- `templates/blueprints`: GET, POST
- `templates/blueprints/{id}`: GET, PUT, DELETE
- `templates/catalog`: GET
- `templates/catalog/refresh`: POST
- `templates/catalog/settings`: PUT
- `templates/check-image`: GET
- `templates/custom-images`: GET, POST
- `templates/custom-images/{id}`: GET, PUT, DELETE
- `templates/deploy`: POST
- `templates/deployments`: GET
- `templates/deployments/{id}`: GET, DELETE
- `templates/hardware-hints`: GET
- `templates/network-options`: GET
- `tenant/identity`: GET, PUT
- `tenant/identity/test`: POST
- `tenants`: GET, POST
- `tenants/{id}`: GET, PUT, DELETE
- `tenants/{id}/users`: GET, POST, DELETE
- `upload-progress/{uploadId}`: GET
- `users`: GET, POST
- `users/{id}`: GET, PATCH, DELETE
- `users/{id}/api-tokens`: GET
- `vdc/moves`: GET
- `vdc/moves/{moveId}`: GET
- `vdcs`: GET
- `vdcs/{id}/datacenters`: GET
- `vdcs/{id}/evpn-networks`: GET
- `vdcs/{id}/evpn-networks/{networkId}`: PUT
- `vdcs/{id}/gpu`: GET, POST
- `vdcs/{id}/gpu/candidates`: GET
- `vdcs/{id}/gpu/hours`: GET
- `vdcs/{id}/gpu/quota`: GET, PUT
- `vdcs/{id}/green`: GET
- `vdcs/{id}/usage/history`: GET
- `vdcs/{id}/vnets`: GET, POST
- `vdcs/{id}/vnets/{vnet}`: GET, PUT, DELETE
- `vdcs/{id}/vnets/{vnet}/ipam`: GET
- `vdcs/{id}/vnets/{vnet}/ipam/next-free`: GET
- `version/check`: GET
- `vms`: GET
- `vms/ips`: POST
- `vms/networks`: POST
- `vmware/{id}/status`: GET
- `vmware/{id}/vms`: GET
- `vmware/{id}/vms/networks`: POST
- `vmware/{id}/vms/{vmid}`: GET
- `vmware/{id}/vms/{vmid}/copy-interfaces`: GET
- `xcpng/{id}/status`: GET
- `xcpng/{id}/vms`: GET
- `xcpng/{id}/vms/{vmid}`: GET

## Replaced by our own designs

Node only passed these on to the closed orchestrator. Its files are deleted, and Go answers under new paths, because it does not do the same thing.

| Node | Go | Design |
|---|---|---|
| `orchestrator/replication/jobs`, `status`, `snapshots`, `preflight` and `check-ssh`, with all below them | `replication/plans`: GET, POST<br>`replication/plans/{id}`: PUT, DELETE<br>`replication/plans/{id}/run`: POST<br>`replication/plans/{id}/runs`: GET<br>`replication/plans/{id}/guests/{vmid}/resume`: POST | `replication.md` |
| `orchestrator/replication/plans`, `executions` and `emergency`, with all below them | `recovery/plans`: GET, POST<br>`recovery/plans/{id}`: PUT, DELETE<br>`recovery/plans/{id}/check`: GET<br>`recovery/plans/{id}/runs`: GET, POST<br>`recovery/runs/{id}`: GET<br>`recovery/runs/{id}/continue`, `pause` and `end`: POST | `site-recovery.md` |
| `backups/restore-drills`, with all below it | `drills`: GET, POST<br>`drills/guests`: GET<br>`drills/{id}/screenshot`: GET<br>`drills/{id}/stop` and `remove`: POST<br>`drill-plans`: GET, POST<br>`drill-plans/{id}`: PUT, DELETE<br>`drill-plans/{id}/run`: POST | `restore-drills.md` |
| `orchestrator/alerts` and `orchestrator/notifications`, with all below them, and `internal/alert-config` | `alerts` and `alert-rules`, with all below them | `alerts.md` |
| `orchestrator/drs`, with all below it | `balance` | `balancing.md` |
| `orchestrator/metrics`, but not the disk latency of a guest, and `orchestrator/ceph/{connectionId}/history` | `load` and what is below it, `load/ceph` | `load.md` |

These have no successor:

- `orchestrator/health` and `ssh/allowlist` said how the closed service was
- `orchestrator/metrics/{connectionId}/vms/{vmid}/disk-latency`: Proxmox gives no such numbers, and asking each QEMU process for them costs too much
- `license/*`: there are no licenses
- `monitoring/summary` answered random numbers, and `connections/{id}/guests/cluster` read a cluster from the environment. Nothing used either

What Node only forwarded for Kubernetes is our own design in Go, see `docs/kubernetes-build.md`. It keeps the paths of clusters, because API tokens name them. These have no successor, because what they served is gone:

- `k8s/clusters/{id}/kubectl`: the page with objects does its work
- `k8s/clusters/provision/{runId}/register`: a run adds its cluster itself, and goes on when that failed
- `k8s/fleet/problems` and `k8s/fleet/summary`: `k8s/fleet` has both
- `k8s/node-quota`: it counted nodes for the license
- `k8s/settings`, `k8s/settings/monitoring` and `k8s/settings/events`: settings of the orchestrator. Ours has fixed limits, and no sweep that collects events or problems

## How each phase was chosen

- **Phase 1:** the main job works without the closed-source orchestrator.
- **Phase 3:** the main job needs the orchestrator, so we design our own version.
- **Drop:** the licensing screens and three sets of routes that are fake, unused or obsolete. Demo mode has no routes of its own. It is a check inside other handlers, which is left out when they are ported.

## How the list was made

A script followed the code from each handler and recorded every database, Proxmox, SSH and orchestrator call. Each entry was then read against the source and corrected. Nothing was run, so the list shows what the code can do, not what a live system was seen doing. Treat it as the starting point for recording a route in the harness, not as a replacement for that.

## Totals by area

| Area | Route files | Handlers | Phase 1 | Phase 3 | Drop |
|---|---:|---:|---:|---:|---:|
| [Sign-in, users and roles](#sign-in-users-and-roles) | 36 | 58 | 56 | 2 | 0 |
| [Settings and system](#settings-and-system) | 55 | 74 | 74 | 0 | 0 |
| [Licensing](#licensing) | 13 | 15 | 0 | 0 | 15 |
| [Tenants, virtual datacenters and administration](#tenants-virtual-datacenters-and-administration) | 70 | 108 | 108 | 0 | 0 |
| [Connections: clusters](#connections-clusters) | 86 | 131 | 121 | 5 | 5 |
| [Connections: nodes](#connections-nodes) | 51 | 77 | 77 | 0 | 0 |
| [Connections: guests](#connections-guests) | 28 | 32 | 31 | 0 | 1 |
| [Inventory, dashboard and tasks](#inventory-dashboard-and-tasks) | 67 | 93 | 73 | 19 | 1 |
| [Alerts, incidents and compliance](#alerts-incidents-and-compliance) | 39 | 63 | 40 | 23 | 0 |
| [Firewall and SSH](#firewall-and-ssh) | 31 | 49 | 44 | 5 | 0 |
| [Backups and templates](#backups-and-templates) | 86 | 107 | 87 | 20 | 0 |
| [Hypervisor migration](#hypervisor-migration) | 40 | 48 | 48 | 0 | 0 |
| [Kubernetes](#kubernetes) | 109 | 153 | 118 | 35 | 0 |
| [ProxCenter high availability](#proxcenter-high-availability) | 14 | 16 | 0 | 16 | 0 |
| [Orchestrator](#orchestrator) | 97 | 126 | 3 | 123 | 0 |
| **Total** | **822** | **1150** | **880** | **248** | **22** |

## Reading the tables

- **Route** is relative to `/api/v1/`. A route starting with `../` sits directly under `/api/`.
- **Permission** uses the permission names in the code. When it names no resource, a grant on any single VM, node or connection is enough, except for permissions that need a global grant, such as `admin.*`.
- **Database tables** lists a table under "Writes" if the handler can write it, even if it also reads it.
- **Proxmox calls** are Proxmox VE paths unless marked "Backup Server".
- **Orchestrator** says "Optional" when the handler still works without it, and "Required" when it does not.
- **License gate** in the notes is a server-side check for a paid feature. Some paid features are only hidden in the interface, so a missing gate does not mean the feature is free.
- **vDC** means virtual datacenter. "MSP" and "IaaS" are the two kinds of customer tenant.

### Shared steps left out of the rows

- Nearly every handler reads the session or API token, the user's roles and grants, and the current tenant.
- Handlers with an audit record write `audit_logs`, including on refusal.
- A handler that uses a connection reads its row and decrypts its credentials.
- A paid feature check asks the orchestrator for the license status. It does not count as orchestrator use here.
- SSH commands go to the orchestrator first when there is one, then directly to the node. If a running orchestrator refuses a fixed command, that refusal is final.

## Endpoints that are not route files

In Node these were not route files, so the counts above leave them out. "In Go" marks what has moved.

| Endpoint | Purpose | Phase |
|---|---|---|
| `/api/internal/ws/shell/{sessionId}` | Node, VM and container shell | In Go |
| `/api/internal/ws/console/{sessionId}` | VM and container console | In Go |
| `/api/internal/ws/spice/{sessionId}` | SPICE console | In Go |
| `/api/internal/ws/k8s-exec/{sessionId}` | Kubernetes pod terminal | In Go |
| `/k8s-relay/...` | kubectl access through ProxCenter. Node forwarded it to the orchestrator, Go calls the cluster itself | In Go |

The WebSocket paths also work without `/api/internal`. Their sessions live in the memory of the process that opened them.

## Background jobs

These start with the web process in `src/instrumentation-node.ts`. "In Go" marks what has moved. "One owner" means a database lease or lock already keeps two processes from doing the same work.

| Job | One owner | Phase |
|---|---|---|
| Encryption key heartbeat | No, each process needs it | In Go |
| Moving stored secrets to the active key | Check when porting | In Go |
| Expired session cleanup | No | In Go |
| Kubernetes user access sync | No | In Go |
| kubectl relay history cleanup | Yes | In Go |
| Audit log cleanup | Yes | In Go |
| sFlow node setup | No | In Go |
| sFlow port maps, which only the orchestrator reads | No | Phase 3 |
| vDC usage sampling | Yes | In Go |
| Host load history | No, each process samples its own host | In Go |
| GPU usage sampling | Yes | In Go |
| Migration batch queue | Yes | Phase 1 |
| Moves between vDCs | Yes | In Go |
| Image catalog refresh | No | In Go |
| Forwarding orchestrator audit rows to syslog | Yes | Phase 3 |
| TLS certificate renewal | Yes, for the renewal itself | In Go |

## Open points

### Decide before porting

1. **Paid features (decided).** 193 Phase 1 handlers check for a paid feature. Go ports them without the check, so they are free.
2. **ProxCenter's own high availability.** Every one of its routes only forwards to the orchestrator. There is nothing to port, so it moved to Phase 3.
3. **Incidents and restore drills.** These also need the orchestrator, so they are Phase 3.
4. **LDAP sign-in.** The settings screens are Phase 1, but signing in needs the orchestrator. LDAP users cannot sign in until Phase 3.
5. **Checks that depend on the license.** On a single-tenant Community install every new user becomes a super admin (`src/app/api/v1/users/route.ts:262`). The interface also uses `license/features` to show or hide screens. Both need a fixed rule once licensing is dropped.
6. **Kubernetes import.** It answers 503 unless two orchestrator tables exist, because it counts licensed nodes (`src/lib/k8s/license/nodeUsage.ts:53`). Dropping that count makes it a Phase 1 route.
7. **Phase 1 routes that wait for Phase 3.** sFlow agent setup, kubectl relay tokens, maintenance windows for availability targets, and Velero backups all work alone, but the feature they serve does not.

### Security gaps

Go fixes these instead of copying them. `security-fixes.md` lists each gap, its fix and whether it was confirmed.

### Traps for the harness and the port

- **Some reads make changes.** Reading the inventory can update Proxmox networks, reading a finished task can unlock a VM over SSH, and reading Kubernetes workers or infrastructure can delete objects. Replaying a GET against Node and Go on one cluster is not always safe.
- **Many failures return HTTP 200.** The harness must compare bodies, not only status codes.
- **Work held in memory cannot be split.** Consoles, chunked uploads, migrations, file restores, compliance reports and several locks live in one process. Each group must move to Go in one step.
- **Automatic high availability enrollment** runs only while a browser is connected to the inventory stream. Node and Go must not both serve that stream.
- **Some handlers may already be wrong.** Tape job runs, writing the hosts file, and two network bond settings do not look like valid Proxmox calls. Check them against the published API schema.

## Sign-in, users and roles

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `../auth/[...nextauth]` | Phase 1 | public (NextAuth: session, csrf, providers, sign-in pages, OIDC callback) | Reads oidc_config, rbac_role_permissions, rbac_role_publications, rbac_roles, security_policies, tenants, vdcs<br>Writes rbac_user_permissions, rbac_user_roles, sessions, user_tenants, users |  |  |  | The OIDC callback provisions users and syncs roles; on a Community install with one tenant, sign-in also gives super admin to a user who holds no role.<br>Also calls: OIDC identity provider (discovery, token, userinfo, keys). |
| POST `../auth/[...nextauth]` | Phase 1 | public (NextAuth: password, LDAP and OIDC sign-in, sign-out); login lockout and 2FA apply | Reads ldap_config, oidc_config, rbac_role_permissions, rbac_role_publications, rbac_roles, security_policies, tenants, vdcs<br>Writes login_throttles, rbac_user_permissions, rbac_user_roles, sessions, user_tenants, user_totp_recovery_codes, users |  |  | Optional<br>`POST ORCH/api/v1/auth/ldap/authenticate` | Only the LDAP provider needs the orchestrator, which checks the directory password; local password and OIDC sign-in work without it. Go must read and write the same NextAuth JWT cookies.<br>Also calls: OIDC identity provider (discovery, token, userinfo, keys). |
| POST `auth/2fa/disable` | Phase 1 | signed-in user, own account only; password and TOTP or recovery code required; refused when policy requires 2FA | Reads kubernetes_clusters, rbac_user_roles, security_policies<br>Writes k8s_relay_tokens, k8s_user_accesses, login_throttles, user_totp_recovery_codes, users |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Also withdraws the personal kubectl accesses of the user in every cluster. The orchestrator call only cuts open kubectl relay calls, and its failure is ignored.<br>Also calls: Kubernetes API. |
| POST `auth/2fa/enroll/start` | Phase 1 | signed-in user, own account only; password and code required when 2FA is already on | Writes login_throttles, user_totp_recovery_codes, users |  |  |  | The new secret is not stored: it travels in a signed enrollment token. |
| POST `auth/2fa/enroll/verify` | Phase 1 | signed-in user, own account only; password and code required when 2FA is already on | Writes login_throttles, user_totp_recovery_codes, users |  |  |  | Also re-issues the NextAuth session cookie without the enrollment flag. |
| POST `auth/2fa/recovery-codes/regenerate` | Phase 1 | signed-in user, own account only; password and TOTP or recovery code required | Writes login_throttles, user_totp_recovery_codes, users |  |  |  |  |
| GET `auth/2fa/status` | Phase 1 | signed-in user, own account only | Reads user_totp_recovery_codes, users |  |  |  |  |
| GET `auth/ldap` | Phase 1 | admin.settings, provider tenant only | Reads ldap_config |  |  |  | Reads settings from the database only; LDAP sign-in itself needs the orchestrator. |
| PUT `auth/ldap` | Phase 1 | admin.settings, provider tenant only; super admin to map a protected role | Writes ldap_config |  |  |  | Saves settings in the database only; LDAP sign-in itself needs the orchestrator. |
| POST `auth/ldap/diagnose` | Phase 3 | admin.settings, provider tenant only | Reads ldap_config, rbac_user_roles, users |  |  | Required<br>`POST ORCH/api/v1/auth/ldap/lookup` | The orchestrator does the directory lookup; it answers 502 without it. |
| POST `auth/ldap/test` | Phase 3 | admin.settings, provider tenant only | Reads ldap_config |  |  | Required<br>`POST ORCH/api/v1/auth/ldap/test` | The orchestrator does the directory test. |
| GET `auth/me/tenants` | Phase 1 | signed-in user, own account only; a super admin gets every enabled tenant | Reads rbac_user_roles, tenants, user_tenants |  |  |  |  |
| GET `auth/oidc` | Phase 1 | admin.settings, provider tenant only | Reads oidc_config, tenants, vdcs |  |  |  |  |
| PUT `auth/oidc` | Phase 1 | admin.settings, provider tenant only; super admin to map a protected role or one with NIC identity permissions | Reads rbac_role_permissions, rbac_role_publications, rbac_roles, tenants, vdcs<br>Writes oidc_config |  |  |  |  |
| GET `auth/oidc/connections` | Phase 1 | admin.settings, provider tenant only | Reads oidc_config, tenants |  |  |  |  |
| GET `auth/oidc/connections/[tenantId]` | Phase 1 | admin.settings.view, provider tenant only | Reads oidc_config, rbac_role_permissions, rbac_role_publications, rbac_roles, tenants, vdcs |  |  |  | Also open to API tokens. |
| PUT `auth/oidc/connections/[tenantId]` | Phase 1 | admin.settings.identity, provider tenant only; an API token cannot trust the endpoints | Reads rbac_role_permissions, rbac_role_publications, rbac_roles, vdcs<br>Writes oidc_config, tenants |  |  |  | Also open to API tokens. Resolves the endpoint host names to refuse private addresses.<br>Also calls: DNS lookup of the identity provider hosts. |
| DELETE `auth/oidc/connections/[tenantId]` | Phase 1 | admin.settings.identity, provider tenant only | Reads tenants<br>Writes oidc_config |  |  |  | Also open to API tokens. |
| GET `auth/oidc/logout-url` | Phase 1 | signed-in user, own account only | Reads oidc_config, sessions, tenants, users |  |  |  | Answers url: null on any failure.<br>Also calls: OIDC identity provider (discovery). |
| POST `auth/oidc/test` | Phase 1 | admin.settings, provider tenant only | Reads oidc_config, tenants |  |  |  | Fetches a URL typed by the administrator, with no private address filter.<br>Also calls: OIDC identity provider (discovery). |
| GET `auth/providers` | Phase 1 | public | Reads ldap_config, oidc_config, tenants |  |  |  |  |
| GET `auth/sessions` | Phase 1 | signed-in user, own account only | Reads sessions |  |  |  |  |
| DELETE `auth/sessions` | Phase 1 | signed-in user, own account only | Reads kubernetes_clusters<br>Writes k8s_relay_tokens, k8s_user_accesses, sessions |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Keeps the current session, but withdraws every personal kubectl access of the user. The orchestrator call only cuts open kubectl relay calls, and its failure is ignored.<br>Also calls: Kubernetes API. |
| DELETE `auth/sessions/[sid]` | Phase 1 | signed-in user, own account only | Writes sessions |  |  |  | Unlike revoking every session, it leaves personal kubectl accesses in place. |
| GET `auth/setup` | Phase 1 | public | Reads users |  |  |  | On a database error it answers setupRequired: true. |
| POST `auth/setup` | Phase 1 | public until the first user exists; X-Setup-Token when PROXCENTER_SETUP_TOKEN is set | Writes rbac_user_roles, user_tenants, users |  |  |  | Creates the first super admin in a serializable transaction; 10 attempts a minute for the whole process. |
| POST `auth/switch-tenant` | Phase 1 | signed-in user, member of the target tenant or super admin | Reads rbac_user_roles, tenants<br>Writes user_tenants |  |  |  | Changes the default membership and clears the in-memory inventory and connection caches. |
| GET `rbac/assignments` | Phase 1 | any signed-in user (API token: admin.rbac.view); without admin.users.view or admin.rbac.view only own assignments; tenant scoped; protected roles and their holders hidden unless super admin | Reads rbac_roles, rbac_user_roles, tenants, users |  |  |  |  |
| POST `rbac/assignments` | Phase 1 | admin.rbac; not on own roles; protected roles, protected users and NIC identity roles need super admin; other tenants from the provider tenant only | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, rbac_permissions, rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_permissions, settings, tenants, user_tenants and 1 more<br>Writes k8s_user_accesses, rbac_user_roles |  |  |  | Also updates the user's personal kubectl access in the Kubernetes clusters.<br>Also calls: Kubernetes API. |
| GET `rbac/assignments/[id]` | Phase 1 | any signed-in user (API token: admin.rbac.view); other users' assignments need admin.users.view or admin.rbac.view; tenant scoped; protected roles and their holders hidden unless super admin | Reads rbac_roles, rbac_user_roles, users |  |  |  |  |
| PATCH `rbac/assignments/[id]` | Phase 1 | admin.rbac; not on own roles; protected roles, protected users and wider NIC identity grants need super admin; tenant scoped | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, rbac_permissions, rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_permissions, settings, users<br>Writes k8s_user_accesses, rbac_user_roles |  |  |  | Also updates the user's personal kubectl access in the Kubernetes clusters.<br>Also calls: Kubernetes API. |
| DELETE `rbac/assignments/[id]` | Phase 1 | admin.rbac; not on own roles; protected roles or users need super admin; tenant scoped | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, rbac_permissions, rbac_role_permissions, rbac_roles, rbac_user_permissions, settings, users<br>Writes k8s_user_accesses, rbac_user_roles |  |  |  | Also updates the user's personal kubectl access in the Kubernetes clusters.<br>Also calls: Kubernetes API. |
| GET `rbac/effective` | Phase 1 | signed-in user for own rights; admin.rbac for another user | Reads rbac_permissions, rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_permissions, rbac_user_roles, users |  |  |  | Go must reproduce the permission result exactly, because the interface relies on it. |
| GET `rbac/permissions` | Phase 1 | any signed-in user (API token: admin.rbac.view) | Reads rbac_permissions |  |  |  |  |
| GET `rbac/roles` | Phase 1 | any signed-in user (API token: admin.rbac.view); tenant scoped; protected roles hidden unless super admin | Reads rbac_permissions, rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_roles |  |  |  |  |
| POST `rbac/roles` | Phase 1 | super admin, browser session only | Reads rbac_permissions, tenants<br>Writes rbac_role_permissions, rbac_role_publications, rbac_roles |  |  |  |  |
| GET `rbac/roles/[id]` | Phase 1 | any signed-in user (API token: admin.rbac.view); role holders need admin.users.view or admin.rbac.view; protected roles need super admin; tenant scoped | Reads rbac_permissions, rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_roles, users |  |  |  |  |
| PATCH `rbac/roles/[id]` | Phase 1 | super admin, browser session only; role of the current tenant or a system role (widgets only) | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, rbac_permissions, rbac_service_desk_assignments, rbac_user_permissions, settings, tenants, users<br>Writes k8s_user_accesses, rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_roles, user_tenants |  |  |  | Also updates every personal kubectl access in the Kubernetes clusters before it answers. A publication change that revokes assignments needs confirm_revoke.<br>Also calls: Kubernetes API. |
| DELETE `rbac/roles/[id]` | Phase 1 | super admin, browser session only; not a system role or a role in use | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, rbac_permissions, rbac_role_permissions, rbac_service_desk_assignments, rbac_user_permissions, rbac_user_roles, settings, users<br>Writes k8s_user_accesses, rbac_roles |  |  |  | Also updates every personal kubectl access in the Kubernetes clusters before it answers.<br>Also calls: Kubernetes API. |
| GET `rbac/service-desk-assignments` | Phase 1 | admin.rbac, provider tenant only | Reads rbac_roles, rbac_service_desk_assignments, rbac_user_roles, tenants, users |  |  |  |  |
| POST `rbac/service-desk-assignments` | Phase 1 | admin.rbac, provider tenant only; not for oneself; protected users and NIC identity roles need super admin | Reads rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_permissions, tenants, users<br>Writes rbac_service_desk_assignments, rbac_user_roles, user_tenants |  |  |  | Writes one role row per customer tenant and adjusts tenant memberships. |
| PATCH `rbac/service-desk-assignments/[id]` | Phase 1 | admin.rbac, provider tenant only; not own assignment; protected users and wider NIC identity grants need super admin | Reads rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_permissions, tenants, users<br>Writes rbac_service_desk_assignments, rbac_user_roles, user_tenants |  |  |  | Writes one role row per customer tenant and adjusts tenant memberships. |
| DELETE `rbac/service-desk-assignments/[id]` | Phase 1 | admin.rbac, provider tenant only; not own assignment; protected users need super admin | Reads rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_user_permissions, tenants, users<br>Writes rbac_service_desk_assignments, rbac_user_roles, user_tenants |  |  |  | Removes the role rows in each customer tenant and adjusts tenant memberships. |
| GET `service-accounts` | Phase 1 | admin.apitokens.view; other tenants only their own accounts, and only when API self-service is on | Reads api_tokens, rbac_roles, rbac_user_roles, tenants, user_tenants, users |  |  |  | Also open to API tokens. |
| POST `service-accounts` | Phase 1 | admin.apitokens; other tenants only their own accounts, and only when API self-service is on | Reads api_tokens, rbac_roles, rbac_user_roles, tenants<br>Writes user_tenants, users |  |  |  | Also open to API tokens.<br>License gate: api_access. |
| GET `service-accounts/[id]` | Phase 1 | admin.apitokens.view; other tenants only their own accounts, and only when API self-service is on | Reads api_tokens, rbac_roles, rbac_user_roles, tenants, user_tenants, users |  |  |  | Also open to API tokens. |
| PATCH `service-accounts/[id]` | Phase 1 | admin.apitokens; other tenants only their own accounts, and only when API self-service is on; a token cannot change its own account | Reads api_tokens, rbac_roles, rbac_user_roles, tenants, user_tenants<br>Writes users |  |  |  | Also open to API tokens.<br>License gate: api_access. |
| DELETE `service-accounts/[id]` | Phase 1 | admin.apitokens; other tenants only their own accounts, and only when API self-service is on; a token cannot delete its own account | Reads api_tokens, rbac_roles, rbac_user_roles, tenants, user_tenants<br>Writes users |  |  |  | Also open to API tokens. The database cascade also deletes its tokens, roles and memberships.<br>License gate: api_access. |
| GET `service-accounts/[id]/tokens` | Phase 1 | admin.apitokens.view; other tenants only their own accounts, and only when API self-service is on | Reads api_tokens, rbac_roles, rbac_user_roles, tenants, user_tenants, users |  |  |  | Also open to API tokens. |
| POST `service-accounts/[id]/tokens` | Phase 1 | admin.apitokens; other tenants only their own accounts, and only when API self-service is on; the caller and the service account must both hold every scope | Reads Connection, rbac_permissions, rbac_role_permissions, rbac_roles, rbac_user_permissions, rbac_user_roles, tenants, user_tenants, users<br>Writes api_tokens |  |  |  | Also open to API tokens. The secret is shown once.<br>License gate: api_access. |
| DELETE `service-accounts/[id]/tokens/[tokenId]` | Phase 1 | admin.apitokens; other tenants only their own accounts, and only when API self-service is on | Reads rbac_roles, rbac_user_roles, tenants, user_tenants, users<br>Writes api_tokens |  |  |  | Also open to API tokens.<br>License gate: api_access. |
| POST `service-accounts/[id]/tokens/[tokenId]/rotate` | Phase 1 | admin.apitokens; other tenants only their own accounts, and only when API self-service is on; the caller and the service account must both hold every scope | Reads rbac_permissions, rbac_role_permissions, rbac_roles, rbac_user_permissions, rbac_user_roles, tenants, user_tenants, users<br>Writes api_tokens |  |  |  | Also open to API tokens. The new secret is shown once.<br>License gate: api_access. |
| GET `users` | Phase 1 | admin.users.view; tenant scoped; protected users hidden unless super admin | Reads rbac_user_roles, sessions, tenants, user_tenants, users |  |  |  | Also open to API tokens. |
| POST `users` | Phase 1 | admin.users; other tenants from the provider tenant only | Reads tenants<br>Writes rbac_user_roles, user_tenants, users |  |  |  | Also open to API tokens. On a Community install with a single tenant every new user becomes super admin, so the port needs an explicit decision here. |
| GET `users/[id]` | Phase 1 | admin.users.view; protected users need super admin; tenant scoped | Reads rbac_user_roles, user_tenants, users |  |  |  | Also open to API tokens. |
| PATCH `users/[id]` | Phase 1 | admin.users, or own name and password; protected users need super admin; tenants and roles from the provider tenant only; tenant scoped | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, rbac_permissions, rbac_role_permissions, rbac_role_publications, rbac_roles, rbac_service_desk_assignments, settings<br>Writes api_tokens, k8s_relay_tokens, k8s_user_accesses, rbac_user_permissions, rbac_user_roles, sessions, user_tenants, users |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Also open to API tokens. Also updates the user's personal kubectl access in the Kubernetes clusters. The orchestrator call only cuts open kubectl relay calls, and its failure is ignored.<br>Also calls: Kubernetes API. |
| DELETE `users/[id]` | Phase 1 | admin.users; not oneself; protected users need super admin; tenant scoped | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, rbac_permissions, rbac_role_permissions, rbac_roles, rbac_service_desk_assignments, settings<br>Writes api_tokens, k8s_user_accesses, rbac_user_permissions, rbac_user_roles, user_tenants, users |  |  |  | Also open to API tokens. Also updates the user's personal kubectl access in the Kubernetes clusters. Outside the provider tenant it removes the membership and deletes the account only when no other membership is left.<br>Also calls: Kubernetes API. |
| GET `users/[id]/api-tokens` | Phase 1 | admin.users; protected users need super admin; tenant scoped | Reads api_tokens, rbac_user_roles, tenants, user_tenants, users |  |  |  |  |

## Settings and system

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `../acme/challenge/[token]` | Phase 1 | public | Reads tls_acme_challenges |  |  |  | The certificate authority fetches it through the /.well-known/acme-challenge rewrite; the body must be text/plain and never cached. |
| GET `../health` | Phase 1 | public |  |  |  |  | Runs SELECT 1 and answers 503 when the database is down; ?live=1 skips the database. |
| GET `../health/live` | Phase 1 | public |  |  |  |  |  |
| GET `../internal/alert-config` | Phase 1 | internal: ORCHESTRATOR_API_KEY in X-API-Key | Reads alert_silences, settings |  |  |  | The orchestrator is the only caller: it polls alert thresholds and silences every 30 seconds. The handler only reads the database, so it is needed only while that orchestrator runs. |
| POST `../internal/console-sessions/check` | Phase 1 | internal: per-start secret shared inside the Node process (APP_SECRET outside production); then checks each console opener's session and vm.console, node.console or k8s.exec | Reads Connection, k8s_project_namespaces, k8s_projects, kubernetes_clusters, rbac_user_roles, security_policies, sessions, settings, tenants, user_tenants, users, vdcs | `GET /cluster/resources?type=vm` |  |  | Called by ws-proxy once a minute with up to 200 consoles; a failed check answers unknown and leaves the console open. |
| POST `../internal/console/consume` | Phase 1 | internal: per-start secret shared inside the Node process (APP_SECRET outside production) |  |  |  |  | Reads a session held in the memory of the Node process that opened it, so it must move to Go together with the route that opens the session and the WebSocket proxy. |
| POST `../internal/k8s-exec/closed` | Phase 1 | internal: per-start secret shared inside the Node process (APP_SECRET outside production) |  |  |  |  | Writes the closing audit row of a pod terminal from in-memory session data; move it together with the pod terminal routes and the WebSocket proxy. |
| POST `../internal/k8s-exec/consume` | Phase 1 | internal: per-start secret shared inside the Node process (APP_SECRET outside production) |  |  |  |  | Reads a session held in the memory of the Node process that opened it, so it must move to Go together with the route that opens the session and the WebSocket proxy. |
| POST `../internal/k8s-relay/authorize` | Phase 1 | internal: per-start secret shared inside the Node process (APP_SECRET outside production); the kubectl relay token then decides, limited to the k8s rights of its owner | Reads k8s_project_namespaces, k8s_projects, k8s_user_access_limits, kubernetes_clusters, settings, users<br>Writes k8s_relay_tokens |  |  |  | Signs the identity the orchestrator acts under for the kubectl relay, which answers 503 without the orchestrator. The handler itself never calls it, but it can create role bindings in the cluster.<br>Also calls: Kubernetes API. |
| POST `../internal/shell/consume` | Phase 1 | internal: per-start secret shared inside the Node process (APP_SECRET outside production) |  |  |  |  | Reads a session held in the memory of the Node process that opened it, so it must move to Go together with the route that opens the session and the WebSocket proxy. |
| POST `../internal/spice/consume` | Phase 1 | internal: per-start secret shared inside the Node process (APP_SECRET outside production) |  |  |  |  | Reads a session held in the memory of the Node process that opened it, so it must move to Go together with the route that opens the session and the WebSocket proxy. A SPICE session can be read several times. |
| GET `app/status` | Phase 1 | public | Reads Connection, users, vdcs |  |  |  | On a database error it answers setupRequired: true. |
| GET `public/backups` | Phase 1 | backup.view, or API token scope backups:read; results filtered to the connections of the tenant or token and to its vDCs | Reads Connection, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/controllers?pending=1`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>and 23 more |  |  | Serves the inventory cache and refreshes it in the background, so a cold cache answers empty; the refresh can also write vDC node rows, SDN zones and backup storages. |
| GET `public/health` | Phase 1 | node.view, or any valid API token; results filtered to the connections of the tenant or token and to its vDCs | Reads Connection, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/controllers?pending=1`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>and 20 more |  |  | Serves the inventory cache and refreshes it in the background, so a cold cache answers empty; the refresh can also write vDC node rows, SDN zones and backup storages. |
| GET `public/metrics` | Phase 1 | node.view, or API token scope nodes:read, vms:read or backups:read; results filtered to the connections of the tenant or token and to its vDCs; a token only gets the metric families of its scopes | Reads Connection, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/controllers?pending=1`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>and 20 more |  |  | Prometheus text output. Serves the inventory cache and refreshes it in the background, so a cold cache answers empty; the refresh can also write vDC node rows, SDN zones and backup storages. |
| GET `settings/ai` | Phase 1 | admin.settings; hidden (404) from IaaS tenants | Reads settings |  |  |  | API keys are masked, and a tenant that inherits the provider's settings never sees the keys.<br>License gate: ai_insights. |
| PUT `settings/ai` | Phase 1 | admin.settings; hidden (404) from IaaS tenants | Writes settings |  |  |  | License gate: ai_insights. |
| GET `settings/ai-actions` | Phase 1 | admin.settings; hidden (404) from IaaS tenants | Reads settings |  |  |  | License gate: ai_actions, ai_insights. |
| PUT `settings/ai-actions` | Phase 1 | admin.settings; hidden (404) from IaaS tenants | Writes settings |  |  |  | License gate: ai_actions, ai_insights. |
| GET `settings/alerts/thresholds` | Phase 1 | admin.settings | Reads settings |  |  |  |  |
| PUT `settings/alerts/thresholds` | Phase 1 | admin.settings | Writes settings |  |  | Optional<br>`PUT /alerts/thresholds` | In the provider tenant the values are also pushed to the orchestrator; only its 400 answer stops the save. |
| GET `settings/api-tokens` | Phase 1 | admin.apitokens; other tenants only when API self-service is on; every tenant from the provider tenant, otherwise own tenant | Reads api_tokens, tenants, users |  |  |  |  |
| POST `settings/api-tokens` | Phase 1 | admin.apitokens; other tenants only when API self-service is on; unless super admin, the caller must hold the scopes and belong to the target tenant | Reads Connection, tenants, users<br>Writes api_tokens |  |  |  | The secret is shown once.<br>License gate: api_access. |
| DELETE `settings/api-tokens/[id]` | Phase 1 | admin.apitokens; other tenants only when API self-service is on; tokens of other tenants from the provider tenant only | Reads tenants<br>Writes api_tokens |  |  |  |  |
| POST `settings/api-tokens/[id]/rotate` | Phase 1 | admin.apitokens; other tenants only when API self-service is on; unless super admin, tenant scoped and the caller must hold the scopes of the token | Reads tenants, users<br>Writes api_tokens |  |  |  | The new secret is shown once.<br>License gate: api_access. |
| GET `settings/api-tokens/grantable-scopes` | Phase 1 | admin.apitokens; other tenants only when API self-service is on; unless super admin, only scopes the caller holds | Reads api_tokens, rbac_permissions, rbac_role_permissions, rbac_roles, rbac_user_permissions, rbac_user_roles, tenants, user_tenants, users |  |  |  |  |
| GET `settings/appearance` | Phase 1 | signed-in user, own preferences only | Reads user_preferences |  |  |  |  |
| PUT `settings/appearance` | Phase 1 | signed-in user, own preferences only | Writes user_preferences |  |  |  |  |
| GET `settings/branding` | Phase 1 | super admin with admin.settings, browser session only; current tenant | Reads settings |  |  |  |  |
| PUT `settings/branding` | Phase 1 | super admin with admin.settings, browser session only; current tenant | Writes settings |  |  |  |  |
| POST `settings/branding/logo` | Phase 1 | super admin with admin.settings, browser session only; current tenant | Writes uploaded_assets |  |  |  | Also stores a PNG copy of the logo for emails, made with the sharp image library. |
| DELETE `settings/branding/logo` | Phase 1 | super admin with admin.settings, browser session only; current tenant | Writes uploaded_assets |  |  |  |  |
| GET `settings/branding/public` | Phase 1 | public | Reads settings |  |  |  |  |
| GET `settings/branding/uploads/[filename]` | Phase 1 | public | Reads settings, uploaded_assets |  |  |  | Falls back to files under data/uploads on disk. |
| GET `settings/broadcast` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Reads broadcast_messages |  |  |  |  |
| POST `settings/broadcast` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes broadcast_messages |  |  |  |  |
| PUT `settings/broadcast/[id]` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes broadcast_messages |  |  |  |  |
| DELETE `settings/broadcast/[id]` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes broadcast_messages |  |  |  |  |
| GET `settings/encryption` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Reads encryption_kek_settings, encryption_key_holders, encryption_key_usage, encryption_keys |  |  |  | The license feature only changes the reported reason a key move is blocked; it does not block the route.<br>License gate: key_management. |
| PUT `settings/encryption/kek` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Reads encryption_keys<br>Writes encryption_kek_settings |  |  |  | Tests the new key service first; the 30 second keyring task then rewraps the data keys in the background.<br>License gate: key_management.<br>Also calls: external KMS. |
| POST `settings/encryption/recover` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only; while the keys cannot be loaded, no sign-in: only the recovery key, rate limited | Reads security_policies<br>Writes encryption_kek_settings, encryption_keys |  |  |  | This is the way back in when the keys are lost, so Go needs the same recovery key format (X25519 with ML-KEM-1024).<br>Also calls: external KMS. |
| POST `settings/encryption/recovery-key` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes encryption_keys |  |  |  | The recovery key is shown once.<br>Also calls: external KMS. |
| POST `settings/encryption/rotate` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes encryption_keys |  |  |  | Only creates a pending key; the 30 second keyring task activates it and re-encryption runs in the background.<br>Also calls: external KMS. |
| GET `settings/green` | Phase 1 | admin.settings | Reads settings |  |  |  |  |
| PUT `settings/green` | Phase 1 | admin.settings | Writes settings |  |  |  | Stores the request body without validation. |
| GET `settings/guest-file-restore` | Phase 1 | signed-in user | Reads settings |  |  |  |  |
| PUT `settings/guest-file-restore` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes settings |  |  |  |  |
| GET `settings/login-background` | Phase 1 | public | Reads uploaded_assets |  |  |  |  |
| POST `settings/login-background` | Phase 1 | admin.settings | Writes uploaded_assets |  |  |  |  |
| DELETE `settings/login-background` | Phase 1 | admin.settings | Writes uploaded_assets |  |  |  |  |
| GET `settings/login-background/serve/[filename]` | Phase 1 | public | Reads uploaded_assets |  |  |  | Falls back to files under data/uploads on disk. |
| GET `settings/map` | Phase 1 | signed-in user; admin.settings only sets the canEdit flag in the answer | Reads settings |  |  |  |  |
| PUT `settings/map` | Phase 1 | admin.settings | Writes settings |  |  |  |  |
| GET `settings/reports-template` | Phase 1 | admin.settings | Reads settings |  |  |  |  |
| PUT `settings/reports-template` | Phase 1 | admin.settings | Writes settings |  |  |  |  |
| GET `settings/syslog` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Reads settings |  |  |  | The delivery status comes from the memory of the Node process that sends the messages.<br>License gate: syslog_forwarding. |
| PUT `settings/syslog` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes settings |  |  |  | License gate: syslog_forwarding. |
| POST `settings/syslog/test` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only |  |  |  |  | Sends one real test message; it writes no audit row.<br>License gate: syslog_forwarding.<br>Also calls: syslog server. |
| GET `settings/tls` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Reads tls_certificates<br>Writes settings |  |  |  | Reports the state of the HTTPS listener inside the Node process. |
| PUT `settings/tls` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Reads tls_certificates<br>Writes settings |  |  |  | Starts, stops or restarts the HTTPS listener inside the Node process, so it must move with the listener. |
| POST `settings/tls/acme/dns-test` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes settings |  |  |  | Also calls: DNS provider (PowerDNS, acme-dns or RFC 2136). |
| POST `settings/tls/acme/order` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes settings, tls_acme_accounts, tls_acme_challenges, tls_certificates, tls_renew_leases |  |  |  | Answers 202 and runs the order in the background under a database lease; the new certificate is applied to the live HTTPS listener.<br>Also calls: ACME, DNS propagation check, DNS provider (PowerDNS, acme-dns or RFC 2136), HTTP probe of its own public domains. |
| GET `settings/tls/certificates` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Reads tls_certificates |  |  |  |  |
| POST `settings/tls/certificates/[id]/activate` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes settings, tls_certificates |  |  |  | Applies the certificate to the live HTTPS listener inside the Node process, so it must move with the listener. |
| POST `settings/tls/self-signed` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes settings, tls_certificates |  |  |  | Applies the certificate to the live HTTPS listener inside the Node process, so it must move with the listener. |
| POST `settings/tls/upload` | Phase 1 | super admin with admin.settings, provider tenant only, browser session only | Writes settings, tls_certificates |  |  |  | Applies the certificate to the live HTTPS listener inside the Node process, so it must move with the listener. |
| GET `settings/vdc-moves` | Phase 1 | admin.settings, provider tenant only | Reads settings |  |  |  |  |
| PUT `settings/vdc-moves` | Phase 1 | admin.settings, provider tenant only | Writes settings |  |  |  |  |
| GET `settings/vdc-usage-history` | Phase 1 | admin.settings, provider tenant only | Reads scheduler_leases, settings, vdc_usage_history |  |  |  |  |
| PUT `settings/vdc-usage-history` | Phase 1 | admin.settings, provider tenant only | Reads scheduler_leases, vdc_usage_history<br>Writes settings |  |  |  |  |
| GET `system/status` | Phase 1 | admin.settings, provider tenant only |  |  |  | Optional<br>`GET /ha/cluster`<br>`GET /ha/config`<br>`GET /system/status` | The orchestrator adds its own state, the renderer and high availability; host, container and database figures work without it.<br>License gate: platform_status. |
| GET `system/status/history` | Phase 1 | admin.settings, provider tenant only |  |  |  |  | Samples are kept in memory by a timer that starts with this process, so history is lost on restart.<br>License gate: platform_status. |
| GET `upload-progress/[uploadId]` | Phase 1 | signed-in user, own uploads only |  |  |  |  | Reads in-memory counters of the same process; an unknown or foreign id answers status unknown. |
| GET `version/check` | Phase 1 | signed-in user |  |  |  |  | Asks GitHub for the latest ProxCenter release, so the rewrite needs its own release source; offline mode skips it.<br>Also calls: GitHub API. |

## Licensing

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| POST `license/activate` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`POST ORCH/api/v1/license/activate` | Licensing screen. |
| POST `license/checkin` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`POST ORCH/api/v1/license/checkin` | Licensing screen. |
| POST `license/connect` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`POST ORCH/api/v1/license/connect` | Licensing screen. |
| DELETE `license/connect` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`DELETE ORCH/api/v1/license/connect` | Licensing screen. |
| DELETE `license/deactivate` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`DELETE ORCH/api/v1/license/deactivate` | Licensing screen. |
| PUT `license/exclusions/[connectionId]` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`PUT ORCH/api/v1/license/exclusions/{connectionId}` | Licensing screen. An excluded connection refuses all writes in the Proxmox client and SSH helper, so that check goes too. |
| GET `license/features` | Drop | signed-in user |  |  |  | Optional<br>`GET ORCH/api/v1/license/features` | Licensing screen. The interface uses it to show or hide features, and it falls back to a fixed Community list. |
| POST `license/identity/reset` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`POST ORCH/api/v1/license/identity/reset` | Licensing screen. |
| POST `license/import` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`POST ORCH/api/v1/license/import` | Licensing screen. |
| PUT `license/import/[id]` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`PUT ORCH/api/v1/license/import/{id}` | Licensing screen. |
| DELETE `license/import/[id]` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`DELETE ORCH/api/v1/license/import/{id}` | Licensing screen. |
| GET `license/imports` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`GET ORCH/api/v1/license/imports` | Licensing screen. |
| GET `license/partner-logo` | Drop | signed-in user |  |  |  | Required<br>`GET ORCH/api/v1/license/connection/partner-logo` | Partner logo of the licensing tab. |
| GET `license/request` | Drop | admin.settings, provider tenant only |  |  |  | Required<br>`GET ORCH/api/v1/license/request` | Licensing screen. |
| GET `license/status` | Drop | signed-in user; pairing codes and quotas only with admin.settings in the provider tenant, short field list for other tenants |  |  |  | Optional<br>`GET ORCH/api/v1/license/status` | Licensing screen. It falls back to a fixed Community answer. |

## Tenants, virtual datacenters and administration

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| POST `admin/config-backup/export` | Phase 1 | super admin in the provider tenant, browser session only | Reads Connection, DashboardLayout, ManagedHost, _prisma_migrations, affinity_rule_records, alert_rule_owners, alert_rules, alert_silences, api_tokens, blueprints, broadcast_messages, catalog_grants and 57 more |  |  |  | Dumps about 70 tables with raw SQL, decrypts every secret, then seals the file with the caller's passphrase. |
| POST `admin/config-backup/import` | Phase 1 | super admin in the provider tenant, browser session only | Reads _prisma_migrations, install_identities<br>Writes Connection, DashboardLayout, ManagedHost, affinity_rule_records, alert_rule_owners, alert_rules, alert_silences, api_tokens, blueprints, broadcast_messages, catalog_grants, compliance_profile_checks and 55 more |  |  |  | Destructive: deletes and reloads every table found in the file in one transaction, keeps dependent rows aside, and leaves replication jobs paused. |
| POST `admin/config-backup/inspect` | Phase 1 | super admin in the provider tenant, browser session only | Reads _prisma_migrations, rbac_user_roles |  |  |  | Only decrypts the upload and compares it with the local schema; nothing is written. |
| GET `admin/connections` | Phase 1 | admin.settings, provider tenant only | Reads Connection, provider_connections |  |  |  |  |
| GET `admin/connections/[id]/available-resources` | Phase 1 | admin.settings, provider tenant only | Reads Connection, vdc_pbs_namespaces, vdc_pbs_pve_storages | `GET /cluster/resources?type=storage`<br>`GET /nodes`<br>`GET /pools`<br>`GET /storage` |  |  |  |
| GET `admin/connections/[id]/green-config` | Phase 1 | admin.settings, provider tenant only | Reads Connection, connection_green_config, node_green_config | `GET /nodes` |  |  | An unreachable cluster is hidden: the saved nodes are returned with a null status. |
| PUT `admin/connections/[id]/green-config` | Phase 1 | admin.settings, provider tenant only | Writes connection_green_config, node_green_config |  |  |  |  |
| GET `admin/connections/[id]/node-addresses` | Phase 1 | admin.settings, provider tenant only | Reads Connection | `GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{name}/network` |  |  |  |
| PUT `admin/connections/[id]/nodes/[node]/green-config` | Phase 1 | admin.settings, provider tenant only | Writes node_green_config |  |  |  |  |
| DELETE `admin/connections/[id]/nodes/[node]/green-config` | Phase 1 | admin.settings, provider tenant only | Writes node_green_config |  |  |  |  |
| GET `admin/connections/[id]/provider-bridges` | Phase 1 | admin.settings, provider tenant only | Reads Connection, vdc_vnets, vdcs | `GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network` |  |  | SDN read failures are only logged, so the bridge list may then include SDN bridges. |
| GET `admin/connections/[id]/storage-policies` | Phase 1 | admin.settings.view, provider tenant only | Reads storage_policies, vdc_storage_policies |  |  |  |  |
| POST `admin/connections/[id]/storage-policies` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection<br>Writes storage_policies | `GET /storage/{storageId}` |  |  |  |
| PUT `admin/connections/[id]/storage-policies/[policyId]` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, vdc_storage_policies, vdcs<br>Writes storage_policies | `GET /storage/{storageId}` |  |  |  |
| DELETE `admin/connections/[id]/storage-policies/[policyId]` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads vdc_storage_policies, vdcs<br>Writes storage_policies |  |  |  |  |
| POST `admin/connections/[id]/storage-policies/[policyId]/apply` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, storage_policies, vdc_storage_policies, vdcs | `GET /nodes/{node}/qemu/{vmid}/config`<br>`PUT /nodes/{node}/qemu/{vmid}/config`<br>`GET /pools/{poolName}` |  |  | Streams NDJSON while it rewrites VM disk limits; a failed VM config call is swallowed and reported as "unchanged". |
| GET `admin/connections/[id]/storage-policies/[policyId]/disks` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, storage_policies, vdc_storage_policies, vdcs | `GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /pools/{poolName}` |  |  |  |
| GET `admin/datacenters` | Phase 1 | admin.settings, provider tenant only | Reads connection_green_config, node_green_config, settings<br>Writes datacenters |  |  |  | This GET creates the default datacenter when none exists, seeded from the old "green" setting. |
| POST `admin/datacenters` | Phase 1 | admin.settings, provider tenant only | Writes datacenters |  |  |  |  |
| GET `admin/datacenters/[id]` | Phase 1 | admin.settings, provider tenant only | Reads datacenters |  |  |  |  |
| PUT `admin/datacenters/[id]` | Phase 1 | admin.settings, provider tenant only | Writes datacenters |  |  |  |  |
| DELETE `admin/datacenters/[id]` | Phase 1 | admin.settings, provider tenant only | Reads connection_green_config, node_green_config<br>Writes datacenters |  |  |  | Every failure, including an unexpected one, answers 409. |
| GET `admin/datacenters/[id]/assignments` | Phase 1 | admin.settings, provider tenant only | Reads connection_green_config, datacenters, node_green_config |  |  |  |  |
| PUT `admin/datacenters/[id]/assignments` | Phase 1 | admin.settings, provider tenant only | Reads datacenters<br>Writes connection_green_config, node_green_config |  |  |  |  |
| GET `admin/evpn-zones` | Phase 1 | admin.settings.view, provider tenant only; an API token sees only zones whose clusters are all in its scope | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, tenant_networks, vdcs |  |  |  |  |
| POST `admin/evpn-zones` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, tenant_networks, vdc_vnets, vdcs<br>Writes sdn_evpn_zone_members, sdn_evpn_zones | `PUT /cluster/sdn`<br>`GET /cluster/sdn/controllers`<br>`POST /cluster/sdn/controllers`<br>`DELETE /cluster/sdn/controllers/{name}`<br>`GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones`<br>`POST /cluster/sdn/zones`<br>`DELETE /cluster/sdn/zones/{zoneName}`<br>and 4 more |  |  | Checks every PVE cluster first; rolls back created zones and controllers on failure, but apply errors are returned with a 201. |
| GET `admin/evpn-zones/[id]` | Phase 1 | admin.settings.view, provider tenant only; an API token sees only zones whose clusters are all in its scope | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, tenant_networks, vdcs | `GET /cluster/sdn/controllers`<br>`GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones?pending=1` |  |  |  |
| PUT `admin/evpn-zones/[id]` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, sdn_evpn_zone_members, tenant_networks, vdc_vnets, vdcs<br>Writes sdn_evpn_zones | `GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones` |  |  | PVE is read on every cluster, and only when the VNI range changes; an unreachable cluster is skipped. |
| DELETE `admin/evpn-zones/[id]` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, tenant_networks, vdcs<br>Writes sdn_evpn_zone_members, sdn_evpn_zones | `PUT /cluster/sdn`<br>`GET /cluster/sdn/vnets`<br>`DELETE /cluster/sdn/zones/{zoneName}`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Removes members one by one, so a failure can leave the zone partly deleted. |
| POST `admin/evpn-zones/[id]/members` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, sdn_evpn_zones, tenant_networks, vdcs<br>Writes sdn_evpn_zone_members | `PUT /cluster/sdn`<br>`GET /cluster/sdn/controllers`<br>`POST /cluster/sdn/controllers`<br>`DELETE /cluster/sdn/controllers/{name}`<br>`GET /cluster/sdn/zones`<br>`POST /cluster/sdn/zones`<br>`DELETE /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/sdn/zones?pending=1`<br>and 3 more |  |  | Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| PUT `admin/evpn-zones/[id]/members` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, tenant_networks, vdcs | `PUT /cluster/sdn`<br>`GET /cluster/sdn/controllers`<br>`GET /cluster/sdn/vnets`<br>`POST /cluster/sdn/zones`<br>`GET /cluster/sdn/zones?pending=1`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| DELETE `admin/evpn-zones/[id]/members` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, sdn_evpn_zones, tenant_networks, vdcs<br>Writes sdn_evpn_zone_members | `PUT /cluster/sdn`<br>`GET /cluster/sdn/vnets`<br>`DELETE /cluster/sdn/zones/{zoneName}`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Deletes the zone on PVE only when ProxCenter created it, not when it was adopted. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| GET `admin/evpn-zones/collisions` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, tenant_network_members, tenants, vdc_vnets, vdcs | `GET /cluster/sdn/controllers`<br>`GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones` |  |  | Reads SDN from every PVE cluster. |
| POST `admin/evpn-zones/collisions` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, sdn_evpn_zones, tenant_network_members, tenant_networks, vdcs<br>Writes vdc_vnets | `PUT /cluster/sdn`<br>`GET /cluster/sdn/vnets`<br>`PUT /cluster/sdn/vnets/{pveName}`<br>`GET /cluster/sdn/zones`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Changes the VNI on PVE before the database, with no rollback. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| GET `admin/evpn-zones/discover` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection | `GET /cluster/sdn/controllers`<br>`GET /cluster/sdn/zones?pending=1`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{node}/apt/versions` |  |  |  |
| GET `admin/green-assignments` | Phase 1 | admin.settings, provider tenant only | Reads connection_green_config, datacenters, node_green_config |  |  |  |  |
| GET `admin/pbs-connections/[id]/datastores` | Phase 1 | super admin (role_super_admin, any tenant), browser session only; no provider tenant check, but the PBS must belong to the caller's current tenant unless that is the provider | Reads Connection | `Backup Server: GET /admin/datastore`<br>`Backup Server: GET /config/datastore` |  |  |  |
| POST `admin/pbs-connections/[id]/fingerprint` | Phase 1 | super admin (role_super_admin, any tenant), browser session only; no provider tenant check | Writes Connection |  |  |  | Opens a raw TLS socket to the PBS without verifying it and stores the certificate SHA-256, unless a confirmed certificate is already pinned.<br>Also calls: TLS handshake with the PBS host to read its certificate. |
| GET `admin/sessions` | Phase 1 | super admin (role_super_admin, any tenant), browser session only | Reads rbac_user_roles, sessions, tenants, users |  |  |  | Lists sessions of all tenants, capped at 500. |
| DELETE `admin/sessions` | Phase 1 | super admin (role_super_admin, any tenant), browser session only | Reads kubernetes_clusters, rbac_user_roles<br>Writes k8s_relay_tokens, k8s_user_accesses, sessions |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Signs out everyone, the caller included. Also revokes kubectl access on each Kubernetes cluster and kubectl relay tokens; the orchestrator call only ends relay calls in progress, and its failure is ignored.<br>Also calls: Kubernetes API. |
| DELETE `admin/sessions/[sid]` | Phase 1 | super admin (role_super_admin, any tenant), browser session only | Reads rbac_user_roles, users<br>Writes sessions |  |  |  | Unlike the other revoke routes, it does not revoke kubectl access. |
| GET `admin/showback` | Phase 1 | reports.view and admin.settings.view, provider tenant only; an API token needs reports.view, a creator who still holds admin.settings.view, and sees only its connections | Reads settings, vdc_usage_history |  |  |  | The showback license gate comes first.<br>License gate: showback. |
| GET `admin/showback/export` | Phase 1 | reports.view and admin.settings.view, provider tenant only; an API token needs reports.view, a creator who still holds admin.settings.view, and sees only its connections | Reads settings, vdc_usage_history |  |  |  | Returns a CSV file; the showback license gate comes first.<br>License gate: showback. |
| GET `admin/showback/settings` | Phase 1 | admin.settings, provider tenant only | Reads Connection, catalog_grants, settings, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies and 6 more |  |  |  | The showback license gate comes first.<br>License gate: showback. |
| PUT `admin/showback/settings` | Phase 1 | admin.settings, provider tenant only | Writes settings |  |  |  | The showback license gate comes first.<br>License gate: showback. |
| GET `admin/tenant-networks` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, tenant_networks, tenants, vdc_subnets, vdc_vnets, vdcs |  |  |  | Leaves out networks that live in a shared EVPN zone. |
| POST `admin/tenant-networks` | Phase 1 | admin.settings, provider tenant only | Reads Connection, sdn_evpn_zones, tenant_network_members, tenants, vdc_vnets, vdcs<br>Writes tenant_networks, vdc_subnets | `GET /cluster/sdn/vnets` |  |  | Reads VNets of every PVE cluster to choose a VNI; an unreachable cluster is skipped. |
| GET `admin/tenant-networks/[id]` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, tenant_networks, tenants, vdc_subnets, vdc_vnets, vdcs |  |  |  |  |
| PUT `admin/tenant-networks/[id]` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, tenants, vdc_vnets, vdcs<br>Writes tenant_networks, vdc_subnets |  |  |  |  |
| DELETE `admin/tenant-networks/[id]` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, tenants, vdc_subnets, vdc_vnets, vdcs<br>Writes tenant_networks |  |  |  |  |
| POST `admin/tenant-networks/[id]/members` | Phase 1 | admin.settings, provider tenant only | Reads Connection, sdn_evpn_zones, tenant_networks, tenants, vdc_quotas, vdcs<br>Writes tenant_network_members, vdc_subnets, vdc_vnets | `PUT /cluster/sdn`<br>`GET /cluster/sdn/vnets`<br>`POST /cluster/sdn/vnets`<br>`DELETE /cluster/sdn/vnets/{pveName}`<br>`PUT /cluster/sdn/vnets/{pveName}/firewall/options`<br>`GET /cluster/sdn/vnets/{pveName}/subnets`<br>`DELETE /cluster/sdn/vnets/{pveName}/subnets/{subnet}`<br>`PUT /cluster/sdn/zones/{zoneName}`<br>and 3 more |  |  | Creates the VNet on PVE first, then the rows, then re-syncs zone peers on every member cluster. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| DELETE `admin/tenant-networks/[id]/members` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, tenant_networks, tenants, vdc_subnets, vdcs<br>Writes vdc_vnets | `GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`DELETE /cluster/sdn/vnets/{pveName}`<br>`GET /cluster/sdn/vnets/{pveName}/subnets`<br>`DELETE /cluster/sdn/vnets/{pveName}/subnets/{subnet}`<br>`PUT /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/sdn/zones/{zoneName}?pending=1`<br>`GET /cluster/status`<br>and 2 more |  |  | Refused while a guest NIC still uses the network. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| POST `admin/tenant-networks/[id]/reachability` | Phase 1 | admin.settings, provider tenant only | Reads Connection, ManagedHost, tenant_network_members, tenant_networks, vdc_nodes, vdcs<br>Writes ssh_host_keys | `GET /cluster/status`<br>`GET /nodes/{nodeName}/network` | `vdc.reachability: for p in {list}; do if ping -c {PING_COUNT} -W {PING_TIMEOUT_S} -q "$p" >/dev/null 2>&1; then echo "$p ok"; else echo "$p ko"; fi...` | Optional | Pings peers over SSH from each member node; read-only, not audited, and works by direct SSH without the orchestrator. |
| POST `admin/tenant-networks/[id]/sync` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, tenant_networks, tenants, vdc_subnets, vdc_vnets, vdcs | `PUT /cluster/sdn`<br>`PUT /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/sdn/zones/{zoneName}?pending=1`<br>`GET /cluster/status`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Per-zone errors are returned inside a 200 answer. |
| POST `admin/users/[id]/2fa/clear-requirement` | Phase 1 | super admin (role_super_admin, any tenant), browser session only | Reads rbac_user_roles<br>Writes users |  |  |  | Shares a helper with the "require" route, but clearing the flag never revokes sessions or kubectl access. |
| POST `admin/users/[id]/2fa/disable` | Phase 1 | super admin (role_super_admin, any tenant), browser session only; refused on yourself when policy requires 2FA | Reads kubernetes_clusters, rbac_user_roles, security_policies<br>Writes k8s_relay_tokens, k8s_user_accesses, user_totp_recovery_codes, users |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Also revokes kubectl access on each Kubernetes cluster and kubectl relay tokens; the orchestrator call only ends relay calls in progress, and its failure is ignored. Browser sessions stay open.<br>Also calls: Kubernetes API. |
| POST `admin/users/[id]/2fa/require` | Phase 1 | super admin (role_super_admin, any tenant), browser session only | Reads kubernetes_clusters, rbac_user_roles<br>Writes k8s_relay_tokens, k8s_user_accesses, sessions, users |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Sessions and kubectl access are revoked only when the user has no 2FA yet. Also revokes kubectl access on each Kubernetes cluster and kubectl relay tokens; the orchestrator call only ends relay calls in progress, and its failure is ignored.<br>Also calls: Kubernetes API. |
| DELETE `admin/users/[id]/sessions` | Phase 1 | admin.users; a protected (super admin) target is hidden unless the caller is super admin; outside the provider tenant only members of the current tenant | Reads kubernetes_clusters, rbac_user_roles, user_tenants, users<br>Writes k8s_relay_tokens, k8s_user_accesses, sessions |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Also revokes kubectl access on each Kubernetes cluster and kubectl relay tokens; the orchestrator call only ends relay calls in progress, and its failure is ignored.<br>Also calls: Kubernetes API. |
| GET `admin/vdc-usage-history/deleted` | Phase 1 | admin.settings, provider tenant only | Reads vdc_usage_history, vdcs |  |  |  |  |
| GET `admin/vdcs` | Phase 1 | admin.settings.view, provider tenant only; API token results limited to its allowed connections | Reads Connection, catalog_grants, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_storages and 5 more |  |  |  |  |
| POST `admin/vdcs` | Phase 1 | admin.settings.vdcs, provider tenant only | Reads Connection, blueprints, custom_images, provider_connections, sdn_evpn_zone_members, sdn_evpn_zones, storage_policies, tenants, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_storages, vdc_subnets and 1 more<br>Writes catalog_grants, vdc_iso_libraries, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_usage_cache, vdc_vlan_pools, vdcs | `PUT /cluster/sdn`<br>`POST /cluster/sdn/zones`<br>`DELETE /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{node}/tasks/{upid}/status`<br>`POST /pools`<br>`DELETE /pools/vdc-{tenantSlug}-{slug}`<br>and 1 more |  |  | Creates the PVE pool and SDN zone before the rows and rolls both back on failure. |
| GET `admin/vdcs/[id]` | Phase 1 | admin.settings.view, provider tenant only; API token results limited to its allowed connections | Reads Connection, catalog_grants, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_storages and 5 more |  |  |  |  |
| PUT `admin/vdcs/[id]` | Phase 1 | admin.settings.vdcs, provider tenant only; an API token only on its allowed connections | Reads Connection, blueprints, custom_images, sdn_evpn_zone_members, sdn_evpn_zones, storage_policies, tenant_network_members, tenants, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_storages, vdc_subnets and 2 more<br>Writes catalog_grants, vdc_iso_libraries, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_vlan_pools, vdcs | `PUT /cluster/sdn`<br>`PUT /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/sdn/zones/{zoneName}?pending=1`<br>`GET /cluster/status`<br>`GET /nodes/{node}/storage/{storage}/content`<br>`GET /nodes/{node}/tasks/{upid}/status`<br>`GET /pools/{pvePoolName}`<br>`GET /storage` |  |  | Changes the PVE zone before the database transaction, with no rollback. |
| DELETE `admin/vdcs/[id]` | Phase 1 | admin.settings.vdcs, provider tenant only; an API token only on its allowed connections | Reads Connection, catalog_grants, storage_policies, tenant_network_members, tenants, vdc_iso_libraries, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_subnets, vdc_usage_cache and 2 more<br>Writes rbac_user_roles, tenant_networks, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_storages, vdcs | `GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`DELETE /cluster/sdn/vnets/{pveName}`<br>`GET /cluster/sdn/vnets/{pveName}/subnets`<br>`DELETE /cluster/sdn/vnets/{pveName}/subnets/{subnet}`<br>`DELETE /cluster/sdn/zones/{zoneName}`<br>`PUT /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/sdn/zones/{zoneName}?pending=1`<br>and 7 more |  |  | Refused while the PVE pool holds guests, but if the pool cannot be read the deletion goes ahead; most PVE cleanup is best effort. |
| GET `admin/vdcs/[id]/pbs-bindings` | Phase 1 | super admin (role_super_admin, any tenant), browser session only; no provider tenant check | Reads vdc_pbs_namespaces |  |  |  | The PBS token secret is removed from the answer. |
| POST `admin/vdcs/[id]/pbs-bindings` | Phase 1 | super admin (role_super_admin, any tenant), browser session only; no provider tenant check | Reads Connection, tenants, vdc_nodes, vdcs<br>Writes vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_storages | `POST /storage`<br>`GET /storage/{storage}`<br>`Backup Server: PUT /access/acl`<br>`Backup Server: DELETE /access/users/{rootUser}/token/vdc-{slice}`<br>`Backup Server: GET /access/users/{rootUser}/token/vdc-{slice}`<br>`Backup Server: POST /access/users/{rootUser}/token/vdc-{slice}`<br>`Backup Server: GET /admin/datastore/{datastore}/namespace`<br>`Backup Server: POST /admin/datastore/{datastore}/namespace`<br>and 1 more |  |  | Auto mode creates the namespace, a PBS token, its ACLs and a PVE storage, retrying for up to about 25 s; a PVE storage failure still answers 200. Manual mode only writes rows. |
| DELETE `admin/vdcs/[id]/pbs-bindings/[bindingId]` | Phase 1 | super admin (role_super_admin, any tenant), browser session only; no provider tenant check | Reads Connection, tenants, vdcs<br>Writes vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_storages | `DELETE /storage/{storage}`<br>`Backup Server: DELETE /access/users/{rootUser}/token/{tokenShortId}` |  |  | Ignores the vDC id in the URL and deletes by binding id alone; PVE and PBS cleanup failures are swallowed. |
| POST `admin/vdcs/[id]/pbs-bindings/[bindingId]/retry-pve-storage` | Phase 1 | super admin (role_super_admin, any tenant), browser session only; no provider tenant check | Reads Connection, tenants, vdc_nodes, vdc_pbs_namespaces, vdcs<br>Writes vdc_pbs_pve_storages, vdc_storages | `POST /storage`<br>`GET /storage/{storage}` |  |  |  |
| GET `admin/vdcs/[id]/shared-bridges` | Phase 1 | admin.settings, provider tenant only | Reads vdc_shared_bridges |  |  |  |  |
| PUT `admin/vdcs/[id]/shared-bridges` | Phase 1 | admin.settings, provider tenant only | Reads vdcs<br>Writes vdc_shared_bridges |  |  |  | Needs full admin.settings, although PUT on the vDC changes the same bridges with admin.settings.vdcs. |
| GET `admin/vdcs/[id]/transport/provision` | Phase 1 | admin.settings, provider tenant only | Reads Connection, vdcs | `GET /nodes/{node}/network` |  |  |  |
| POST `admin/vdcs/[id]/transport/provision` | Phase 1 | admin.settings, provider tenant only | Reads Connection, vdcs | `PUT /cluster/sdn`<br>`GET /nodes/{node}/network`<br>`POST /nodes/{node}/network`<br>`PUT /nodes/{node}/network`<br>`PUT /nodes/{node}/network/{iface}`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Creates or edits a VLAN interface on each node and reloads its network configuration. |
| GET `admin/vdcs/[id]/usage` | Phase 1 | admin.settings, provider tenant only | Reads Connection, catalog_grants, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_storages and 4 more<br>Writes vdc_usage_cache | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/storage/{storage}/content`<br>`GET /nodes/{node}/storage/{storage}/content/{volid}`<br>`GET /nodes/{node}/{kind}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot`<br>`GET /pools/{pvePoolName}`<br>`PUT /pools/{pvePoolName}`<br>`Backup Server: GET /admin/datastore/{datastore}/snapshots`<br>and 1 more |  |  | This GET recounts usage, writes the cache and removes ghost guests from the PVE pool when refresh=true or no sync exists. |
| GET `admin/vdcs/[id]/usage/history` | Phase 1 | admin.settings, provider tenant only | Reads Connection, catalog_grants, settings, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies and 7 more |  |  |  | Also serves deleted vDCs from their history; can return CSV. |
| GET `admin/vdcs/[id]/zone` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, vdcs | `GET /cluster/sdn/zones/{zoneName}?pending=1`<br>`GET /cluster/status` |  |  |  |
| POST `admin/vdcs/[id]/zone` | Phase 1 | admin.settings, provider tenant only | Reads Connection, tenant_network_members, vdcs | `PUT /cluster/sdn`<br>`POST /cluster/sdn/zones`<br>`PUT /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/sdn/zones/{zoneName}?pending=1`<br>`GET /cluster/status`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Creates the zone if missing, otherwise updates it. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| GET `tenant/identity` | Phase 1 | admin.identity, own customer tenant only, and only when the provider enabled identity self-service | Reads oidc_config, rbac_role_permissions, rbac_role_publications, rbac_roles, tenants, vdcs |  |  |  |  |
| PUT `tenant/identity` | Phase 1 | admin.identity, own customer tenant only, and only when the provider enabled identity self-service | Reads rbac_role_permissions, rbac_role_publications, rbac_roles, tenants, vdcs<br>Writes oidc_config |  |  |  | Endpoint URLs must resolve to public addresses, and at least one allowed e-mail domain must already be set by the provider.<br>Also calls: DNS lookup of the identity provider hosts. |
| POST `tenant/identity/test` | Phase 1 | admin.identity, own customer tenant only, and only when the provider enabled identity self-service | Reads oidc_config, tenants |  |  |  | Outbound request to a tenant-supplied URL: keep the public-address check, no redirects and the 10 s limit.<br>Also calls: DNS lookup of the identity provider host, OIDC identity provider: GET {issuer}/.well-known/openid-configuration. |
| GET `tenants` | Phase 1 | admin.tenants.view, provider tenant only | Reads tenants |  |  |  |  |
| POST `tenants` | Phase 1 | admin.tenants, provider tenant only | Reads rbac_role_publications, rbac_roles, rbac_service_desk_assignments, rbac_user_permissions<br>Writes rbac_user_roles, tenants, user_tenants |  |  |  | Adds every super admin as a member and syncs service desk access to the new tenant. |
| GET `tenants/[id]` | Phase 1 | admin.tenants.view, provider tenant only | Reads tenants |  |  |  |  |
| PUT `tenants/[id]` | Phase 1 | admin.tenants, provider tenant only | Reads rbac_role_publications, rbac_roles, rbac_service_desk_assignments, rbac_user_permissions<br>Writes rbac_user_roles, sessions, tenants, user_tenants |  |  |  | Disabling a tenant revokes its members' sessions; enabling one re-syncs service desk access. |
| DELETE `tenants/[id]` | Phase 1 | admin.tenants, provider tenant only | Reads user_tenants, vdcs<br>Writes rbac_user_roles, sessions, tenants |  |  |  | Refused for the default tenant or while vDCs remain; sessions are revoked before the delete transaction. |
| GET `tenants/[id]/users` | Phase 1 | admin.tenants.view, provider tenant only | Reads rbac_roles, rbac_user_roles, user_tenants, users |  |  |  |  |
| POST `tenants/[id]/users` | Phase 1 | admin.tenants, provider tenant only; an API token cannot target its creator or a protected user; the role must be assignable in that tenant | Reads rbac_role_permissions, rbac_role_publications, rbac_roles, users<br>Writes rbac_user_roles, user_tenants |  |  |  |  |
| DELETE `tenants/[id]/users` | Phase 1 | admin.tenants, provider tenant only; an API token cannot target its creator or a protected user | Writes rbac_user_permissions, rbac_user_roles, user_tenants |  |  |  | Super admins and a user's last tenant membership cannot be removed. |
| GET `vdc/moves` | Phase 1 | vm.view; own tenant, or all tenants from the provider tenant; API token results limited to its allowed connections | Reads vdc_moves, vdcs |  |  |  | Tenants see a shortened error and no target node. |
| GET `vdc/moves/[moveId]` | Phase 1 | vm.view; own tenant, or all tenants from the provider tenant; API token results limited to its allowed connections | Reads vdc_moves, vdcs |  |  |  | Tenants see a shortened error and no target node. |
| GET `vdcs` | Phase 1 | vm.view; own tenant, filtered by the user's scoped grants; targetVdcId needs admin.settings from the provider tenant; API token results limited to its allowed connections | Reads Connection, catalog_grants, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_storages and 4 more<br>Writes vdc_usage_cache | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/storage/{storage}/content`<br>`GET /nodes/{node}/storage/{storage}/content/{volid}`<br>`GET /nodes/{node}/{kind}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot`<br>`GET /pools/{pvePoolName}`<br>`PUT /pools/{pvePoolName}`<br>`Backup Server: GET /admin/datastore/{datastore}/snapshots`<br>and 1 more |  |  | This GET recounts usage older than 15 s, writes the cache and removes ghost guests from PVE pools; if the grant lookup fails the scope filter is skipped. |
| GET `vdcs/[id]/datacenters` | Phase 1 | vm.view; the vDC must belong to the current tenant | Reads Connection, catalog_grants, connection_green_config, node_green_config, settings, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas and 8 more<br>Writes datacenters | `GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=vm` |  |  | Can create the default datacenter as a side effect. |
| GET `vdcs/[id]/evpn-networks` | Phase 1 | sdn.vnet.view; own tenant, or any vDC from the provider tenant | Reads tenant_network_members, tenant_networks, vdcs |  |  |  |  |
| PUT `vdcs/[id]/evpn-networks/[networkId]` | Phase 1 | sdn.vnet.edit on the vDC, sdn.vnet.create on each vDC added, sdn.vnet.delete on each vDC removed; own tenant, or any vDC from the provider tenant | Reads Connection, sdn_evpn_zones, tenant_networks, vdc_quotas, vdcs<br>Writes tenant_network_members, vdc_subnets, vdc_vnets | `GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/vnets`<br>`POST /cluster/sdn/vnets`<br>`DELETE /cluster/sdn/vnets/{pveName}`<br>`PUT /cluster/sdn/vnets/{pveName}/firewall/options`<br>`GET /cluster/sdn/vnets/{pveName}/subnets`<br>`DELETE /cluster/sdn/vnets/{pveName}/subnets/{subnet}`<br>and 2 more |  |  | vDCs are added and removed one by one with no rollback. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| GET `vdcs/[id]/gpu` | Phase 1 | signed-in user; own tenant, or read-only from the provider tenant; hidden (404) when the vDC has no GPU quota; VMs filtered by vm.view | Reads Connection, catalog_grants, storage_policies, tenants, vdc_gpu_quotas, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies and 6 more | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  | Optional<br>`GET /gpu/metrics/latest` | The orchestrator adds GPU readings and vGPU profile names.<br>License gate: gpu_management. |
| POST `vdcs/[id]/gpu` | Phase 1 | vm.config.hardware on the VM, own tenant only (provider refused), vDC must have a GPU quota | Reads Connection, catalog_grants, storage_policies, tenants, vdc_gpu_quotas, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies and 6 more | `GET /cluster/mapping/pci`<br>`POST /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/hardware/pci/{mappingId}/mdev`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`POST /nodes/{node}/qemu/{vmid}/config`<br>and 4 more |  | Optional<br>`GET /gpu/metrics/latest` | Whole-GPU attach and release work without the orchestrator; attaching a vGPU needs its profile catalog.<br>License gate: gpu_management. |
| GET `vdcs/[id]/gpu/candidates` | Phase 1 | signed-in user; own tenant, or read-only from the provider tenant; hidden (404) when the vDC has no GPU quota; VMs filtered by vm.config.hardware | Reads Connection, catalog_grants, storage_policies, tenants, vdc_gpu_quotas, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies and 6 more | `GET /pools/{pool}` |  |  | License gate: gpu_management. |
| GET `vdcs/[id]/gpu/hours` | Phase 1 | signed-in user; own tenant, or read-only from the provider tenant; hidden (404) when the vDC has no GPU quota; rows filtered by vm.view | Reads Connection, catalog_grants, gpu_usage_hours, storage_policies, tenants, vdc_gpu_quotas, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges and 7 more |  |  | Optional<br>`GET /gpu/metrics/latest` | Hours come from the database; the orchestrator only adds vGPU profile names.<br>License gate: gpu_management. |
| GET `vdcs/[id]/gpu/quota` | Phase 1 | admin.settings.view, provider tenant only; API token results limited to its allowed connections | Reads Connection, catalog_grants, storage_policies, tenants, vdc_gpu_quotas, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies and 6 more | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  | Optional<br>`GET /gpu/metrics/latest` | The orchestrator supplies the vGPU profile catalog; without it, vGPU offers and matching are missing.<br>License gate: gpu_management. |
| PUT `vdcs/[id]/gpu/quota` | Phase 1 | admin.settings.vdcs, provider tenant only; an API token only on its allowed connections | Reads Connection, catalog_grants, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_storages and 5 more<br>Writes vdc_gpu_quotas | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  | Optional<br>`GET /gpu/metrics/latest` | Saving works without the orchestrator, which supplies only the vGPU profile catalog in the answer.<br>License gate: gpu_management. |
| GET `vdcs/[id]/green` | Phase 1 | vm.view; the vDC must belong to the current tenant | Reads Connection, catalog_grants, connection_green_config, node_green_config, settings, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas and 8 more<br>Writes datacenters | `GET /cluster/resources?type=vm` |  |  | An unreachable cluster gives zero values, not an error; can create the default datacenter. |
| GET `vdcs/[id]/usage/history` | Phase 1 | vm.view; the vDC must belong to the current tenant and match the user's scoped grants | Reads Connection, catalog_grants, settings, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_shared_bridges, vdc_storage_policies and 7 more |  |  |  | If the grant lookup fails the scope filter is skipped; can return CSV. |
| GET `vdcs/[id]/vnets` | Phase 1 | sdn.vnet.view; own tenant, or any vDC from the provider tenant | Reads tenant_network_members, tenant_networks, vdc_ipam_allocations, vdc_subnets, vdc_vnets, vdcs |  |  |  |  |
| POST `vdcs/[id]/vnets` | Phase 1 | sdn.vnet.create on the vDC, and on every target vDC for an EVPN network; own tenant, or any vDC from the provider tenant | Reads Connection, sdn_evpn_zones, vdc_quotas, vdc_vlan_pools, vdcs<br>Writes sdn_vlan_zones, tenant_network_members, tenant_networks, vdc_subnets, vdc_vnets | `GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/vnets`<br>`POST /cluster/sdn/vnets`<br>`DELETE /cluster/sdn/vnets/{pveName}`<br>`PUT /cluster/sdn/vnets/{pveName}/firewall/options`<br>`GET /cluster/sdn/vnets/{pveName}/subnets`<br>`DELETE /cluster/sdn/vnets/{pveName}/subnets/{subnet}`<br>and 4 more |  |  | Creates on PVE first, with best-effort rollback. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| GET `vdcs/[id]/vnets/[vnet]` | Phase 1 | sdn.vnet.view; own tenant, or any vDC from the provider tenant | Reads vdc_subnets, vdc_vnets, vdcs |  |  |  |  |
| PUT `vdcs/[id]/vnets/[vnet]` | Phase 1 | sdn.vnet.edit; own tenant, or any vDC from the provider tenant; a tenant's firewall change is silently ignored | Reads Connection, tenant_network_members, tenant_networks, vdcs<br>Writes vdc_subnets, vdc_vnets | `PUT /cluster/sdn`<br>`PUT /cluster/sdn/vnets/{pveName}/firewall/options`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  |  |
| DELETE `vdcs/[id]/vnets/[vnet]` | Phase 1 | sdn.vnet.delete; own tenant, or any vDC from the provider tenant | Reads Connection, tenant_network_members, vdc_subnets, vdcs<br>Writes tenant_networks, vdc_vnets | `GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`DELETE /cluster/sdn/vnets/{pveName}`<br>`GET /cluster/sdn/vnets/{pveName}/subnets`<br>`DELETE /cluster/sdn/vnets/{pveName}/subnets/{subnet}`<br>`GET /nodes/{node}/tasks/{upid}/status`<br>`GET /nodes/{node}/{type}/{vmid}/config` |  |  | Refused while a guest NIC uses it; a shared EVPN network is removed from this vDC only. Applying SDN waits up to 120 s for the PVE task, one apply at a time per cluster. |
| GET `vdcs/[id]/vnets/[vnet]/ipam` | Phase 1 | sdn.vnet.view; own tenant, or any vDC from the provider tenant | Reads Connection, tenant_network_members, tenant_networks, vdc_ipam_allocations, vdc_subnets, vdc_vnets, vdcs | `GET /cluster/resources?type=vm` |  |  |  |
| GET `vdcs/[id]/vnets/[vnet]/ipam/next-free` | Phase 1 | sdn.vnet.view; own tenant, or any vDC from the provider tenant; targetVdcId needs admin.settings from the provider tenant | Reads Connection, tenant_network_members, tenant_networks, tenants, vdc_ipam_allocations, vdc_subnets, vdc_vnets, vdcs | `GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /pools/{vdcPoolName}` |  |  | A failed PVE scan is only logged, so the suggested IP may already be in use. |

## Connections: clusters

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `connections` | Phase 1 | connection.view anywhere; results filtered by tenant and infrastructure scope, or by visible guests with includeGuestScoped=1; vDC tenants only get name and type | Reads Connection, ManagedHost |  |  |  |  |
| POST `connections` | Phase 1 | connection.manage anywhere; ownerTenantId for another tenant is provider only | Reads tenants<br>Writes Connection, ManagedHost, provider_connections | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/ceph/status`<br>`GET /nodes/{node}/certificates/info`<br>`GET /version`<br>`Backup Server: GET /version` |  | Optional<br>`POST /connections/reload` | Checks the target before saving and answers 409 until its certificate is confirmed. For PVE, node address discovery runs in the background and it tells the orchestrator to reload its connections, fire and forget.<br>License gate: vmware_migration.<br>Also calls: PBS certificate fingerprint read, TLS certificate read of the Proxmox host, VMware ESXi: GET /sdk/vimServiceVersions.xml, then GET /, XCP-ng XAPI, Xen Orchestra REST API. |
| GET `connections/[id]` | Phase 1 | connection.view; own tenant connections, all for the provider, vDC-bound ones (name and type only) for vDC tenants | Reads Connection |  |  |  |  |
| PATCH `connections/[id]` | Phase 1 | connection.manage on the connection, own tenant only | Writes Connection, ManagedHost | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/ceph/status`<br>`GET /nodes/{node}/certificates/info` |  | Optional<br>`POST /connections/reload` | Node address discovery runs in the background after the answer. It also tells the orchestrator to reload its connections, fire and forget. Without the migration feature the migration fields are ignored.<br>License gate: vmware_migration.<br>Also calls: TLS certificate read of the Proxmox host. |
| DELETE `connections/[id]` | Phase 1 | connection.manage on the connection, own tenant only | Reads affinity_rule_records, api_tokens, compliance_profiles, logfwd_nodes, migration_jobs, sla_maintenance_windows, tenants, vdc_moves, vdc_pbs_namespaces, vdcs<br>Writes Connection, ManagedHost, ssh_host_keys, ssh_known_hosts |  |  | Optional<br>`POST /connections/reload`<br>`GET /microseg/{id}/clusters`<br>`GET /replication/jobs`<br>`GET /replication/plans`<br>`GET /restore-drills/schedules?limit=200&offset=0` | Refused with 409 while anything still uses the connection; links known only to the orchestrator are skipped when it does not answer. Afterwards it tells the orchestrator to reload its connections, fire and forget. |
| GET `connections/[id]/backup-jobs` | Phase 1 | backup.job.view on the connection, or on at least one storage; jobs filtered by granted storage and vDC pools; the storage picker is limited by backup.job.create / backup.job.edit | Reads Connection | `GET /cluster/backup`<br>`GET /nodes`<br>`GET /nodes/{node}/storage`<br>`GET /storage` |  |  |  |
| POST `connections/[id]/backup-jobs` | Phase 1 | backup.job.create on the target storage (on the connection when no storage is given) and on the fleecing storage; storage-scoped callers need vm.backup on every guest; vDC tenants limited to their pools and storages | Reads Connection | `POST /cluster/backup`<br>`GET /cluster/resources?type=vm`<br>`GET /storage/{storageId}` |  |  |  |
| GET `connections/[id]/backup-jobs/[jobId]` | Phase 1 | backup.job.view on the connection, or on the storage the job writes to; vDC tenants only reach jobs on their own pools (404 otherwise) | Reads Connection | `GET /cluster/backup/{jobId}` |  |  |  |
| POST `connections/[id]/backup-jobs/[jobId]` | Phase 1 | backup.job.run on the connection, or on the storage the job writes to; vDC tenants only reach jobs on their own pools (404 otherwise) | Reads Connection, storage_policies, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_storage_policies, vdcs | `GET /cluster/backup/{jobId}`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`POST /nodes/{node}/vzdump`<br>`GET /pools/{poolName}`<br>`GET /pools/{pool}`<br>`Backup Server: GET /admin/datastore/{datastore}/snapshots`<br>`Backup Server: GET /admin/datastore/{datastore}/snapshots?ns={namespace}` |  |  | Needs ?action=run. Proxmox has no run-by-id call, so it starts one vzdump per node hosting the guests; the PBS reads and vDC tables only serve the vDC backup quota. |
| PUT `connections/[id]/backup-jobs/[jobId]` | Phase 1 | backup.job.edit on the connection, or on the storage the job writes to; vDC tenants only reach jobs on their own pools (404 otherwise); also backup.job.edit on any new target or fleecing storage; storage-scoped callers need vm.backup on every guest named | Reads Connection | `GET /cluster/backup/{jobId}`<br>`PUT /cluster/backup/{jobId}`<br>`GET /cluster/resources?type=vm`<br>`GET /storage/{storageId}` |  |  | A PBS namespace that differs from the storage own namespace is refused with 400; it is never sent to Proxmox. |
| DELETE `connections/[id]/backup-jobs/[jobId]` | Phase 1 | backup.job.delete on the connection, or on the storage the job writes to; vDC tenants only reach jobs on their own pools (404 otherwise) | Reads Connection | `DELETE /cluster/backup/{jobId}`<br>`GET /cluster/backup/{jobId}` |  |  |  |
| POST `connections/[id]/backup-jobs/[jobId]/guests` | Phase 1 | backup.job.edit on the connection; refused to vDC tenants (403) | Reads Connection | `GET /cluster/backup/{jobId}`<br>`PUT /cluster/backup/{jobId}`<br>`GET /cluster/resources?type=vm` |  |  | Sends only the selection field that changes; 409 when the job is a pool job, pinned to another node, or already covers the guest. |
| GET `connections/[id]/backup-jobs/runs` | Phase 1 | backup.job.view on the connection; vDC tenants only see their own runs, host names redacted | Reads Connection | `GET /cluster/backup`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/tasks/{upid}/log?start=0&limit=1`<br>`GET /nodes/{node}/tasks/{upid}/log?start={start}&limit={TASK_LOG_BATCH}`<br>`GET /nodes/{node}/tasks?typefilter=vzdump&source=all&since={since}&limit={TASK_LIST_LIMIT}` |  |  | Results, first log lines and log summaries are cached in memory and concurrent scans are shared; the storage-scope fallback of the job routes is absent here. |
| GET `connections/[id]/backup-jobs/runs/[node]/[upid]` | Phase 1 | backup.job.view on the connection; vDC tenants only see tasks of their own runs (404 otherwise), host names redacted | Reads Connection | `GET /cluster/backup`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/tasks/{upid}/log?start=0&limit=1`<br>`GET /nodes/{node}/tasks/{upid}/log?start={start}&limit={TASK_LOG_BATCH}`<br>`GET /nodes/{node}/tasks/{upid}/status`<br>`GET /nodes/{node}/tasks?typefilter=vzdump&source=all&since={since}&limit={TASK_LIST_LIMIT}`<br>`GET /nodes/{node}/time` |  |  | The /cluster/backup, /nodes, task list and /cluster/resources reads only happen for a vDC tenant; unlike the job routes there is no storage-scope fallback. |
| GET `connections/[id]/ceph` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/ceph/fs`<br>`GET /nodes/{nodeName}/ceph/mds`<br>`GET /nodes/{nodeName}/ceph/mgr`<br>`GET /nodes/{nodeName}/ceph/mon`<br>`GET /nodes/{nodeName}/ceph/osd`<br>`GET /nodes/{nodeName}/ceph/pool`<br>and 3 more |  |  |  |
| GET `connections/[id]/ceph/crush` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes/{n}/ceph/crush` |  |  |  |
| GET `connections/[id]/ceph/exporter` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/status` |  |  | Reads http metrics from up to 20 nodes, 4 at a time; node addresses are cached 5 minutes and the port comes from Connection.cephExporterPort by raw SQL.<br>Also calls: Ceph exporter. |
| GET `connections/[id]/ceph/flags` | Phase 1 | node.view on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/flags`<br>`GET /cluster/ceph/status` |  |  | Both Proxmox reads swallow their errors, so an unreachable cluster answers with empty lists. |
| PUT `connections/[id]/ceph/flags` | Phase 1 | storage.admin on the connection; closed to vDC tenants (404) | Reads Connection, ManagedHost, ssh_known_hosts<br>Writes ssh_host_keys | `PUT /cluster/ceph/flags/{flag}`<br>`GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes/{nodeName}/network` | `ceph.group-flag: sudo ceph osd set-group {flag} {host}` | Optional<br>`POST /ssh/exec` | SSH is used only when the body names a host, otherwise one Proxmox PUT; the command tries the orchestrator first, then direct ssh2. |
| DELETE `connections/[id]/ceph/flags` | Phase 1 | storage.admin on the connection; closed to vDC tenants (404) | Reads Connection, ManagedHost, ssh_known_hosts<br>Writes ssh_host_keys | `PUT /cluster/ceph/flags/{flag}`<br>`GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes/{nodeName}/network` | `ceph.group-flag: sudo ceph osd unset-group {flag} {host}` | Optional<br>`POST /ssh/exec` | SSH is used only when the body names a host, otherwise one Proxmox PUT; the command tries the orchestrator first, then direct ssh2. Unsetting is a PUT with value=0, and the DELETE request carries a JSON body. |
| POST `connections/[id]/ceph/init` | Phase 1 | storage.admin on the connection; closed to vDC tenants (404) | Writes Connection | `GET /nodes`<br>`POST /nodes/{node}/ceph/init`<br>`POST /nodes/{node}/ceph/mon/{node}` |  |  | Creating the first monitor is retried up to 4 times, 5 seconds apart; hasCeph is saved before the monitor exists. |
| GET `connections/[id]/ceph/live` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/status` |  |  |  |
| GET `connections/[id]/ceph/log` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /nodes`<br>`GET /nodes/{node}/ceph/log?start={max}&limit={CEPH_LOG_LINES}`<br>`GET /nodes/{n}/ceph/log?start=0&limit=1`<br>`GET /nodes/{n}/ceph/mon` |  |  | The node list reads only happen when no node is given. |
| POST `connections/[id]/ceph/pools` | Phase 1 | storage.admin on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`POST /nodes/{n}/ceph/pool` |  |  |  |
| PUT `connections/[id]/ceph/pools/[pool]` | Phase 1 | storage.admin on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`PUT /nodes/{n}/ceph/pool/{pool}` |  |  |  |
| DELETE `connections/[id]/ceph/pools/[pool]` | Phase 1 | storage.admin on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`DELETE /nodes/{n}/ceph/pool/{pool}`<br>`DELETE /nodes/{n}/ceph/pool/{pool}?remove_storages=1`<br>`GET /nodes/{viaNode}/storage/{storage}/content`<br>`GET /storage` |  |  | Refused with 409 when a storage of the pool holds guest disks or cannot be read; there is no force option. |
| GET `connections/[id]/ceph/preflight` | Phase 1 | storage.admin on the connection; closed to vDC tenants (404) | Reads Connection, ManagedHost, ssh_known_hosts<br>Writes ssh_host_keys | `GET /cluster/status`<br>`GET /nodes/{firstOnline}/ceph/releases`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/ceph/status`<br>`GET /nodes/{node}/network`<br>`GET /nodes/{node}/subscription`<br>`GET /nodes/{node}/version` | `ceph.provision: if [ "$(id -u)" = 0 ]; then echo PXC_OK; elif command -v sudo >/dev/null 2>&1 && sudo -n -l /usr/bin/pveceph install --version tent...` | Optional<br>`POST /ssh/exec` | The SSH probe only asks sudo -n -l and runs nothing; it tries the orchestrator first, then direct ssh2. |
| GET `connections/[id]/ceph/status` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /nodes`<br>`GET /nodes/{cephNode}/ceph/mds`<br>`GET /nodes/{node}/ceph/osd`<br>`GET /nodes/{node}/ceph/status` |  |  |  |
| POST `connections/[id]/check` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection, ManagedHost, ssh_known_hosts<br>Writes ssh_host_keys | `GET /access/permissions`<br>`GET /access/users/{user}/token/{tokenName}`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/time`<br>`GET /nodes/{node}/version`<br>`GET /version` | `connection.test: hostname` |  | Read-only diagnostic with a time limit per probe; SSH goes straight through ssh2 and never through the orchestrator. /version is called directly on the primary and each fallback host, without failover.<br>Also calls: TLS certificate read of the Proxmox host. |
| GET `connections/[id]/cluster` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ceph/status`<br>`GET /cluster/resources`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/lxc`<br>`GET /nodes/{nodeName}/qemu`<br>`GET /nodes/{nodeName}/status` |  |  | The per-node qemu and lxc lists are a fallback when /cluster/resources gives no guest. |
| GET `connections/[id]/cluster/config` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/config/join`<br>`GET /cluster/config/nodes`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{firstNode}/network`<br>`GET /nodes/{name}/network` |  |  | Returns the cluster join information to anyone with connection.view. |
| POST `connections/[id]/cluster/config` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /cluster/config`<br>`POST /cluster/config/join` |  |  | The body action picks create or join; join forwards the root password of the other cluster to Proxmox. |
| GET `connections/[id]/cluster/mapping/[kind]` | Phase 1 | connection.view, or vm.view for a caller with a visible guest on the connection; vDC tenants only get mappings on their nodes, GPU mappings removed | Reads Connection | `GET /cluster/mapping/pci`<br>`GET /cluster/mapping/{kind}`<br>`GET /cluster/mapping/{kind}?check-node={node}`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  |  | kind is usb or pci. The GPU inventory reads happen only for a vDC tenant asking for pci, and are cached 60 seconds. |
| GET `connections/[id]/cluster/metrics/server` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/metrics/server` |  |  |  |
| POST `connections/[id]/cluster/metrics/server` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /cluster/metrics/server/{serverId}` |  |  | The server id goes in the Proxmox path, not in the body. |
| GET `connections/[id]/cluster/metrics/server/[serverId]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `GET /cluster/metrics/server/{serverId}` |  |  | Needs manage because the configuration can carry an authorization header. |
| PUT `connections/[id]/cluster/metrics/server/[serverId]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `PUT /cluster/metrics/server/{serverId}` |  |  | Forwards every body field except delete, serverId and id. |
| DELETE `connections/[id]/cluster/metrics/server/[serverId]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `DELETE /cluster/metrics/server/{serverId}` |  |  |  |
| GET `connections/[id]/cluster/nextid` | Phase 1 | vm.view on the connection; ?targetVdcId= needs admin.settings in a provider session | Reads Connection, deployments, tenants, vdcs | `GET /cluster/nextid`<br>`GET /cluster/nextid?vmid={requested}`<br>`GET /cluster/resources?type=vm` |  |  | A tenant with a VMID range gets an id computed across all its clusters, with a 60 second in-memory reservation and a 503 if any cluster is unreachable; Proxmox nextid is used otherwise. An id that a deployment under way is about to use is not offered, and does not count as free. |
| GET `connections/[id]/cluster/notifications/endpoints/[type]/[name]` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/notifications/endpoints/{type}/{name}` |  |  |  |
| POST `connections/[id]/cluster/notifications/endpoints/[type]/[name]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /cluster/notifications/endpoints/{type}` |  |  | The name in the URL is ignored; the body must carry it. |
| PUT `connections/[id]/cluster/notifications/endpoints/[type]/[name]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `PUT /cluster/notifications/endpoints/{type}/{name}` |  |  |  |
| DELETE `connections/[id]/cluster/notifications/endpoints/[type]/[name]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `DELETE /cluster/notifications/endpoints/{type}/{name}` |  |  |  |
| GET `connections/[id]/cluster/notifications/matchers` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/notifications/matchers` |  |  |  |
| POST `connections/[id]/cluster/notifications/matchers` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /cluster/notifications/matchers` |  |  |  |
| GET `connections/[id]/cluster/notifications/matchers/[name]` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/notifications/matchers/{name}` |  |  |  |
| POST `connections/[id]/cluster/notifications/matchers/[name]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /cluster/notifications/matchers` |  |  | The name in the URL is ignored; same Proxmox call as POST on the matchers list. |
| PUT `connections/[id]/cluster/notifications/matchers/[name]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `PUT /cluster/notifications/matchers/{name}` |  |  |  |
| DELETE `connections/[id]/cluster/notifications/matchers/[name]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `DELETE /cluster/notifications/matchers/{name}` |  |  |  |
| GET `connections/[id]/cluster/notifications/targets` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/notifications/endpoints`<br>`GET /cluster/notifications/endpoints/{type}` |  |  | Reads the endpoint types, then one list per type; a type that fails is silently skipped. |
| GET `connections/[id]/cluster/options` | Phase 1 | connection.view; vDC tenants only get the tag style | Reads Connection | `GET /cluster/options` |  |  |  |
| PUT `connections/[id]/cluster/options` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `PUT /cluster/options` |  |  | Only a fixed list of option keys is forwarded. |
| POST `connections/[id]/detect-ceph` | Phase 1 | connection.manage; closed to vDC tenants (404) | Writes Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /nodes`<br>`GET /nodes/{node}/ceph/status` |  |  |  |
| GET `connections/[id]/diagnostics` | Phase 1 | backup.view on a PBS connection, else connection.view; provider, or the MSP tenant that owns the connection (403 otherwise); the SSH check also needs connection.manage | Reads Connection, ManagedHost, ssh_known_hosts<br>Writes ssh_host_keys | `GET /access/permissions`<br>`GET /cluster/ceph/status`<br>`GET /cluster/resources`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /version`<br>and 3 more | `connection.test: hostname` |  | SSH goes straight through ssh2, never the orchestrator. External hypervisors only get a TCP reachability test.<br>Also calls: TCP connect to the external hypervisor host. |
| GET `connections/[id]/file-restore` | Phase 1 | backup.view on the connection; vDC tenants only on PBS storages bound to their own vDC, and on their nodes | Reads Connection, vdc_pbs_pve_storages | `GET /cluster/resources`<br>`GET /nodes/{node}/storage/{storage}/file-restore/list?volume={volume}&filepath={base64}` |  |  | Dates are formatted with the NEXT_LOCALE cookie. |
| GET `connections/[id]/file-restore/download` | Phase 1 | backup.view on the connection; vDC tenants only on PBS storages bound to their own vDC, and on their nodes | Reads Connection, vdc_pbs_pve_storages | `GET /cluster/resources`<br>`GET /nodes/{node}/storage/{storage}/file-restore/download?volume={volume}&filepath={base64}` |  |  | Buffers the whole file in memory before answering; a Go port can stream it. A folder comes back as .tar.zst. |
| GET `connections/[id]/file-restore/preview` | Phase 1 | backup.view on the connection; vDC tenants only on PBS storages bound to their own vDC, and on their nodes | Reads Connection, vdc_pbs_pve_storages | `GET /cluster/resources`<br>`GET /nodes/{node}/storage/{storage}/file-restore/download?volume={volume}&filepath={base64}` |  |  | Previews files by extension, up to 500 KB; images over the limit get 413 and text is cut. |
| GET `connections/[id]/fingerprint` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/config/join`<br>`GET /cluster/config/nodes` |  |  | An empty fingerprint is still a 200 answer. |
| GET `connections/[id]/firewall/aliases` | Phase 1 | node.view on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/firewall/aliases` |  |  |  |
| GET `connections/[id]/firewall/groups` | Phase 1 | node.view on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/firewall/groups` |  |  |  |
| GET `connections/[id]/firewall/ipset` | Phase 1 | node.view on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/firewall/ipset` |  |  |  |
| GET `connections/[id]/firewall/options` | Phase 1 | node.view on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/firewall/options` |  |  |  |
| GET `connections/[id]/firewall/rules` | Phase 1 | node.view on the connection; closed to vDC tenants (404) | Reads Connection | `GET /cluster/firewall/rules` |  |  |  |
| GET `connections/[id]/ha` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ha/groups`<br>`GET /cluster/ha/resources`<br>`GET /cluster/ha/rules`<br>`GET /cluster/ha/status/current`<br>`GET /version` |  |  | The guest visibility filter only acts on vDC tenants, which the first guard already refuses. Every Proxmox read may fail without failing the answer. |
| GET `connections/[id]/ha/[sid]` | Phase 1 | node.view on the connection; vDC tenants only for guests of their own vDC | Reads Connection | `GET /cluster/ha/resources/{sid}`<br>`GET /cluster/resources?type=vm` |  |  | Answers data null when the guest has no HA entry. |
| POST `connections/[id]/ha/[sid]` | Phase 1 | node.manage on the connection, provider tenant only | Reads Connection | `POST /cluster/ha/resources`<br>`GET /cluster/ha/resources/{sid}`<br>`PUT /cluster/ha/resources/{sid}` |  |  | Any failure of the first read is taken as "does not exist", so it then tries to create; the service id is not validated here, unlike GET. |
| DELETE `connections/[id]/ha/[sid]` | Phase 1 | node.manage on the connection, provider tenant only | Reads Connection | `DELETE /cluster/ha/resources/{sid}` |  |  |  |
| GET `connections/[id]/ha/affinity-rules` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ha/rules` |  |  | The guest visibility filter only acts on vDC tenants, which the first guard already refuses. Answers an empty list on Proxmox VE 8. |
| POST `connections/[id]/ha/affinity-rules` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /cluster/ha/rules` |  |  |  |
| GET `connections/[id]/ha/affinity-rules/[ruleId]` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ha/rules/{ruleId}` |  |  |  |
| PUT `connections/[id]/ha/affinity-rules/[ruleId]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ha/rules/{ruleId}`<br>`PUT /cluster/ha/rules/{ruleId}` |  |  | Reads the rule first only when the body has no type. |
| DELETE `connections/[id]/ha/affinity-rules/[ruleId]` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `DELETE /cluster/ha/rules/{ruleId}` |  |  |  |
| GET `connections/[id]/ha/auto-ha` | Phase 1 | node.view on the connection; closed to vDC tenants (404) | Reads Connection, settings |  |  |  | Settings live under key auto_ha:{connectionId} in the default tenant. |
| PUT `connections/[id]/ha/auto-ha` | Phase 1 | node.manage on the connection; closed to vDC tenants (404) | Writes settings |  |  |  | Never loads the connection, so settings can be saved for an id that does not exist. |
| POST `connections/[id]/ha/auto-ha/sync` | Phase 1 | node.manage on the connection; closed to vDC tenants (404) | Reads Connection, settings | `GET /cluster/ha/resources`<br>`POST /cluster/ha/resources`<br>`GET /cluster/resources` |  |  | Adds guests one by one with a 200 ms pause inside the request, so a large cluster means a long request. |
| GET `connections/[id]/ha/groups` | Drop | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ha/groups` |  |  | Proxmox VE 9 replaced high availability groups with rules, which the affinity-rules routes cover. |
| POST `connections/[id]/ha/groups` | Drop | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /cluster/ha/groups` |  |  | Proxmox VE 9 replaced high availability groups with rules, which the affinity-rules routes cover. |
| GET `connections/[id]/ha/groups/[groupId]` | Drop | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/ha/groups/{groupId}` |  |  | Proxmox VE 9 replaced high availability groups with rules, which the affinity-rules routes cover. |
| PUT `connections/[id]/ha/groups/[groupId]` | Drop | connection.manage; closed to vDC tenants (404) | Reads Connection | `PUT /cluster/ha/groups/{groupId}` |  |  | Proxmox VE 9 replaced high availability groups with rules, which the affinity-rules routes cover. |
| DELETE `connections/[id]/ha/groups/[groupId]` | Drop | connection.manage; closed to vDC tenants (404) | Reads Connection | `DELETE /cluster/ha/groups/{groupId}` |  |  | Proxmox VE 9 replaced high availability groups with rules, which the affinity-rules routes cover. |
| GET `connections/[id]/log-collection` | Phase 3 | connection.view on a PVE connection; closed to vDC tenants (404) | Reads Connection |  |  | Required<br>`GET /logfwd/{connectionId}` | Relays to the orchestrator, which installs and tracks the firewall log forwarders; 503 without it. |
| PUT `connections/[id]/log-collection` | Phase 3 | connection.manage on a PVE connection; closed to vDC tenants (404) | Reads Connection |  |  | Required<br>`PUT /logfwd/{connectionId}` | Relays to the orchestrator, which installs and tracks the firewall log forwarders; 503 without it. |
| POST `connections/[id]/log-collection/check` | Phase 3 | connection.manage on a PVE connection; closed to vDC tenants (404) | Reads Connection |  |  | Required<br>`POST /logfwd/{connectionId}/check` | Relays to the orchestrator, which installs and tracks the firewall log forwarders; 503 without it. |
| POST `connections/[id]/log-collection/nodes/[node]/retry` | Phase 3 | connection.manage on a PVE connection; closed to vDC tenants (404) | Reads Connection |  |  | Required<br>`POST /logfwd/{connectionId}/nodes/{node}/retry` | Relays to the orchestrator, which installs and tracks the firewall log forwarders; 503 without it. |
| POST `connections/[id]/log-collection/preflight` | Phase 3 | connection.manage on a PVE connection; closed to vDC tenants (404) | Reads Connection |  |  | Required<br>`POST /logfwd/{connectionId}/preflight` | Relays to the orchestrator, which installs and tracks the firewall log forwarders; 503 without it. |
| GET `connections/[id]/network-choices` | Phase 1 | connection.view on the node, or connection.view for a caller with a visible guest there; ?targetVdcId= needs admin.settings in a provider session; vDC tenants only get their VNets and shared bridges; vDC VLAN pools shown only with admin.settings.view | Reads Connection, storage_policies, tenant_network_members, tenant_networks, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_subnets and 3 more | `GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones`<br>`GET /nodes/{node}/network` |  |  |  |
| GET `connections/[id]/networks` | Phase 1 | vm.view on the connection; vDC tenants only see guests of their pools | Reads Connection | `GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=vm`<br>`GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`GET /nodes/{node}/network`<br>`GET /nodes/{node}/qemu/{vmid}/config` |  |  | Reads every guest configuration, 15 at a time; guests are not narrowed further by the caller role. |
| PUT `connections/[id]/owner` | Phase 1 | connection.manage on the connection, provider tenant only | Reads tenants, vdc_pbs_namespaces<br>Writes Connection, ManagedHost, provider_connections |  |  |  | Moves the connection, its managed hosts and its provider pool row in one transaction. |
| GET `connections/[id]/pools` | Phase 1 | connection.view, or connection.view for a caller with a visible guest there (own pools only); vDC tenants only see their pools | Reads Connection | `GET /pools`<br>`GET /pools/{poolid}`<br>`GET /pools?poolid={poolid}` |  |  | GET /pools/{poolid} is a fallback for Proxmox VE 8.0. |
| POST `connections/[id]/pools` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection | `POST /pools` |  |  |  |
| PUT `connections/[id]/pools` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection, vdcs | `GET /cluster/resources?type=vm`<br>`PUT /pools`<br>`PUT /pools/{poolid}` |  |  | Refused with 409 for the members of a vDC pool. /pools/{poolid} is a fallback for Proxmox VE 8.0. |
| DELETE `connections/[id]/pools` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection, vdcs | `DELETE /pools/{poolid}`<br>`DELETE /pools?poolid={poolid}` |  |  | Refused with 409 for a vDC pool. /pools/{poolid} is a fallback for Proxmox VE 8.0. |
| GET `connections/[id]/replicable-vms` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/resources`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /storage` |  |  | Feeds the Phase 3 replication feature but only reads Proxmox; reads the configuration of every guest at once, without a limit. |
| GET `connections/[id]/replication-storages` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /cluster/resources`<br>`GET /storage` |  |  | Feeds the Phase 3 replication feature but only reads Proxmox. |
| GET `connections/[id]/resources` | Phase 1 | vm.view anywhere; guests filtered by vm.view scope and vDC pools | Reads Connection | `GET /cluster/resources`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config` |  |  | Guest configurations are read in the background to refresh disk totals; the answer never waits for them. |
| GET `connections/[id]/rrd` | Phase 1 | vm.view on the guest, or node.view on the node (storage graphs too); vDC tenants only get their own guests | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/rrddata?timeframe={tf}&cf=AVERAGE`<br>`GET /nodes/{node}/qemu/{vmid}/rrddata?timeframe={tf}&cf=AVERAGE`<br>`GET /nodes/{node}/rrddata?timeframe={tf}&cf=AVERAGE`<br>`GET /nodes/{node}/storage/{storage}/rrddata?timeframe={tf}&cf=AVERAGE` |  |  | Drop the demo-mode branch at the top. |
| POST `connections/[id]/rrd/batch` | Phase 1 | per path: vm.view on the guest, node.view on the node (storage graphs too); refused paths are dropped silently; vDC tenants only get their own guests | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/rrddata?timeframe={tf}&cf=AVERAGE`<br>`GET /nodes/{node}/qemu/{vmid}/rrddata?timeframe={tf}&cf=AVERAGE`<br>`GET /nodes/{node}/rrddata?timeframe={tf}&cf=AVERAGE`<br>`GET /nodes/{node}/storage/{storage}/rrddata?timeframe={tf}&cf=AVERAGE` |  |  | Uses hasPermission with a user id, so tag and pool scoped users are refused here but accepted by the single-path route. |
| POST `connections/[id]/sdn/apply` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection | `PUT /cluster/sdn` |  |  | Applies every pending SDN change of the cluster. |
| GET `connections/[id]/sdn/controllers` | Phase 1 | connection.view; vDC tenants get an empty list | Reads Connection | `GET /cluster/sdn/controllers` |  |  |  |
| GET `connections/[id]/sdn/dns` | Phase 1 | connection.view; vDC tenants get an empty list | Reads Connection | `GET /cluster/sdn/dns` |  |  |  |
| GET `connections/[id]/sdn/fabrics` | Phase 1 | connection.view; vDC tenants get an empty list | Reads Connection | `GET /cluster/sdn/fabrics` |  |  | Answers unavailable on Proxmox VE 8. |
| GET `connections/[id]/sdn/ipams` | Phase 1 | connection.view; vDC tenants get an empty list | Reads Connection | `GET /cluster/sdn/ipams` |  |  |  |
| GET `connections/[id]/sdn/ipams/[ipam]/status` | Phase 1 | connection.view; vDC tenants get an empty list | Reads Connection | `GET /cluster/sdn/ipams/{ipam}/status` |  |  |  |
| GET `connections/[id]/sdn/status` | Phase 1 | connection.view; vDC tenants only see their own zones and nodes | Reads Connection | `GET /cluster/resources`<br>`GET /cluster/sdn/ipams`<br>`GET /cluster/sdn/vnets?pending=1`<br>`GET /cluster/sdn/zones?pending=1`<br>`GET /version` |  |  |  |
| GET `connections/[id]/sdn/vnets` | Phase 1 | connection.view; vDC tenants only see their own VNets | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdc_shared_bridges, vdc_vnets, vdcs | `GET /cluster/sdn/vnets?pending=1` |  |  |  |
| POST `connections/[id]/sdn/vnets` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdc_shared_bridges, vdc_vnets, vdcs | `POST /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones?pending=1` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| PUT `connections/[id]/sdn/vnets/[vnet]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdc_shared_bridges, vdc_vnets, vdcs | `PUT /cluster/sdn/vnets/{vnet}`<br>`GET /cluster/sdn/vnets/{vnet}?pending=1`<br>`GET /cluster/sdn/zones?pending=1` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| DELETE `connections/[id]/sdn/vnets/[vnet]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdc_shared_bridges, vdc_vnets, vdcs | `DELETE /cluster/sdn/vnets/{vnet}`<br>`GET /cluster/sdn/vnets/{vnet}?pending=1`<br>`GET /cluster/sdn/zones?pending=1` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| GET `connections/[id]/sdn/vnets/[vnet]/firewall/rules` | Phase 1 | connection.view; vDC tenants only for their own VNets (404 otherwise) | Reads Connection | `GET /cluster/sdn/vnets/{vnet}/firewall/rules` |  |  |  |
| GET `connections/[id]/sdn/vnets/[vnet]/subnets` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection | `GET /cluster/sdn/vnets/{vnet}/subnets?pending=1` |  |  | A read that needs connection.manage, unlike the other SDN reads. |
| POST `connections/[id]/sdn/vnets/[vnet]/subnets` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdc_shared_bridges, vdc_vnets, vdcs | `POST /cluster/sdn/vnets/{vnet}/subnets`<br>`GET /cluster/sdn/vnets/{vnet}?pending=1`<br>`GET /cluster/sdn/zones?pending=1` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| PUT `connections/[id]/sdn/vnets/[vnet]/subnets/[subnet]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdc_shared_bridges, vdc_vnets, vdcs | `PUT /cluster/sdn/vnets/{vnet}/subnets/{subnet}`<br>`GET /cluster/sdn/vnets/{vnet}/subnets/{subnet}?pending=1`<br>`GET /cluster/sdn/vnets/{vnet}?pending=1`<br>`GET /cluster/sdn/zones?pending=1` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| DELETE `connections/[id]/sdn/vnets/[vnet]/subnets/[subnet]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdc_shared_bridges, vdc_vnets, vdcs | `DELETE /cluster/sdn/vnets/{vnet}/subnets/{subnet}`<br>`GET /cluster/sdn/vnets/{vnet}?pending=1`<br>`GET /cluster/sdn/zones?pending=1` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| GET `connections/[id]/sdn/zone-options` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection | `GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{node}/network?type=any_bridge` |  |  | A read that needs connection.manage, unlike the other SDN reads. |
| GET `connections/[id]/sdn/zones` | Phase 1 | connection.view; vDC tenants only see zones holding their own VNets, without peer addresses | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdcs | `GET /cluster/sdn/vnets?pending=1`<br>`GET /cluster/sdn/zones?pending=1` |  |  | The VNet list is read only for a vDC tenant. |
| POST `connections/[id]/sdn/zones` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdcs | `POST /cluster/sdn/zones` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| PUT `connections/[id]/sdn/zones/[zone]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdcs | `PUT /cluster/sdn/zones/{zone}`<br>`GET /cluster/sdn/zones/{zone}?pending=1` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| DELETE `connections/[id]/sdn/zones/[zone]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection, sdn_evpn_zone_members, sdn_evpn_zones, sdn_vlan_zones, vdcs | `DELETE /cluster/sdn/zones/{zone}` |  |  | Staged only; it takes effect after sdn/apply. Refused with 409 for a VNet or zone that a vDC, VLAN pool or EVPN zone manages. |
| GET `connections/[id]/snapshots` | Phase 1 | vm.view on the connection; vDC tenants only see guests of their pools | Reads Connection | `GET /cluster/resources`<br>`GET /nodes/{node}/lxc/{vmid}/snapshot`<br>`GET /nodes/{node}/qemu/{vmid}/snapshot` |  |  | One Proxmox call per guest, all at once; ?node= narrows it. |
| GET `connections/[id]/storage` | Phase 1 | connection.view, or a node or storage grant of connection.view / storage.view, or a visible guest there; storages filtered by that scope and by the vDC | Reads Connection | `GET /cluster/resources`<br>`GET /storage` |  |  |  |
| POST `connections/[id]/storage` | Phase 1 | connection.manage; refused to vDC tenants (403); a PBS storage also needs backup.view on the chosen PBS | Reads Connection | `GET /nodes`<br>`GET /nodes/{node}/storage/{storage}/status`<br>`POST /storage`<br>`GET /storage/{storage}`<br>`Backup Server: PUT /access/acl`<br>`Backup Server: DELETE /access/users/{rootUser}/token/{tokenShortId}`<br>`Backup Server: GET /access/users/{rootUser}/token/{tokenShortId}`<br>`Backup Server: POST /access/users/{rootUser}/token/{tokenShortId}`<br>and 3 more |  |  | For PBS it creates a scoped token on the backup server and waits up to 15 seconds for it, then retries the Proxmox call up to 3 times; the token is removed on failure. |
| GET `connections/[id]/storage/[storage]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection | `GET /storage/{storage}` |  |  | Passwords and keyrings are never returned. |
| PUT `connections/[id]/storage/[storage]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection | `GET /storage/{storage}`<br>`PUT /storage/{storage}` |  |  | Sends the digest read first, so a concurrent edit is not overwritten. |
| DELETE `connections/[id]/storage/[storage]` | Phase 1 | connection.manage; refused to vDC tenants (403) | Reads Connection | `GET /cluster/backup`<br>`GET /nodes`<br>`GET /nodes/{node}/storage/{storage}/content`<br>`GET /storage`<br>`DELETE /storage/{storage}`<br>`GET /storage/{storage}`<br>`Backup Server: DELETE /access/users/{rootUser}/token/{shortId}` |  |  | A PBS storage also loses its ProxCenter-made token, unless another cluster of the tenant still uses it or cannot be checked; other types are refused with 409 while in use, and ?force=1 only skips unreadable nodes. |
| GET `connections/[id]/tag-access` | Phase 1 | vm.view anywhere; tags limited to visible guests; connection.manage lifts the tag rules | Reads Connection | `GET /cluster/options`<br>`GET /cluster/resources?type=vm` |  |  |  |
| POST `connections/[id]/test-ssh` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection, ManagedHost, settings, ssh_known_hosts<br>Writes ssh_host_keys | `GET /nodes`<br>`GET /nodes/{nodeName}/network` | `connection.test: hostname`<br>`connection.sudo-check: sudo -V; sudo -n -l; then sudo -n -l {program} {example arguments} for each sudoers rule (one generated script, runs nothing...` | Optional<br>`POST /connections/{id}/test-ssh`<br>`GET /ssh/sudo-rules` | Tries the orchestrator test first for a PVE cluster, then falls back to direct ssh2 per node; the body can carry unsaved credentials. The orchestrator also adds its sudo rules to the check. |
| GET `connections/[id]/tls` | Phase 1 | connection.manage; closed to vDC tenants (404); own tenant connections, all for the provider | Reads Connection | `GET /nodes`<br>`GET /nodes/{node}/certificates/info` |  |  | The Proxmox reads only apply to a PVE connection and stay on one host, without failover.<br>Also calls: TLS certificate read of the PVE or PBS host. |
| POST `connections/[id]/tls` | Phase 1 | connection.manage; closed to vDC tenants (404); own tenant connections, all for the provider | Writes Connection | `GET /nodes`<br>`GET /nodes/{node}/certificates/info` |  | Optional<br>`POST /connections/reload` | Answers 409 with the certificate until its fingerprint is confirmed; afterwards it tells the orchestrator to reload its connections, fire and forget.<br>Also calls: TLS certificate read of the Proxmox host. |
| GET `connections/[id]/usage` | Phase 1 | connection.manage; closed to vDC tenants (404) | Reads Connection, affinity_rule_records, api_tokens, compliance_profiles, logfwd_nodes, migration_jobs, sla_maintenance_windows, tenants, vdc_moves, vdc_pbs_namespaces, vdcs |  |  | Optional<br>`GET /microseg/{id}/clusters`<br>`GET /replication/jobs`<br>`GET /replication/plans`<br>`GET /restore-drills/schedules?limit=200&offset=0` | Links known only to the orchestrator are left out when it does not answer. |
| GET `connections/[id]/vdc-placement` | Phase 1 | node.view anywhere; vDC tenants only, on a connection of their vDC (provider and MSP get 403) | Reads Connection, vdcs | `GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/sdn/zones/{zoneName}`<br>`GET /cluster/status` |  |  |  |
| GET `connections/[id]/version` | Phase 1 | connection.view; closed to vDC tenants (404) | Reads Connection | `GET /version` |  |  |  |

## Connections: nodes

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `connections/[id]/nodes` | Phase 1 | node.view, not tied to a resource; results filtered by infrastructure scope; vDC tenants see only their own nodes in a reduced form | Reads Connection<br>Writes ManagedHost | `GET /cluster/resources?type=node`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{nodeName}/status` |  |  | A GET that writes: it saves discovered node addresses to ManagedHost and deletes rows of nodes no longer in the cluster. 30 s cache in memory. |
| GET `connections/[id]/nodes/[node]/aplinfo` | Phase 1 | vm.view on the connection | Reads Connection | `GET /nodes/{node}/aplinfo` |  |  |  |
| POST `connections/[id]/nodes/[node]/aplinfo` | Phase 1 | storage.upload on the storage; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/aplinfo` |  |  |  |
| GET `connections/[id]/nodes/[node]/apt` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/apt/update`<br>`GET /nodes/{node}/status` |  |  |  |
| POST `connections/[id]/nodes/[node]/apt` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/apt/update`<br>`GET /nodes/{node}/tasks/{upid}/status` |  |  | Holds the request for up to 30 s while the Proxmox task runs. |
| GET `connections/[id]/nodes/[node]/apt/repositories` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/apt/repositories` |  |  |  |
| POST `connections/[id]/nodes/[node]/apt/upgrade` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/termproxy` |  |  | Runs no upgrade: it opens a node termproxy and returns the raw ticket, with a consoleUrl for a route that does not exist. |
| GET `connections/[id]/nodes/[node]/ceph` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/ceph/cfg/db`<br>`GET /nodes/{node}/ceph/cfg/raw`<br>`GET /nodes/{node}/ceph/crush`<br>`GET /nodes/{node}/ceph/fs`<br>`GET /nodes/{node}/ceph/log?limit=1`<br>`GET /nodes/{node}/ceph/log?limit={logLines}`<br>`GET /nodes/{node}/ceph/log?start={start}&limit={logLines}`<br>`GET /nodes/{node}/ceph/mds`<br>and 6 more |  |  |  |
| POST `connections/[id]/nodes/[node]/ceph/create` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/ceph/mgr/{node}`<br>`POST /nodes/{node}/ceph/mon/{node}` |  |  |  |
| GET `connections/[id]/nodes/[node]/ceph/disks` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{safeNode}/disks/list`<br>`GET /nodes/{safeNode}/disks/list?type=journal_disks` | `ceph.provision: if [ "$(id -u)" = 0 ]; then echo PXC_OK; elif command -v sudo >/dev/null 2>&1 && sudo -n -l '/usr/bin/pveceph' 'osd' 'create' '/dev...` | Optional |  |
| GET `connections/[id]/nodes/[node]/ceph/exporter` | Phase 1 | connection.view on the connection; provider and MSP tenants only | Reads Connection | `GET /cluster/status` |  |  | Reads the Ceph exporter on the node over HTTP; the port comes from Connection.cephExporterPort.<br>Also calls: Ceph exporter. |
| GET `connections/[id]/nodes/[node]/ceph/install` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes`<br>`GET /nodes/{nodeName}/network` | `ceph.provision: if [ -f "$HOME/.cache/proxcenter/ceph-install.log" ]; then tail -n 200 "$HOME/.cache/proxcenter/ceph-install.log"; else echo PXC_NO...` | Optional |  |
| POST `connections/[id]/nodes/[node]/ceph/install` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes`<br>`GET /nodes/{nodeName}/network` | `connection.test: hostname -s`<br>`ceph.provision: mkdir -p and chmod 700 "$HOME/.cache/proxcenter"; reset "ceph-install.log"; nohup sh -c 'yes \| sudo '/usr/bin/pveceph' 'install' '-...`<br>`ceph.provision: if [ "$(id -u)" = 0 ]; then echo PXC_OK; elif command -v sudo >/dev/null 2>&1 && sudo -n -l '/usr/bin/pveceph' 'install' '--version...`<br>`ceph.provision: if pgrep -f "pveceph [i]nstall" >/dev/null 2>&1; then echo PXC_RUNNING; else echo PXC_IDLE; fi` | Optional | Starts a detached apt install over SSH; the GET reads its log. |
| GET `connections/[id]/nodes/[node]/ceph/noout` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/ceph/status`<br>`GET /cluster/status`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{viaNode}/ceph/osd` | `ceph.ok-to-stop: sudo ceph osd ok-to-stop {osdIds} -f json 2>/dev/null; true` | Optional | SSH is used only with precheck=1. |
| POST `connections/[id]/nodes/[node]/ceph/noout` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/ceph/status`<br>`GET /cluster/status`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{viaNode}/ceph/osd` | `ceph.ok-to-stop: sudo ceph osd ok-to-stop {osdIds} -f json 2>/dev/null; true`<br>`ceph.group-flag: sudo ceph osd set-group noout {crushHost}` | Optional |  |
| DELETE `connections/[id]/nodes/[node]/ceph/noout` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/ceph/status`<br>`GET /cluster/status`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{viaNode}/ceph/osd` | `ceph.group-flag: sudo ceph osd unset-group noout {crushHost}` | Optional |  |
| POST `connections/[id]/nodes/[node]/ceph/osd` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/tasks?typefilter=cephcreateosd&since={since}&source=all&limit=20` | `connection.test: hostname -s`<br>`ceph.provision: mkdir -p and chmod 700 "$HOME/.cache/proxcenter"; reset "ceph-osd-create-{dev}.log"; nohup sh -c 'sudo '/usr/bin/pveceph' 'osd' 'cr...`<br>`ceph.provision: if [ "$(id -u)" = 0 ]; then echo PXC_OK; elif command -v sudo >/dev/null 2>&1 && sudo -n -l '/usr/bin/pveceph' 'osd' 'create' '{dev...`<br>`ceph.provision: if [ -f "$HOME/.cache/proxcenter/{tag}.log" ]; then tail -n 200 "$HOME/.cache/proxcenter/{tag}.log"; else echo PXC_NO_LOG; fi` | Optional | Runs pveceph detached over SSH because Proxmox refuses this to API tokens. Waits up to 20 s for the task, then answers 202. |
| POST `connections/[id]/nodes/[node]/ceph/osd/[osdid]` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes`<br>`POST /nodes/{safeNode}/ceph/osd/{osd}/in`<br>`POST /nodes/{safeNode}/ceph/osd/{osd}/out`<br>`POST /nodes/{safeNode}/ceph/osd/{osd}/scrub`<br>`GET /nodes/{viaNode}/ceph/cmd-safety?service=osd&id={osd}&action=stop` |  |  |  |
| DELETE `connections/[id]/nodes/[node]/ceph/osd/[osdid]` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/tasks?typefilter=cephdestroyosd&since={since}&source=all&limit=20`<br>`GET /nodes/{safeNode}/ceph/osd`<br>`GET /nodes/{viaNode}/ceph/cmd-safety?service=osd&id={osd}&action=destroy` | `connection.test: hostname -s`<br>`ceph.provision: mkdir -p and chmod 700 "$HOME/.cache/proxcenter"; reset "ceph-osd-destroy-{osd}.log"; nohup sh -c 'sudo '/usr/bin/pveceph' 'osd' 'd...`<br>`ceph.provision: if [ "$(id -u)" = 0 ]; then echo PXC_OK; elif command -v sudo >/dev/null 2>&1 && sudo -n -l '/usr/bin/pveceph' 'osd' 'destroy' '{os...`<br>`ceph.provision: if [ -f "$HOME/.cache/proxcenter/{tag}.log" ]; then tail -n 200 "$HOME/.cache/proxcenter/{tag}.log"; else echo PXC_NO_LOG; fi` | Optional | Runs pveceph detached over SSH because Proxmox refuses this to API tokens. Waits up to 20 s for the task, then answers 202. |
| POST `connections/[id]/nodes/[node]/ceph/osd/[osdid]/ok-to-stop` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`GET /nodes/{viaNode}/ceph/cmd-safety?service=osd&id={osd}&action=stop` |  |  |  |
| POST `connections/[id]/nodes/[node]/ceph/service` | Phase 1 | storage.admin on the connection; provider and MSP tenants only | Reads Connection | `GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/status`<br>`POST /nodes/{safeNode}/ceph/restart`<br>`POST /nodes/{safeNode}/ceph/start`<br>`POST /nodes/{safeNode}/ceph/stop`<br>`GET /nodes/{viaNode}/ceph/cmd-safety?service=osd&id={osd}&action=stop` |  |  |  |
| GET `connections/[id]/nodes/[node]/check-sshfs` | Phase 1 | vm.migrate, not tied to a resource; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes/{nodeName}/network` | `node.tool-check: which sshfs` | Optional |  |
| GET `connections/[id]/nodes/[node]/cpu-models` | Phase 1 | node.view on the node, or node.view through a guest scope; vDC tenants only on their own nodes, models filtered by the vDC CPU policy | Reads Connection, storage_policies, vdc_nodes, vdc_quotas, vdc_storage_policies, vdcs | `GET /nodes/{node}/capabilities/qemu/cpu` |  |  |  |
| GET `connections/[id]/nodes/[node]/disks` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/disks/directory`<br>`GET /nodes/{node}/disks/list`<br>`GET /nodes/{node}/disks/lvm`<br>`GET /nodes/{node}/disks/lvmthin`<br>`GET /nodes/{node}/disks/smart?disk={diskParam}`<br>`GET /nodes/{node}/disks/zfs`<br>`GET /nodes/{node}/disks/zfs/{name}` |  |  |  |
| GET `connections/[id]/nodes/[node]/hardware/pci` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/hardware/pci` |  |  |  |
| GET `connections/[id]/nodes/[node]/hardware/usb` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/hardware/usb` |  |  |  |
| GET `connections/[id]/nodes/[node]/local-vms` | Phase 1 | vm.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/lxc`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`GET /nodes/{node}/qemu`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/replication`<br>`GET /nodes/{node}/storage` |  |  |  |
| GET `connections/[id]/nodes/[node]/machines` | Phase 1 | node.view on the node, or node.view through a guest scope; vDC tenants only on their own nodes | Reads Connection, storage_policies, vdc_nodes, vdc_quotas, vdc_storage_policies, vdcs | `GET /nodes/{node}/capabilities/qemu/machines` |  |  |  |
| GET `connections/[id]/nodes/[node]/maintenance` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection | `GET /cluster/resources?type=node` |  |  |  |
| POST `connections/[id]/nodes/[node]/maintenance` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes/{nodeName}/network` | `node.ha-maintenance: sudo ha-manager crm-command node-maintenance enable {safeNode}` | Optional |  |
| DELETE `connections/[id]/nodes/[node]/maintenance` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes/{nodeName}/network` | `node.ha-maintenance: sudo ha-manager crm-command node-maintenance disable {safeNode}` | Optional |  |
| GET `connections/[id]/nodes/[node]/network` | Phase 1 | node.network on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/network` |  |  |  |
| POST `connections/[id]/nodes/[node]/network` | Phase 1 | node.network on the node; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/network` |  |  | Sends bond_primary and bond-xmit-hash-policy while the PUT on one interface sends bond-primary and bond_xmit_hash_policy; check which names Proxmox accepts. |
| PUT `connections/[id]/nodes/[node]/network` | Phase 1 | node.network on the node; provider and MSP tenants only | Reads Connection | `PUT /nodes/{node}/network` |  |  | Applies the pending network configuration. |
| DELETE `connections/[id]/nodes/[node]/network` | Phase 1 | node.network on the node; provider and MSP tenants only | Reads Connection | `DELETE /nodes/{node}/network` |  |  | Discards the pending network configuration. |
| GET `connections/[id]/nodes/[node]/network/[iface]` | Phase 1 | node.network on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/network/{iface}` |  |  |  |
| PUT `connections/[id]/nodes/[node]/network/[iface]` | Phase 1 | node.network on the node; provider and MSP tenants only | Reads Connection | `PUT /nodes/{node}/network/{iface}` |  |  |  |
| DELETE `connections/[id]/nodes/[node]/network/[iface]` | Phase 1 | node.network on the node; provider and MSP tenants only | Reads Connection | `DELETE /nodes/{node}/network/{iface}` |  |  |  |
| GET `connections/[id]/nodes/[node]/notes` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/config` |  |  |  |
| PUT `connections/[id]/nodes/[node]/notes` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `PUT /nodes/{node}/config` |  |  |  |
| GET `connections/[id]/nodes/[node]/replication` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes`<br>`GET /nodes/{node}/lxc`<br>`GET /nodes/{node}/qemu`<br>`GET /nodes/{node}/replication` |  |  |  |
| POST `connections/[id]/nodes/[node]/replication` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `GET /cluster/replication`<br>`POST /cluster/replication` |  |  |  |
| PUT `connections/[id]/nodes/[node]/replication` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `PUT /cluster/replication/{jobId}` |  |  |  |
| DELETE `connections/[id]/nodes/[node]/replication` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `DELETE /cluster/replication/{jobId}` |  |  |  |
| GET `connections/[id]/nodes/[node]/replication/[jobId]` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/replication/{jobId}/log?limit={limit}` |  |  |  |
| POST `connections/[id]/nodes/[node]/replication/[jobId]` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/replication/{jobId}/schedule_now` |  |  | Same action as the schedule_now route. |
| DELETE `connections/[id]/nodes/[node]/replication/[jobId]` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `DELETE /cluster/replication/{jobId}` |  |  |  |
| POST `connections/[id]/nodes/[node]/replication/[jobId]/schedule_now` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/replication/{jobId}/schedule_now` |  |  |  |
| GET `connections/[id]/nodes/[node]/report` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/report` |  |  |  |
| POST `connections/[id]/nodes/[node]/restore` | Phase 1 | vm.backup and backup.restore on the node; vm.delete on the existing guest when force overwrites it; vDC tenants only on their own nodes, storages and PBS namespaces | Reads Connection, storage_policies, tenant_network_members, tenant_networks, vdc_gpu_quotas, vdc_nodes, vdc_quotas, vdc_storage_policies, vdc_subnets, vdc_vnets, vdcs<br>Writes vdc_ipam_allocations | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`POST /nodes/{node}/lxc`<br>`GET /nodes/{node}/lxc/{numericVmid}/config`<br>`PUT /nodes/{node}/lxc/{numericVmid}/config`<br>and 15 more |  | Optional<br>`GET /gpu/metrics/latest` | Follow-up work runs after the response (tags, NIC firewall, disk limits, IPAM). The orchestrator only supplies vGPU type names for vDC GPU quotas. |
| GET `connections/[id]/nodes/[node]/san-luns` | Phase 1 | connection.manage on the connection; refused to vDC tenants | Reads Connection | `GET /nodes/{node}/san/luns`<br>`GET /storage/{storage}` |  |  |  |
| GET `connections/[id]/nodes/[node]/sensors` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes/{nodeName}/network` | `node.sensors: grep -H . /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp*_label /sys/class/hwmon/hwmon*/temp*_input 2>/dev/null \|\| true` | Optional | Cached 60 s in memory; an SSH failure still answers 200 with available false. |
| GET `connections/[id]/nodes/[node]/status` | Phase 1 | node.view on the node; vDC tenants only on their own nodes, with a reduced answer | Reads Connection | `GET /nodes/{node}/status` |  |  |  |
| POST `connections/[id]/nodes/[node]/status` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/status` |  |  | Reboot or shutdown through the Proxmox API. |
| POST `connections/[id]/nodes/[node]/storage-scan` | Phase 1 | connection.manage on the connection; refused to vDC tenants | Reads Connection | `GET /nodes/{node}/scan/cifs?server={server}&username={username}&password={password}&domain={domain}`<br>`GET /nodes/{node}/scan/iscsi?portal={portal}`<br>`GET /nodes/{node}/scan/lvm`<br>`GET /nodes/{node}/scan/nfs?server={server}` |  |  | In-memory lock allows one scan per node; it is kept for a while after a timeout. |
| GET `connections/[id]/nodes/[node]/storage/[storage]/content` | Phase 1 | storage.content on the storage, or through a guest scope; vDC tenants only on their own storages and nodes; ISO and import files filtered by owner | Reads Connection, tenants | `GET /nodes/{node}/storage/{storage}/content`<br>`GET /nodes/{node}/storage/{storage}/content?content={content}` |  |  |  |
| DELETE `connections/[id]/nodes/[node]/storage/[storage]/content/[volid]` | Phase 1 | storage.delete on the storage; vDC tenants only on writable non-shared storages, or their own files on an ISO library | Reads Connection, tenants | `DELETE /nodes/{node}/storage/{storage}/content/{decodedVolid}?delay={DELETE_TASK_WAIT_S}`<br>`GET /storage/{storage}` |  |  | Waits up to 20 s for the Proxmox task and returns pending with the task id after that. |
| POST `connections/[id]/nodes/[node]/storage/[storage]/download-url` | Phase 1 | storage.upload on the storage; vDC tenants refused; API tokens limited to http(s) URLs | Reads Connection | `GET /access/permissions?path=/`<br>`GET /access/permissions?path=/nodes/{node}`<br>`GET /access/permissions?path=/storage/{storage}`<br>`POST /nodes/{node}/storage/{storage}/download-url` |  |  | The vDC storage guard after the refusal never applies, because vDC tenants are already refused. |
| POST `connections/[id]/nodes/[node]/storage/[storage]/oci-pull` | Phase 1 | storage.upload on the storage; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/storage/{storage}/oci-registry-pull` |  |  |  |
| GET `connections/[id]/nodes/[node]/storage/[storage]/oci-tags` | Phase 1 | storage.upload on the storage; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/query-oci-repo-tags?reference={repository}` |  |  |  |
| POST `connections/[id]/nodes/[node]/storage/[storage]/upload` | Phase 1 | storage.upload on the storage; vDC tenants only on writable non-shared storages, or their own files on an ISO library | Reads Connection, tenants | `POST /nodes/{node}/storage/{storage}/upload`<br>`GET /storage/{storage}` |  |  | Chunked streaming: each chunk is piped into one open request to Proxmox kept in process memory, so all chunks must reach the same process. Bypasses pveFetch and its failover. |
| DELETE `connections/[id]/nodes/[node]/storage/[storage]/upload` | Phase 1 | storage.upload on the storage |  |  |  |  | Cancels an in-memory upload by its id; it does not check that the caller started it. |
| GET `connections/[id]/nodes/[node]/storages` | Phase 1 | connection.view on the node; with content=iso, vm.view on the node or through a guest scope also works; targetVdcId needs admin.settings in the provider tenant; vDC tenants see their own storages; backup storages filtered by vm.backup grants | Reads Connection, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /nodes/{node}/storage`<br>`GET /storage` |  |  |  |
| GET `connections/[id]/nodes/[node]/subscription` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/subscription` |  |  |  |
| POST `connections/[id]/nodes/[node]/subscription` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/subscription`<br>`POST /nodes/{node}/subscription` |  |  |  |
| PUT `connections/[id]/nodes/[node]/subscription` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/subscription`<br>`PUT /nodes/{node}/subscription` |  |  |  |
| DELETE `connections/[id]/nodes/[node]/subscription` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection | `DELETE /nodes/{node}/subscription`<br>`GET /nodes/{node}/subscription` |  |  |  |
| GET `connections/[id]/nodes/[node]/syslog` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/syslog?limit={limit}&start={start}&since={since}&until={until}&service={service}` |  |  |  |
| GET `connections/[id]/nodes/[node]/system` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/certificates/info`<br>`GET /nodes/{node}/config`<br>`GET /nodes/{node}/dns`<br>`GET /nodes/{node}/hosts`<br>`GET /nodes/{node}/network`<br>`GET /nodes/{node}/time`<br>`GET /nodes/{node}/time/timezones` |  |  |  |
| PUT `connections/[id]/nodes/[node]/system` | Phase 1 | node.manage on the connection; provider and MSP tenants only | Reads Connection | `PUT /nodes/{node}/config`<br>`PUT /nodes/{node}/dns`<br>`PUT /nodes/{node}/hosts`<br>`PUT /nodes/{node}/time` |  |  | Section hosts is sent as PUT, but the Proxmox API documents POST for /nodes/{node}/hosts, so it probably fails today. |
| POST `connections/[id]/nodes/[node]/terminal` | Phase 1 | node.console on the connection, browser session only; provider and MSP tenants only | Reads Connection | `POST /nodes/{node}/termproxy` |  |  | Stores a single-use 30 s session in process memory that ws-proxy.js consumes. |
| GET `connections/[id]/nodes/[node]/updates` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/apt/update`<br>`GET /nodes/{node}/version` |  |  |  |
| GET `connections/[id]/nodes/[node]/upgrade` | Phase 1 | node.view on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes/{nodeName}/network` | `node.upgrade-status: S=$(cat /var/log/proxcenter-upgrade.status 2>/dev/null \|\| echo UNKNOWN); if [ "$S" = REBOOTING ] && [ $(( $(date +%s) - $(stat...` | Optional |  |
| POST `connections/[id]/nodes/[node]/upgrade` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes/{nodeName}/network` | `node.upgrade: echo RUNNING \| sudo tee /var/log/proxcenter-upgrade.status; sudo rm -f /var/log/proxcenter-upgrade.log; nohup bash -c '(sudo apt-get ...`<br>`connection.test: hostname -s` | Optional | Starts a detached dist-upgrade; progress is read from status and log files on the node by the GET. |
| POST `connections/[id]/nodes/[node]/upgrade/reboot` | Phase 1 | node.manage on the node; provider and MSP tenants only | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes/{nodeName}/network` | `node.reboot: nohup bash -c 'sleep 1 && sudo reboot' > /dev/null 2>&1 &`<br>`connection.test: hostname -s` | Optional |  |
| POST `connections/[id]/nodes/[node]/vzdump` | Phase 1 | vm.backup on the node and on the storage; vDC tenants only for guests in their own vDC, on their own storages and within the backup quota | Reads Connection, storage_policies, vdc_nodes, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdc_quotas, vdc_storage_policies, vdcs | `GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/vzdump`<br>`GET /pools/{poolName}`<br>`Backup Server: GET /admin/datastore/{datastore}/snapshots`<br>`Backup Server: GET /admin/datastore/{datastore}/snapshots?ns={namespace}` |  |  |  |
| POST `connections/[id]/nodes/trends` | Phase 1 | node.view on the connection; provider and MSP tenants only | Reads Connection | `GET /nodes/{node}/rrddata?timeframe={timeframe}&cf=AVERAGE` |  |  | The demo-mode branch can go. |

## Connections: guests

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| POST `connections/[id]/guests/[type]/[node]` | Phase 1 | vm.create on the connection, or vm.create through a guest scope with visible guests (pool then forced into that scope); outside the provider tenant also vm.config.nic.mac / vm.config.nic.vlan when set; vDC tenants limited to their nodes, storages, networks and quotas | Reads Connection, storage_policies, tenant_network_members, tenant_networks, tenants, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_subnets, vdc_vlan_pools, vdc_vnets and 1 more<br>Writes vdc_ipam_allocations | `GET /cluster/mapping/pci`<br>`GET /cluster/options`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/capabilities/qemu/cpu`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>and 9 more |  |  | Refuses restores, which must use the restore route. Sends JSON to Proxmox, unlike most writes here. |
| DELETE `connections/[id]/guests/[type]/[node]/[vmid]` | Phase 1 | vm.delete on the VM; vm.view on the new node if the guest moved; vDC tenants only on guests in their own vDC | Reads Connection<br>Writes vdc_ipam_allocations | `GET /cluster/resources?type=vm`<br>`DELETE /nodes/{node}/{type}/{vmid}`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot/{name}/config`<br>`GET /nodes/{node}/{type}/{vmid}/status/current`<br>`DELETE /nodes/{node}/{type}/{vmid}?purge=1&destroy-unreferenced-disks=1`<br>`GET /nodes/{n}/storage/{storage}/content?vmid={vmid}`<br>and 1 more |  |  | With destroy-unreferenced-disks it may query every other PVE connection, whatever the tenant, to avoid deleting a disk another cluster uses. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/[action]` | Phase 1 | vm.start / vm.stop (stop, shutdown) / vm.restart (reboot, reset) / vm.suspend (suspend, resume) on the VM, by action; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/{type}/{vmid}/status/{action}` |  |  |  |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/clone` | Phase 1 | vm.clone on the VM; vDC tenants only on guests in their own vDC; ha=true also needs node.manage on the connection and the provider tenant | Reads Connection, storage_policies, tenant_network_members, tenant_networks, vdc_gpu_quotas, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_subnets, vdc_vlan_pools, vdc_vnets and 1 more<br>Writes vdc_ipam_allocations | `POST /cluster/ha/resources`<br>`GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{cloneNode}/qemu/{newVmid}/config`<br>`PUT /nodes/{cloneNode}/qemu/{newVmid}/config`<br>`GET /nodes/{cloneNode}/{type}/{newVmid}/config`<br>`PUT /nodes/{cloneNode}/{type}/{newVmid}/config`<br>and 12 more |  | Optional<br>`GET /gpu/metrics/latest` | After the response it keeps running in the background (wait for the clone task, IPAM addresses, disk limits, HA). The orchestrator only supplies vGPU type names for vDC GPU quotas; without them a vGPU clone in a vDC can be refused. |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/config` | Phase 1 | vm.view on the VM; vDC tenants only on guests in their own vDC; secure notes are stripped without vm.notes.secure (browser session only) | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{resolvedNode}/{type}/{vmid}/config`<br>`GET /nodes/{resolvedNode}/{type}/{vmid}/config?current=1` |  |  | Follows a guest that moved node and checks vm.view again there. |
| PUT `connections/[id]/guests/[type]/[node]/[vmid]/config` | Phase 1 | vm.view on the VM, plus rights by changed key: vm.config, vm.config.hardware, vm.config.media, vm.config.boot, vm.config.nic, vm.config.nic.link; outside the provider tenant also vm.config.nic.mac / vm.config.nic.vlan; vm.notes.secure for the secure block; tag changes follow the datacenter tag policy unless connection.manage; vDC tenants only on guests in their own vDC | Reads Connection, secure_notes_keys, storage_policies, tenant_network_members, tenant_networks, tenants, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_subnets, vdc_vlan_pools and 2 more<br>Writes vdc_ipam_allocations | `GET /cluster/mapping/pci`<br>`GET /cluster/options`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/capabilities/qemu/cpu`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending`<br>and 11 more |  |  | Waits up to 45 s for the Proxmox task, then answers 202 with the task id. Undoes the IPAM change if the write fails. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/console` | Phase 1 | vm.console on the VM, browser session only; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/{type}/{vmid}/vncproxy` |  |  | Stores a single-use 30 s session in process memory that ws-proxy.js consumes, so the HTTP route and the WebSocket must share that store. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/disk/move` | Phase 1 | vm.config.hardware on the VM; vDC tenants only on guests in their own vDC | Reads Connection, storage_policies, vdc_nodes, vdc_quotas, vdc_storage_policies, vdcs | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`POST /nodes/{node}/lxc/{vmid}/move_volume`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`PUT /nodes/{node}/qemu/{vmid}/config`<br>`POST /nodes/{node}/qemu/{vmid}/move_disk`<br>`GET /nodes/{node}/qemu/{vmid}/status/current`<br>`GET /nodes/{node}/storage/{storage}/content`<br>and 4 more |  |  | For a vDC storage policy, waits for the move in the background and then writes the disk limits. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/disk/resize` | Phase 1 | vm.config.hardware on the VM; vDC tenants only on guests in their own vDC | Reads Connection, storage_policies, vdc_nodes, vdc_quotas, vdc_storage_policies, vdcs | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`PUT /nodes/{node}/lxc/{vmid}/resize`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`PUT /nodes/{node}/qemu/{vmid}/resize`<br>`GET /nodes/{node}/storage/{storage}/content`<br>`GET /nodes/{node}/storage/{storage}/content/{volid}`<br>`GET /nodes/{node}/{kind}/{vmid}/config`<br>and 1 more |  |  |  |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/disk/snapshot-refs` | Phase 1 | vm.config.hardware on the VM; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`GET /nodes/{node}/lxc/{vmid}/snapshot`<br>`GET /nodes/{node}/lxc/{vmid}/snapshot/{name}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/snapshot`<br>`GET /nodes/{node}/qemu/{vmid}/snapshot/{name}/config` |  |  |  |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/green` | Phase 1 | vm.view on the VM; vDC tenants only on guests in their own vDC | Reads Connection, connection_green_config, node_green_config, settings<br>Writes datacenters | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/rrddata?timeframe=month&cf=AVERAGE`<br>`GET /nodes/{node}/qemu/{vmid}/rrddata?timeframe=month&cf=AVERAGE` |  |  | Reading the green settings can create the default datacenter row. The demo-mode branch can go. |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/guest` | Phase 1 | vm.view on the VM; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/interfaces`<br>`GET /nodes/{node}/qemu/{vmid}/agent/get-fsinfo`<br>`GET /nodes/{node}/qemu/{vmid}/agent/get-osinfo`<br>`GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/status/current` |  |  |  |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/migrate` | Phase 1 | vm.migrate on the VM; provider, or the MSP tenant that owns the connection | Reads Connection | `GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/lxc/{vmid}/migrate`<br>`POST /nodes/{node}/qemu/{vmid}/migrate`<br>`GET /nodes/{node}/qemu/{vmid}/status/current`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot`<br>and 3 more |  |  | The snapshot and storage checks are best effort: if one throws, the migration still starts. |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/migrate/pending-check` | Phase 1 | vm.migrate on the VM; provider, or the MSP tenant that owns the connection | Reads Connection | `GET /nodes/{safeNode}/lxc/{safeVmid}/pending`<br>`GET /nodes/{safeNode}/qemu/{safeVmid}/pending` |  |  |  |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/migrate/snapshot-check` | Phase 1 | vm.migrate on the VM; provider, or the MSP tenant that owns the connection | Reads Connection | `GET /cluster/replication`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot/{name}/config`<br>`GET /storage` |  |  |  |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/migrate/storage-check` | Phase 1 | vm.migrate on the VM; provider, or the MSP tenant that owns the connection | Reads Connection | `GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/status/current`<br>`GET /storage` |  |  |  |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/move-vdc` | Phase 1 | vm.move_vdc on the VM; other tenants only for a VM in one of their own vDCs, the provider for any vDC | Reads Connection, settings, storage_policies, tenant_network_members, vdc_moves, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_vlan_pools, vdc_vnets, vdcs | `GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/snapshot`<br>`GET /nodes/{node}/qemu/{vmid}/status/current`<br>`GET /nodes/{node}/storage/{storage}/content`<br>`GET /pools/{poolName}` |  | Optional<br>`GET /replication/jobs` | The orchestrator only adds a Site Recovery job blocker; when it is down the blocker is silently absent. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/move-vdc` | Phase 1 | vm.move_vdc on the VM; other tenants only for a VM in one of their own vDCs, the provider for any vDC; a tenant also needs self-service moves enabled | Reads Connection, ManagedHost, settings, storage_policies, tenant_network_members, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_vlan_pools, vdc_vnets, vdcs<br>Writes ssh_host_keys, vdc_ipam_allocations, vdc_moves | `GET /cluster/config/nodes`<br>`GET /cluster/ha/groups`<br>`GET /cluster/ha/resources`<br>`POST /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>and 32 more | `guest.unlock: sudo qm unlock {vmid}` | Optional<br>`GET /replication/jobs` | Long-running: returns 202 and a background follower tracks the copy, links the pool, moves addresses and deletes the source. Progress is in vdc_moves and a reconciler resumes it. The orchestrator adds the Site Recovery blocker and runs SSH first.<br>Also calls: TLS connection to the target node API port, to read its certificate fingerprint. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/remote-migrate` | Phase 1 | vm.migrate on the VM and on the target connection; provider, or the MSP tenant that owns both connections; vm.delete on the VM when the source is deleted | Reads Connection, ManagedHost, storage_policies, tenant_network_members, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_vlan_pools, vdc_vnets, vdcs<br>Writes ssh_host_keys, vdc_ipam_allocations, vdc_moves | `GET /access/acl`<br>`PUT /access/acl`<br>`GET /cluster/backup`<br>`DELETE /cluster/backup/{id}`<br>`PUT /cluster/backup/{id}`<br>`GET /cluster/config/nodes`<br>`GET /cluster/ha/groups`<br>`POST /cluster/ha/resources`<br>and 44 more | `guest.unlock: sudo pct unlock {vmid}`<br>`guest.unlock: sudo qm unlock {vmid}` | Optional | Returns the task id, then an in-process watcher unlocks and deletes the source or restores HA and replication. Outside a vDC move the watcher is not persisted, so a restart loses the cleanup.<br>Also calls: TLS connection to the target node API port, to read its certificate fingerprint. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/remote-migrate/check` | Phase 1 | vm.migrate on the VM and on the target connection; provider, or the MSP tenant that owns both connections; vm.delete only turns into an issue when deleteSource is set | Reads Connection, storage_policies, tenant_network_members, vdc_nodes, vdc_quotas, vdc_shared_bridges, vdc_storage_policies, vdc_vlan_pools, vdc_vnets, vdcs | `GET /access/permissions?path=%2F`<br>`GET /cluster/ha/resources`<br>`GET /cluster/ha/rules`<br>`GET /cluster/options`<br>`GET /cluster/replication`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/apt/versions`<br>and 11 more |  | Optional<br>`GET /replication/jobs` | The orchestrator only adds a Site Recovery warning. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/remote-migrate/handover` | Phase 1 | vm.migrate on the VM and on the target connection; provider, or the MSP tenant that owns both connections | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`POST /nodes/{node}/storage/{storage}/content`<br>`DELETE /nodes/{node}/storage/{storage}/content/{probeVolid}`<br>`GET /nodes/{node}/{type}/{vmid}/status/current`<br>and 6 more | `migration.common: cat '/etc/pve/nodes/{node}/{qemu-server\|lxc}/{vmid}.conf'`<br>`migration.common: cat '/var/lib/proxcenter/handover/{vmid}-{stamp}.conf'`<br>`migration.common: mkdir -p '/var/lib/proxcenter/handover' && chmod 700 '/var/lib/proxcenter/handover' && mv '/etc/pve/nodes/{node}/{qemu-server\|lxc...`<br>`migration.common: if [ -e '/etc/pve/firewall/{vmid}.fw' ]; then echo PXC_FW_PRESENT; cat '/etc/pve/firewall/{vmid}.fw'; else echo PXC_FW_ABSENT; fi`<br>`migration.common: mv '/var/lib/proxcenter/handover/{vmid}-{stamp}.conf' '/etc/pve/nodes/{node}/{qemu-server\|lxc}/{vmid}.conf' [&& mv '/var/lib/prox...`<br>and 3 more | Optional | Moves the guest configuration file between clusters over SSH, with rollback. Writes that use stdin always go over direct ssh2. |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/remote-migrate/prepare` | Phase 1 | vm.migrate on the VM; provider, or the MSP tenant that owns the connection | Reads Connection | `GET /cluster/ha/resources/{sid}`<br>`GET /cluster/replication`<br>`GET /nodes/{safeNode}/qemu/{safeVmid}/snapshot` |  | Optional<br>`GET /replication/jobs` | The orchestrator only adds the Site Recovery job list. LXC always gets an empty answer. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/remote-migrate/prepare` | Phase 1 | vm.migrate on the VM; vm.snapshot on the VM to delete snapshots; node.manage on the connection to remove HA or replication; vm.migrate on the target connection when given; provider, or the MSP tenant that owns the connections | Reads Connection | `DELETE /cluster/ha/resources/{sid}`<br>`GET /cluster/ha/resources/{sid}`<br>`GET /cluster/replication`<br>`DELETE /cluster/replication/{id}`<br>`GET /nodes/{node}/apt/versions`<br>`GET /nodes/{node}/tasks/{upid}/status`<br>`DELETE /nodes/{node}/{type}/{vmid}/snapshot/{name}`<br>`GET /nodes/{safeNode}/qemu/{safeVmid}/snapshot` |  |  | Deletes HA, replication and snapshots, and returns what it captured so the client can send it back to remote-migrate for restore. QEMU only. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/remote-migrate/shared-storage` | Phase 1 | vm.migrate on the VM and on the target connection; provider, or the MSP tenant that owns both connections | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`POST /nodes/{node}/storage/{storage}/content`<br>`DELETE /nodes/{node}/storage/{storage}/content/{probeVolid}`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{targetNode}/storage`<br>`GET /nodes/{targetNode}/storage/{storage}/content?vmid={vmid}`<br>`GET /storage` | `migration.common: cat '/etc/pve/nodes/{node}/{qemu-server\|lxc}/{vmid}.conf'` | Optional | Not read-only: it allocates a 4 MB probe volume on each source storage and deletes it, without an audit row. |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/screenshot` | Phase 1 | vm.console on the VM; vDC tenants only on guests in their own vDC | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/qemu/{vmid}/config` | `guest.screenshot: trap 'sudo rm -f /tmp/pxc-screen-{safeVmid}.ppm' EXIT; sudo pvesh create /nodes/localhost/qemu/{safeVmid}/monitor --command 'scre...` | Optional | Returns a JPEG on success and JSON with a reason otherwise. 5 s cache in memory. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/spice` | Phase 1 | vm.console on the VM, browser session only; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/qemu/{vmid}/spiceproxy` |  |  | Stores the SPICE session in process memory for ws-proxy.js. QEMU only. |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/status` | Phase 1 | vm.view on the VM; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{type}/{vmid}/status/current`<br>`GET /nodes/{resolvedNode}/{type}/{vmid}/status/current` |  |  | Follows a guest that moved node and checks vm.view again there. |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/template` | Phase 1 | vm.config.hardware on the VM; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/{type}/{vmid}/template` |  |  |  |
| GET `connections/[id]/guests/[type]/[node]/[vmid]/unlock` | Phase 1 | vm.view on the VM; vDC tenants only on guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{type}/{vmid}/config` |  |  |  |
| POST `connections/[id]/guests/[type]/[node]/[vmid]/unlock` | Phase 1 | vm.config.hardware on the VM; vDC tenants only on guests in their own vDC | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/{type}/{vmid}/config` | `guest.unlock: sudo pct unlock {safeVmid}`<br>`guest.unlock: sudo qm unlock {safeVmid}` | Optional |  |
| GET `connections/[id]/guests/cluster` | Drop | vm.view on the connection; provider and MSP tenants only |  | `GET /cluster/resources`<br>`GET /cluster/status` |  |  | It ignores the connection it is given, and nothing in the interface calls it. |
| POST `connections/[id]/guests/trends` | Phase 1 | vm.view on the connection; vDC tenants see only guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{type}/{vmid}/rrddata?timeframe=day&cf=AVERAGE`<br>`GET /nodes/{node}/{type}/{vmid}/rrddata?timeframe={timeframe}&cf=AVERAGE`<br>`GET /nodes/{node}/{type}/{vmid}/status/current` |  |  |  |

## Inventory, dashboard and tasks

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| POST `ai/actions/execute` | Phase 1 | connection.view, browser session only, not for vDC (IaaS) tenants; then the permission of the action on its target: vm.start, vm.stop (shutdown), vm.restart (reboot), vm.snapshot, vm.migrate, backup.job.edit, node.manage (maintenance), or vm.migrate globally to apply a DRS recommendation | Reads Connection, ManagedHost, audit_logs, settings, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes ssh_host_keys, vdc_nodes | `GET /cluster/backup`<br>`GET /cluster/backup/{jobId}`<br>`PUT /cluster/backup/{jobId}`<br>`GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>and 36 more | `node.ha-maintenance: sudo ha-manager crm-command node-maintenance disable {safeNode}`<br>`node.ha-maintenance: sudo ha-manager crm-command node-maintenance enable {safeNode}` | Optional<br>`GET /drs/migrations/active`<br>`GET /drs/recommendations`<br>`POST /drs/recommendations/{id}/execute`<br>`GET /drs/recommendations?validate=true`<br>`GET /drs/settings` | Runs other route handlers in process and needs an HMAC-signed action card; audit_logs is the store for replay and rate limits, and only the DRS action needs the orchestrator.<br>License gate: ai_actions, ai_insights. |
| POST `ai/chat` | Phase 1 | connection.view, not for vDC (IaaS) tenants; each AI tool also applies its own permission and shows only the inventory the caller may see | Reads Connection, frontend_alerts, health_score_history, migration_jobs, settings, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes vdc_nodes | `GET /cluster/backup`<br>`GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/ha/status/current`<br>`GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>and 44 more |  | Optional<br>`GET /changes?{params}`<br>`GET /cve/{id}`<br>`GET /drs/migrations/active`<br>`GET /drs/recommendations`<br>`GET /drs/recommendations?validate=true`<br>and 5 more | Without the orchestrator the DRS, CVE, change journal, task history, replication and GPU load tools have no data.<br>License gate: ai_actions, ai_insights, ceph_replication, cve_scanner, drs, gpu_management.<br>Also calls: AI provider. |
| POST `ai/chat/stream` | Phase 1 | connection.view, not for vDC (IaaS) tenants; each AI tool also applies its own permission and shows only the inventory the caller may see | Reads Connection, frontend_alerts, health_score_history, migration_jobs, settings, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes vdc_nodes | `GET /cluster/backup`<br>`GET /cluster/ceph/metadata?scope=versions`<br>`GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/ha/status/current`<br>`GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>and 44 more |  | Optional<br>`GET /changes?{params}`<br>`GET /cve/{id}`<br>`GET /drs/migrations/active`<br>`GET /drs/recommendations`<br>`GET /drs/recommendations?validate=true`<br>and 5 more | Works with Ollama only and answers chunked text/plain with embedded frames. Without the orchestrator the DRS, CVE, change journal, task history, replication and GPU load tools have no data.<br>License gate: ai_actions, ai_insights, ceph_replication, cve_scanner, drs, gpu_management.<br>Also calls: AI provider. |
| POST `ai/models` | Phase 1 | admin.settings, not for vDC (IaaS) tenants | Reads settings |  |  |  | Calls the AI provider; the URL is checked against a guard and a masked key is replaced by the stored one.<br>License gate: ai_insights.<br>Also calls: AI provider. |
| GET `ai/status` | Phase 1 | connection.view | Reads settings |  |  |  | vDC tenants always get "disabled".<br>License gate: ai_actions, ai_insights. |
| POST `ai/test` | Phase 1 | admin.settings, not for vDC (IaaS) tenants | Reads settings |  |  |  | Calls the AI provider; the URL is checked against a guard and a masked key is replaced by the stored one.<br>License gate: ai_insights.<br>Also calls: AI provider. |
| GET `audit` | Phase 1 | admin.audit; own tenant only, host names hidden from vDC tenants | Reads api_tokens, audit_logs, users |  |  |  |  |
| GET `audit/retention` | Phase 1 | admin.audit | Reads security_policies |  |  |  | Always reads the policy of the default tenant. |
| GET `availability/measured` | Phase 3 | browser session, connection.view, not for vDC (IaaS) tenants; result limited to connections in the caller's scope | Reads Connection |  |  | Required<br>`GET /availability/settings` | License gate: sla_monitoring. |
| GET `availability/overview` | Phase 3 | browser session, connection.view, not for vDC (IaaS) tenants; result limited to the caller's scope | Reads Connection |  |  | Required<br>`POST /availability/current`<br>`POST /availability/query`<br>`GET /availability/settings` | License gate: sla_monitoring. |
| GET `availability/settings` | Phase 3 | browser session, admin.settings, provider tenant only | Reads settings |  |  | Required<br>`GET /availability/settings` | License gate: sla_monitoring. |
| PUT `availability/settings` | Phase 3 | browser session, admin.settings, provider tenant only | Reads Connection<br>Writes settings |  |  | Required<br>`GET /availability/settings`<br>`PUT /availability/settings` | License gate: sla_monitoring. |
| GET `broadcasts/active` | Phase 1 | signed-in user, no permission; only messages for the caller's tenant and roles | Reads broadcast_messages, rbac_user_roles, users |  |  |  | Any error returns an empty list. |
| GET `changes` | Phase 3 | connection.view; results limited to the caller's tenant and scope |  |  |  | Required<br>`GET /changes`<br>`GET /changes?{query}` |  |
| DELETE `changes` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`DELETE /changes` |  |
| GET `changes/recent` | Phase 3 | connection.view; results limited to the caller's tenant and scope |  |  |  | Required<br>`GET /changes/recent?limit=100` |  |
| GET `changes/settings` | Phase 3 | connection.view |  |  |  | Required<br>`GET /changes/settings` |  |
| PUT `changes/settings` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`PUT /changes/settings` |  |
| GET `clusters` | Phase 1 | connection.view; results limited to the caller's scope | Reads Connection | `GET /cluster/status`<br>`GET /nodes` |  |  | Standalone hosts are left out. |
| GET `dashboard` | Phase 1 | signed-in user, never refused for a missing permission; results filtered by vm.view and node.view | Reads Connection, alert_rule_owners, alert_silences, kubernetes_clusters, settings, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages and 2 more<br>Writes frontend_alerts | `GET /cluster/ceph/status`<br>`GET /cluster/resources`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{node}/ceph/osd`<br>`GET /nodes/{node}/status`<br>`GET /nodes/{node}/{kind}/{vmid}/config`<br>`GET /pools/{poolName}`<br>and 6 more |  | Optional<br>`GET /alerts`<br>`GET /alerts?{query}` | This GET can write: for unrestricted callers it syncs frontend_alerts in the background. The orchestrator only adds alerts.<br>License gate: kubernetes. |
| GET `dashboard/layout` | Phase 1 | signed-in user, no permission; own layouts only | Reads tenants<br>Writes DashboardLayout |  |  |  | This GET can write: it renames the old "custom" layout to "Default". |
| POST `dashboard/layout` | Phase 1 | signed-in user, no permission; own layouts only | Writes DashboardLayout |  |  |  |  |
| PUT `dashboard/layout` | Phase 1 | signed-in user, no permission; own layouts only | Writes DashboardLayout |  |  |  |  |
| PATCH `dashboard/layout` | Phase 1 | signed-in user, no permission; own layouts only | Writes DashboardLayout |  |  |  |  |
| DELETE `dashboard/layout` | Phase 1 | signed-in user, no permission; own layouts only | Writes DashboardLayout |  |  |  |  |
| GET `dashboard/top-consumers` | Phase 3 | signed-in user, no permission refusal; results filtered by vm.view | Reads Connection |  |  | Required<br>`GET /metrics/{id}/top?metric&agg&from&to&limit&pools` | Answers available:false when the orchestrator is missing. |
| GET `events` | Phase 1 | connection.view; results limited to the caller's scope; seeing who started every task needs admin.audit, others see only their own | Reads Connection, audit_logs, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /cluster/resources?type=vm`<br>`GET /cluster/tasks`<br>`GET /nodes`<br>`GET /nodes/{node}/tasks`<br>`GET /pools/{poolName}`<br>`GET /cluster/log?max={limit, at most 200}` |  |  | vDC tenants never get the cluster log. |
| GET `events/archive` | Phase 1 | connection.view; results limited to the caller's scope; seeing who started every task needs admin.audit, others see only their own | Reads Connection, audit_logs, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/tasks?{params}`<br>`GET /pools/{poolName}` |  | Optional<br>`GET /task-history?connectionIds&since&until&nodes&vmid&limit` | The orchestrator adds stored history to the task lists read from Proxmox. |
| GET `events/archive/settings` | Phase 3 | connection.view |  |  |  | Required<br>`GET /task-history/settings` |  |
| PUT `events/archive/settings` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`PUT /task-history/settings` |  |
| GET `favorites` | Phase 1 | none in the handler; favorites are keyed by the session email | Reads favorites |  |  |  | Only the proxy requires a session: without one the handler falls back to a shared "anonymous" user instead of a 401. |
| POST `favorites` | Phase 1 | none in the handler; favorites are keyed by the session email | Writes favorites |  |  |  | Only the proxy requires a session: without one the handler falls back to a shared "anonymous" user instead of a 401. |
| DELETE `favorites` | Phase 1 | none in the handler; favorites are keyed by the session email | Writes favorites |  |  |  | Only the proxy requires a session: without one the handler falls back to a shared "anonymous" user instead of a 401. |
| GET `gpu` | Phase 1 | vm.view or node.view; results limited to nodes and VMs the caller may see | Reads Connection | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  |  | Has no license check, unlike the other GPU routes. |
| POST `gpu/actions` | Phase 1 | browser session, provider tenant only; vm.config.hardware on the VM, plus node.manage on the node when a PCI mapping has to be created | Reads Connection, vdc_gpu_quotas, vdcs | `GET /cluster/mapping/pci`<br>`POST /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/hardware/pci/{mappingId}/mdev`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`POST /nodes/{node}/qemu/{vmid}/config`<br>and 3 more |  | Optional<br>`GET /gpu/metrics/latest` | The orchestrator is read only to name vGPU types when the VM belongs to a vDC with a GPU quota.<br>License gate: gpu_management. |
| GET `gpu/actions/candidates` | Phase 1 | browser session, provider tenant only; only VMs on which the caller has vm.config.hardware | Reads Connection | `GET /cluster/resources?type=vm` |  |  | License gate: gpu_management. |
| GET `gpu/actions/profiles` | Phase 1 | browser session, provider tenant only; only cards in the GPU report the caller may see | Reads Connection | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/hardware/pci/{at}/mdev`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  |  | License gate: gpu_management. |
| GET `gpu/billing` | Phase 1 | browser session, provider tenant only, reports.view | Reads gpu_usage_hours, settings |  |  |  | License gate: gpu_management. |
| GET `gpu/billing/export` | Phase 1 | browser session, provider tenant only, reports.view | Reads gpu_usage_hours, settings |  |  |  | License gate: gpu_management. |
| GET `gpu/billing/settings` | Phase 1 | browser session, provider tenant only, admin.settings | Reads Connection, gpu_usage_hours, settings | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  |  | License gate: gpu_management. |
| PUT `gpu/billing/settings` | Phase 1 | browser session, provider tenant only, admin.settings | Writes settings |  |  |  | License gate: gpu_management. |
| GET `gpu/metrics/latest` | Phase 3 | browser session, vm.view or node.view, not for vDC (IaaS) tenants; results limited to GPUs the caller may see | Reads Connection | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  | Required<br>`GET /gpu/metrics/latest`<br>`GET /gpu/metrics/settings` | License gate: gpu_management. |
| POST `gpu/metrics/probe` | Phase 3 | browser session, provider tenant only, admin.settings | Reads Connection |  |  | Required<br>`POST /gpu/metrics/probe` | License gate: gpu_management. |
| GET `gpu/metrics/series` | Phase 3 | browser session, vm.view or node.view, not for vDC (IaaS) tenants; results limited to GPUs the caller may see | Reads Connection | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  | Required<br>`GET /gpu/metrics/latest`<br>`POST /gpu/metrics/series` | License gate: gpu_management. |
| GET `gpu/metrics/settings` | Phase 3 | browser session, provider tenant only, admin.settings | Reads Connection | `GET /cluster/mapping/pci`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/hardware/pci`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/pending` |  | Required<br>`GET /gpu/metrics/settings` | License gate: gpu_management. |
| PUT `gpu/metrics/settings` | Phase 3 | browser session, provider tenant only, admin.settings | Reads Connection |  |  | Required<br>`PUT /gpu/metrics/settings` | License gate: gpu_management. |
| GET `guests/[vmid]/backups` | Phase 1 | backup.view (not checked on the VM); vDC tenants only see their own PBS namespaces | Reads Connection | `GET /cluster/resources`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/storage/{storage}/content?content=backup&vmid={vmid}`<br>`GET /storage`<br>`Backup Server: GET /admin/datastore`<br>`Backup Server: GET /admin/datastore/{storeName}/namespace`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots?ns={ns}`<br>and 2 more |  |  | The guest is checked against the vDC only when connectionId is given. |
| GET `guests/[vmid]/features` | Phase 1 | vm.view on the VM; vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/feature?feature={feature}` |  |  |  |
| GET `guests/[vmid]/notes` | Phase 1 | vm.view on the VM; the encrypted part only with vm.notes.secure; vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{type}/{vmid}/config` |  |  |  |
| PUT `guests/[vmid]/notes` | Phase 1 | vm.config on the VM, plus vm.notes.secure to change the encrypted part; vDC tenants only for guests in their own vDC | Reads Connection, secure_notes_keys | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`PUT /nodes/{node}/{type}/{vmid}/config` |  |  |  |
| GET `guests/[vmid]/snapshots` | Phase 1 | vm.view on the VM; vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot` |  |  |  |
| POST `guests/[vmid]/snapshots` | Phase 1 | vm.snapshot on the VM; vDC tenants only for guests in their own vDC | Reads Connection, storage_policies, vdc_nodes, vdc_quotas, vdc_storage_policies, vdcs | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/snapshot`<br>`GET /nodes/{node}/qemu/{vmid}/snapshot`<br>`GET /nodes/{node}/storage/{storage}/content/{volid}`<br>`GET /nodes/{node}/{kind}/{vmid}/config`<br>`POST /nodes/{node}/{type}/{vmid}/snapshot`<br>`GET /pools/{poolName}` |  |  | Checks the vDC snapshot quota first. |
| DELETE `guests/[vmid]/snapshots` | Phase 1 | vm.snapshot on the VM; vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/tasks/{upid}/status`<br>`DELETE /nodes/{node}/{type}/{vmid}/snapshot/{snapname}` |  |  | With wait=1 the request waits for the Proxmox task. |
| POST `guests/[vmid]/snapshots/[snapname]` | Phase 1 | vm.snapshot on the VM; vDC tenants only for guests in their own vDC | Reads Connection, vdc_shared_bridges, vdc_vlan_pools, vdc_vnets, vdcs | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`PUT /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/tasks/{upid}/status`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot/{snapname}/config`<br>`POST /nodes/{node}/{type}/{vmid}/snapshot/{snapname}/rollback` |  |  | Rolls back; for vDC tenants the snapshot networks are checked first, and disk limits are written again in the background once the task ends. |
| PUT `guests/[vmid]/snapshots/[snapname]` | Phase 1 | vm.snapshot on the VM; vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`PUT /nodes/{node}/{type}/{vmid}/snapshot/{snapname}/config` |  |  |  |
| GET `guests/[vmid]/tasks` | Phase 1 | vm.view on the VM; vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/tasks?{queryParams}` |  |  |  |
| GET `hosts` | Phase 1 | node.view; results limited to the caller's scope | Reads Connection | `GET /cluster/resources` |  |  |  |
| PATCH `hosts/[id]` | Phase 1 | admin.settings; the host and its connection must belong to the caller's tenant | Reads Connection<br>Writes ManagedHost |  |  |  |  |
| DELETE `hosts/[id]` | Phase 1 | admin.settings; the host and its connection must belong to the caller's tenant | Reads Connection<br>Writes ManagedHost |  |  |  |  |
| PATCH `hosts/tags` | Phase 1 | admin.settings; the connection must be visible to the tenant | Reads Connection<br>Writes ManagedHost |  |  |  |  |
| GET `inventory` | Phase 1 | vm.view; results limited to the caller's scope and vDC | Reads Connection, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>`GET /cluster/sdn/vnets/{vnet}/subnets?pending=1`<br>and 17 more |  |  | This GET can write: a refresh can start a background vDC node sync that changes vdc_nodes, SDN zones and storage node lists. |
| GET `inventory/events` | Phase 1 | vm.view; events limited to the caller's connections, scope and vDC pools | Reads Connection, settings<br>Writes ManagedHost | `POST /cluster/ha/resources`<br>`GET /cluster/resources`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network` |  |  | Server-sent events; subscribing starts the shared poller, and automatic HA enrolment (POST /cluster/ha/resources) runs only while someone is connected. |
| POST `inventory/poll` | Phase 1 | connection.view | Reads Connection, settings<br>Writes ManagedHost | `POST /cluster/ha/resources`<br>`GET /cluster/resources`<br>`GET /cluster/status`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network` |  |  | Polls every PVE connection of the installation, and does nothing when nobody is subscribed to the event stream. |
| GET `inventory/stream` | Phase 1 | vm.view; results limited to the caller's scope and vDC | Reads Connection, vdcs | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/network`<br>`GET /nodes/{node}/status`<br>and 8 more |  |  | Server-sent events; concurrent readers of a tenant share one fetch. Session only: it judges visibility on the user id, not on API tokens. |
| GET `monitoring/summary` | Drop | connection.view |  |  |  |  | It returns random numbers and invented host names. |
| GET `resources/forecast-insights` | Phase 1 | connection.view; own tenant's connections, not narrowed to the caller's scope | Reads Connection, ManagedHost, settings<br>Writes datacenters, health_score_history, ssh_host_keys | `GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/rrddata?timeframe=month&cf=AVERAGE`<br>`GET /nodes/{node}/rrddata?timeframe=year&cf=AVERAGE`<br>`GET /nodes/{node}/storage/{storage}/rrddata?timeframe=year&cf=AVERAGE` | `node.power: sudo grep -H . /proc/uptime /sys/class/powercap/intel-rapl:*/name /sys/class/powercap/intel-rapl:*/energy_uj /sys/class/powercap/intel...` | Optional | Can write a health_score_history snapshot and a default datacenter row. Node power is read over SSH, so the orchestrator is only a possible transport. The text comes from the AI provider.<br>License gate: ai_insights, green_metrics.<br>Also calls: AI provider. |
| GET `resources/optimization-plan` | Phase 1 | connection.view; own tenant's connections, not narrowed to the caller's scope | Reads Connection, ManagedHost, settings<br>Writes datacenters, health_score_history, ssh_host_keys | `GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/rrddata?timeframe=month&cf=AVERAGE`<br>`GET /nodes/{node}/rrddata?timeframe=year&cf=AVERAGE`<br>`GET /nodes/{node}/storage/{storage}/rrddata?timeframe=year&cf=AVERAGE` | `node.power: sudo grep -H . /proc/uptime /sys/class/powercap/intel-rapl:*/name /sys/class/powercap/intel-rapl:*/energy_uj /sys/class/powercap/intel...` | Optional | Can write a health_score_history snapshot and a default datacenter row. Node power is read over SSH, so the orchestrator is only a possible transport. The text comes from the AI provider.<br>License gate: ai_insights, green_metrics.<br>Also calls: AI provider. |
| GET `resources/overview` | Phase 1 | connection.view; own tenant's connections, not narrowed to the caller's scope | Reads Connection, ManagedHost, settings<br>Writes datacenters, health_score_history, ssh_host_keys | `GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/rrddata?timeframe=month&cf=AVERAGE`<br>`GET /nodes/{node}/rrddata?timeframe=year&cf=AVERAGE`<br>`GET /nodes/{node}/storage/{storage}/rrddata?timeframe=year&cf=AVERAGE` | `node.power: sudo grep -H . /proc/uptime /sys/class/powercap/intel-rapl:*/name /sys/class/powercap/intel-rapl:*/energy_uj /sys/class/powercap/intel...` | Optional | Can write a health_score_history snapshot and a default datacenter row. Node power is read over SSH, so the orchestrator is only a possible transport. |
| GET `resources/report` | Phase 1 | connection.view; own tenant's connections, not narrowed to the caller's scope | Reads Connection, ManagedHost, settings, uploaded_assets<br>Writes datacenters, health_score_history, ssh_host_keys | `GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/rrddata?timeframe=month&cf=AVERAGE`<br>`GET /nodes/{node}/rrddata?timeframe=year&cf=AVERAGE`<br>`GET /nodes/{node}/storage/{storage}/rrddata?timeframe=year&cf=AVERAGE` | `node.power: sudo grep -H . /proc/uptime /sys/class/powercap/intel-rapl:*/name /sys/class/powercap/intel-rapl:*/energy_uj /sys/class/powercap/intel...` | Optional | Can write a health_score_history snapshot and a default datacenter row. Node power is read over SSH, so the orchestrator is only a possible transport. The PDF is made by WeasyPrint.<br>License gate: green_metrics.<br>Also calls: WeasyPrint. |
| GET `secure-notes/key` | Phase 1 | browser session, vm.notes.secure; own tenant's key | Reads secure_notes_keys |  |  |  | admin.settings only sets the canReset flag. |
| POST `secure-notes/key` | Phase 1 | browser session, vm.notes.secure; own tenant's key | Writes secure_notes_keys |  |  |  |  |
| PUT `secure-notes/key` | Phase 1 | browser session, admin.settings; own tenant's key | Writes secure_notes_keys |  |  |  |  |
| DELETE `secure-notes/key` | Phase 1 | browser session, admin.settings; own tenant's key | Writes secure_notes_keys |  |  |  |  |
| GET `sla/maintenance-windows` | Phase 1 | browser session, connection.view, not for vDC (IaaS) tenants; only windows in the caller's scope | Reads Connection, sla_maintenance_windows |  |  |  | Database only, but useful only with the Phase 3 availability data.<br>License gate: sla_monitoring. |
| POST `sla/maintenance-windows` | Phase 1 | browser session, connection.view and alerts.manage, not for vDC (IaaS) tenants; only windows and targets in the caller's scope | Reads Connection, sla_policies<br>Writes sla_maintenance_windows | `GET /cluster/resources?type=vm` |  |  | Database only, but useful only with the Phase 3 availability data.<br>License gate: sla_monitoring. |
| PUT `sla/maintenance-windows/[id]` | Phase 1 | browser session, connection.view and alerts.manage, not for vDC (IaaS) tenants; only windows and targets in the caller's scope | Reads Connection, sla_policies<br>Writes sla_maintenance_windows | `GET /cluster/resources?type=vm` |  |  | Database only, but useful only with the Phase 3 availability data.<br>License gate: sla_monitoring. |
| DELETE `sla/maintenance-windows/[id]` | Phase 1 | browser session, connection.view and alerts.manage, not for vDC (IaaS) tenants; only windows and targets in the caller's scope | Reads Connection<br>Writes sla_maintenance_windows |  |  |  | Database only, but useful only with the Phase 3 availability data.<br>License gate: sla_monitoring. |
| GET `sla/policies` | Phase 3 | browser session, connection.view, not for vDC (IaaS) tenants; summaries limited to the caller's scope | Reads Connection, settings, sla_policies |  |  | Required<br>`POST /availability/query`<br>`GET /availability/settings` | Only the fields=names variant works from the database alone.<br>License gate: sla_monitoring. |
| POST `sla/policies` | Phase 1 | browser session, connection.view and alerts.manage, not for vDC (IaaS) tenants; only guests and pools in the caller's scope | Reads Connection<br>Writes sla_policies | `GET /cluster/resources?type=vm` |  | Optional<br>`GET /availability/settings` | The orchestrator is asked only when the policy adds guests, to check that their connection is measured; without it that write fails.<br>License gate: sla_monitoring. |
| GET `sla/policies/[id]` | Phase 3 | browser session, connection.view, not for vDC (IaaS) tenants; results limited to the caller's scope | Reads Connection, sla_policies | `GET /cluster/resources?type=vm` |  | Required<br>`POST /availability/query` | License gate: sla_monitoring. |
| PUT `sla/policies/[id]` | Phase 1 | browser session, connection.view and alerts.manage, not for vDC (IaaS) tenants; only guests and pools in the caller's scope | Reads Connection<br>Writes sla_policies | `GET /cluster/resources?type=vm` |  | Optional<br>`GET /availability/settings` | The orchestrator is asked only when the policy adds guests, to check that their connection is measured; without it that write fails.<br>License gate: sla_monitoring. |
| DELETE `sla/policies/[id]` | Phase 1 | browser session, connection.view and alerts.manage, not for vDC (IaaS) tenants | Reads Connection<br>Writes sla_maintenance_windows, sla_policies |  |  |  | Any policy of the tenant can be deleted, whatever guests it covers.<br>License gate: sla_monitoring. |
| GET `storage` | Phase 1 | storage.view; tenant connections only, not narrowed to the caller's own scopes; a provider super admin sees every tenant | Reads Connection, tenants, vdcs | `GET /cluster/resources`<br>`GET /storage` |  |  | API tokens never get the all-tenant view. |
| GET `tags` | Phase 1 | connection.view; results limited to the caller's scope | Reads Connection, ManagedHost |  |  |  |  |
| GET `tags/entities` | Phase 1 | connection.view; results limited to the caller's scope | Reads Connection, ManagedHost |  |  |  |  |
| GET `tasks/[connectionId]/[node]/[upid]` | Phase 1 | connection.view on the connection, or for sessions vm.view on the task's guest or node.view on the node; vDC tenants only for tasks of their guests or tasks they started | Reads Connection, ManagedHost, audit_logs<br>Writes ssh_host_keys | `GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/tasks/{decodedUpid}/status`<br>`GET /nodes/{node}/tasks/{upid}/log?start={start}&limit={TASK_LOG_BATCH}`<br>`GET /nodes/{node}/tasks/{upid}/log?start={start}&limit={TASK_LOG_TAIL}`<br>`GET /nodes/{node}/tasks?source=archive&since={starttime}&until={starttime}&limit=50`<br>`GET /nodes/{node}/{guestType}/{vmid}/config` | `guest.unlock: sudo pct unlock {safeVmid}`<br>`guest.unlock: sudo qm unlock {safeVmid}` | Optional<br>`GET /task-history?connectionIds&since&until&nodes&vmid&limit` | This GET can write: when a migration has finished it unlocks the source guest over SSH (tokens need vms:migrate). The orchestrator only supplies old tasks and an SSH path. |
| DELETE `tasks/[connectionId]/[node]/[upid]` | Phase 1 | node.manage on the connection | Reads Connection | `DELETE /nodes/{node}/tasks/{decodedUpid}` |  |  |  |
| GET `tasks/running` | Phase 1 | connection.view; own tenant's connections and vDC guests, not narrowed to the caller's scope | Reads Connection, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /cluster/tasks`<br>`GET /nodes`<br>`GET /nodes/{node}/tasks`<br>`GET /pools/{poolName}` |  |  |  |
| GET `tasks/shared` | Phase 1 | tasks.view; the provider tenant sees every job, other tenants only jobs whose target connection they can reach | Reads migration_jobs, users |  |  |  |  |
| GET `tasks/shared/[id]` | Phase 1 | tasks.view; the provider tenant sees every job, other tenants only jobs whose target connection they can reach | Reads migration_jobs, users |  |  |  |  |
| GET `vms` | Phase 1 | vm.view; results limited to the caller's scope and vDC pools | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`GET /nodes/{node}/lxc/{vmid}/interfaces`<br>`GET /nodes/{node}/qemu/{vmid}/agent/get-osinfo`<br>`GET /nodes/{node}/qemu/{vmid}/agent/info`<br>`GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces`<br>`GET /nodes/{node}/qemu/{vmid}/config` |  |  |  |
| POST `vms/ips` | Phase 1 | vm.view; only guests the caller may see | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/interfaces`<br>`GET /nodes/{node}/qemu/{vmid}/agent/get-osinfo`<br>`GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/snapshot` |  |  | At most 200 guests, with a 20 second budget and unfinished guests returned as pending. |
| POST `vms/networks` | Phase 1 | vm.view; only guests the caller may see | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /cluster/sdn/vnets`<br>`GET /cluster/sdn/zones`<br>`GET /nodes/{node}/network`<br>`GET /nodes/{node}/{type}/{vmid}/config` |  |  |  |

## Alerts, incidents and compliance

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `alert-rules` | Phase 1 | alerts.view; own tenant only | Reads alert_rules |  |  |  |  |
| POST `alert-rules` | Phase 1 | alerts.manage; own tenant only | Writes alert_rules |  |  |  |  |
| GET `alert-rules/[id]` | Phase 1 | alerts.view; own tenant only | Reads alert_rules |  |  |  |  |
| PUT `alert-rules/[id]` | Phase 1 | alerts.manage; own tenant only | Writes alert_rules |  |  |  |  |
| PATCH `alert-rules/[id]` | Phase 1 | alerts.manage; own tenant only | Writes alert_rules |  |  |  |  |
| DELETE `alert-rules/[id]` | Phase 1 | alerts.manage; own tenant only | Writes alert_rules |  |  |  |  |
| GET `alerts` | Phase 1 | alerts.view; callers with a limited scope only see alerts on inventory they can see | Reads Connection, frontend_alerts, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>`GET /cluster/sdn/vnets/{vnet}/subnets?pending=1`<br>and 17 more |  |  | The Proxmox and PBS calls run only for callers with a limited scope, whose read is capped at 5000 alerts. |
| POST `alerts` | Phase 1 | alerts.manage on the whole tenant; callers with a limited scope get 403 | Writes frontend_alerts |  |  |  |  |
| PATCH `alerts` | Phase 1 | alerts.manage; callers with a limited scope can only touch alerts on inventory they can see | Reads Connection, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes frontend_alerts, vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>`GET /cluster/sdn/vnets/{vnet}/subnets?pending=1`<br>and 17 more |  |  | The Proxmox and PBS calls run only for callers with a limited scope, to work out what they can see. |
| DELETE `alerts` | Phase 1 | alerts.manage; callers with a limited scope can only touch alerts on inventory they can see | Reads Connection, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes frontend_alerts, vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>`GET /cluster/sdn/vnets/{vnet}/subnets?pending=1`<br>and 17 more |  |  | The Proxmox and PBS calls run only for callers with a limited scope, to work out what they can see. |
| DELETE `alerts/batch` | Phase 1 | alerts.manage; callers with a limited scope can only touch alerts on inventory they can see | Reads Connection, tenant_network_members, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs<br>Writes frontend_alerts, vdc_nodes | `GET /cluster/ceph/status`<br>`GET /cluster/ha/resources`<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=storage`<br>`GET /cluster/resources?type=vm`<br>`PUT /cluster/sdn`<br>`GET /cluster/sdn/fabrics/all?pending=1`<br>`GET /cluster/sdn/vnets/{vnet}/subnets?pending=1`<br>and 17 more |  |  | The Proxmox and PBS calls run only for callers with a limited scope, to work out what they can see. |
| GET `alerts/silence` | Phase 1 | alerts.view | Reads alert_silences |  |  |  |  |
| POST `alerts/silence` | Phase 1 | alerts.manage; callers with a limited scope can only silence alerts they can see | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs<br>Writes alert_silences | `GET /pools/{poolName}` |  | Optional<br>`GET /alerts`<br>`GET /alerts?{query}` | The orchestrator alert feed is read only for callers with a limited scope.<br>License gate: kubernetes. |
| DELETE `alerts/silence` | Phase 1 | alerts.manage; no scope check | Writes alert_silences |  |  |  | Unlike POST, a caller with a limited scope can lift any silence of the tenant. |
| POST `alerts/sync` | Phase 1 | alerts.manage on the whole tenant; callers with a limited scope get 403 | Writes frontend_alerts |  |  |  | Resolves every open alert that the request does not name, and writes no audit row. |
| GET `compliance/frameworks` | Phase 1 | admin.compliance on the connection, not for vDC (IaaS) tenants | Reads Connection, ManagedHost, compliance_risk_acceptances, settings<br>Writes ssh_host_keys | `GET /access/tfa`<br>`GET /access/users?full=1`<br>`GET /cluster/backup`<br>`GET /cluster/firewall/options`<br>`GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources`<br>`GET /nodes`<br>and 14 more | `compliance.audit: fixed read-only audit script built by buildSSHAuditCommand (lsmod, sysctl -n, findmnt, dpkg -l, sshd -T and similar)` | Optional | Only the SSH part can use the orchestrator, with direct SSH as the fallback.<br>License gate: any Enterprise edition. |
| GET `compliance/frameworks/[frameworkId]/report` | Phase 1 | admin.compliance on the connection, not for vDC (IaaS) tenants | Reads Connection, ManagedHost, compliance_risk_acceptances, settings, uploaded_assets<br>Writes ssh_host_keys | `GET /access/tfa`<br>`GET /access/users?full=1`<br>`GET /cluster/backup`<br>`GET /cluster/firewall/options`<br>`GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources`<br>`GET /nodes`<br>and 14 more | `compliance.audit: fixed read-only audit script built by buildSSHAuditCommand (lsmod, sysctl -n, findmnt, dpkg -l, sshd -T and similar)` | Optional | Only the SSH part can use the orchestrator, with direct SSH as the fallback. The PDF is made by WeasyPrint.<br>License gate: any Enterprise edition.<br>Also calls: WeasyPrint. |
| GET `compliance/hardening/[connectionId]` | Phase 1 | admin.compliance (checked globally, not on the connection), not for vDC (IaaS) tenants; own connection only | Reads Connection, ManagedHost, compliance_profile_checks, compliance_profiles, compliance_risk_acceptances, settings<br>Writes ssh_host_keys | `GET /access/tfa`<br>`GET /access/users?full=1`<br>`GET /cluster/backup`<br>`GET /cluster/firewall/options`<br>`GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources`<br>`GET /nodes`<br>and 14 more | `compliance.audit: fixed read-only audit script built by buildSSHAuditCommand (lsmod, sysctl -n, findmnt, dpkg -l, sshd -T and similar)` | Optional | Has no license check, unlike the frameworks routes. Only the SSH part can use the orchestrator, with direct SSH as the fallback. |
| GET `compliance/hardening/[connectionId]/acceptances` | Phase 1 | admin.compliance on the connection, not for vDC (IaaS) tenants | Reads compliance_risk_acceptances |  |  |  | License gate: any Enterprise edition. |
| POST `compliance/hardening/[connectionId]/acceptances` | Phase 1 | admin.compliance on the connection, not for vDC (IaaS) tenants | Writes compliance_risk_acceptances |  |  |  | License gate: any Enterprise edition. |
| DELETE `compliance/hardening/[connectionId]/acceptances` | Phase 1 | admin.compliance on the connection, not for vDC (IaaS) tenants | Writes compliance_risk_acceptances |  |  |  | License gate: any Enterprise edition. |
| GET `compliance/kubernetes` | Phase 1 | admin.compliance; own tenant's clusters only | Reads kubernetes_clusters |  |  |  | License gate: compliance, kubernetes. |
| GET `compliance/kubernetes/[clusterId]` | Phase 1 | admin.compliance; own tenant's clusters only | Reads k8s_compliance_risk_acceptances, k8s_infra_bricks, k8s_policy_settings, kubernetes_clusters, settings |  |  |  | License gate: compliance, kubernetes.<br>Also calls: Kubernetes API. |
| GET `compliance/kubernetes/[clusterId]/acceptances` | Phase 1 | admin.compliance; own tenant's cluster only | Reads k8s_compliance_risk_acceptances, kubernetes_clusters |  |  |  | License gate: compliance, kubernetes. |
| POST `compliance/kubernetes/[clusterId]/acceptances` | Phase 1 | admin.compliance; own tenant's cluster only | Reads kubernetes_clusters<br>Writes k8s_compliance_risk_acceptances |  |  |  | License gate: compliance, kubernetes. |
| DELETE `compliance/kubernetes/[clusterId]/acceptances` | Phase 1 | admin.compliance; own tenant's cluster only | Reads kubernetes_clusters<br>Writes k8s_compliance_risk_acceptances |  |  |  | License gate: compliance, kubernetes. |
| GET `compliance/kubernetes/[clusterId]/frameworks` | Phase 1 | admin.compliance; own tenant's clusters only | Reads k8s_compliance_risk_acceptances, kubernetes_clusters, settings |  |  |  | License gate: compliance, kubernetes.<br>Also calls: Kubernetes API. |
| GET `compliance/login-lockouts` | Phase 1 | admin.compliance; not limited to the caller's tenant | Reads login_throttles, users |  |  |  | Lists the lockouts of the whole installation. |
| DELETE `compliance/login-lockouts` | Phase 1 | admin.compliance; not limited to the caller's tenant | Writes login_throttles |  |  |  | Can lift the lockout of any user of the installation. |
| GET `compliance/policies` | Phase 1 | admin.compliance | Reads security_policies, settings |  |  |  |  |
| PUT `compliance/policies` | Phase 1 | admin.compliance, browser session only | Reads users<br>Writes security_policies, settings |  |  |  | Requiring 2FA for everyone is refused unless the caller has 2FA enabled. |
| GET `compliance/profiles` | Phase 1 | admin.compliance; own tenant's profiles only | Reads compliance_profiles |  |  |  |  |
| POST `compliance/profiles` | Phase 1 | admin.compliance; own tenant | Writes compliance_profiles |  |  |  | created_by is taken from the request body. |
| GET `compliance/profiles/[profileId]` | Phase 1 | admin.compliance; own tenant's profiles only | Reads compliance_profile_checks, compliance_profiles |  |  |  |  |
| PUT `compliance/profiles/[profileId]` | Phase 1 | admin.compliance; own tenant's profiles only | Writes compliance_profile_checks, compliance_profiles |  |  |  |  |
| DELETE `compliance/profiles/[profileId]` | Phase 1 | admin.compliance; own tenant's profiles only | Writes compliance_profiles |  |  |  |  |
| POST `compliance/profiles/[profileId]/activate` | Phase 1 | admin.compliance; own tenant's profiles only | Writes compliance_profiles |  |  |  | Does not check that the connection_id in the body belongs to the tenant. |
| POST `compliance/report-jobs` | Phase 1 | admin.compliance on the connection, not for vDC (IaaS) tenants; for a Kubernetes report, admin.compliance on the tenant's own cluster | Reads Connection, ManagedHost, compliance_risk_acceptances, k8s_compliance_risk_acceptances, kubernetes_clusters, settings, uploaded_assets<br>Writes ssh_host_keys | `GET /access/tfa`<br>`GET /access/users?full=1`<br>`GET /cluster/backup`<br>`GET /cluster/firewall/options`<br>`GET /cluster/ha/resources`<br>`GET /cluster/replication`<br>`GET /cluster/resources`<br>`GET /nodes`<br>and 14 more | `compliance.audit: fixed read-only audit script built by buildSSHAuditCommand (lsmod, sysctl -n, findmnt, dpkg -l, sshd -T and similar)` | Optional | Answers 202 and builds the PDF in a background job held in process memory. Only the SSH part can use the orchestrator, with direct SSH as the fallback.<br>License gate: any Enterprise edition, compliance, kubernetes.<br>Also calls: Kubernetes API, WeasyPrint. |
| GET `compliance/report-jobs/[jobId]` | Phase 1 | own report job only, plus admin.compliance (on the connection of the job) |  |  |  |  | Jobs are kept in process memory and are lost on restart.<br>License gate: any Enterprise edition. |
| GET `compliance/report-jobs/[jobId]/download` | Phase 1 | own report job only, plus admin.compliance (on the connection of the job) |  |  |  |  | Jobs are kept in process memory and are lost on restart.<br>License gate: any Enterprise edition. |
| GET `cve/[connectionId]` | Phase 3 | node.view on the connection, not for vDC (IaaS) tenants |  |  |  | Required<br>`GET ORCH/api/v1/cve/{connectionId}` |  |
| POST `cve/[connectionId]` | Phase 3 | node.view on the connection, not for vDC (IaaS) tenants |  |  |  | Required<br>`POST ORCH/api/v1/cve/{connectionId}/scan` | Starts a scan with a read permission, and the Node side writes no audit row and checks no license. |
| GET `incidents` | Phase 3 | browser session, provider tenant only, alerts.view; only incidents and alerts the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents?status&from&to&limit&offset` | License gate: incidents, kubernetes. |
| POST `incidents` | Phase 3 | browser session, provider tenant only, alerts.manage, and the caller must be able to see the alert | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /alerts/{alert_id}`<br>`POST /incidents` | License gate: incidents, kubernetes. |
| GET `incidents/[id]` | Phase 3 | browser session, provider tenant only, alerts.view; only incidents and alerts the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}` | License gate: incidents, kubernetes. |
| PATCH `incidents/[id]` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`PATCH /incidents/{id}` | License gate: incidents, kubernetes. |
| DELETE `incidents/[id]` | Phase 3 | browser session, provider tenant only, admin.settings, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`DELETE /incidents/{id}`<br>`GET /incidents/{id}` | License gate: incidents, kubernetes. |
| POST `incidents/[id]/actions` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`POST /incidents/{id}/actions` | License gate: incidents, kubernetes. |
| PATCH `incidents/[id]/actions/[aid]` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`PATCH /incidents/{id}/actions/{aid}` | License gate: incidents, kubernetes. |
| DELETE `incidents/[id]/actions/[aid]` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`DELETE /incidents/{id}/actions/{aid}` | License gate: incidents, kubernetes. |
| POST `incidents/[id]/alerts` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see, as must the alert being added | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /alerts/{alert_id}`<br>`GET /incidents/{id}`<br>`POST /incidents/{id}/alerts` | License gate: incidents, kubernetes. |
| DELETE `incidents/[id]/alerts/[alertId]` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /alerts/{alertId}`<br>`GET /incidents/{id}`<br>`DELETE /incidents/{id}/alerts/{alertId}` | License gate: incidents, kubernetes. |
| GET `incidents/[id]/candidates` | Phase 3 | browser session, provider tenant only, alerts.view; only incidents and alerts the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}/candidates` | License gate: incidents, kubernetes. |
| POST `incidents/[id]/close` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`POST /incidents/{id}/close` | License gate: incidents, kubernetes. |
| POST `incidents/[id]/comments` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`POST /incidents/{id}/comments` | License gate: incidents, kubernetes. |
| PATCH `incidents/[id]/comments/[cid]` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see; the author id is passed on and the orchestrator has to check it | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`PATCH /incidents/{id}/comments/{cid}` | License gate: incidents, kubernetes. |
| DELETE `incidents/[id]/comments/[cid]` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see; admin.settings to delete someone else's comment | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`DELETE /incidents/{id}/comments/{cid}` | License gate: incidents, kubernetes. |
| GET `incidents/[id]/context` | Phase 3 | browser session, provider tenant only, alerts.view; only incidents and alerts the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}/context` | License gate: incidents, kubernetes. |
| GET `incidents/[id]/coverage` | Phase 3 | browser session, provider tenant only, alerts.view; only incidents and alerts the caller can see | Reads alert_rule_owners, kubernetes_clusters, sla_policies |  |  | Required<br>`POST /availability/query`<br>`GET /incidents/{id}` | Works out from sla_policies which alerts count in the SLA report.<br>License gate: incidents, kubernetes. |
| POST `incidents/[id]/reopen` | Phase 3 | browser session, provider tenant only, alerts.manage, and the incident must have an alert the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`GET /incidents/{id}`<br>`POST /incidents/{id}/reopen` | License gate: incidents, kubernetes. |
| GET `incidents/[id]/report` | Phase 3 | browser session, provider tenant only, alerts.view; only incidents and alerts the caller can see | Reads alert_rule_owners, kubernetes_clusters, settings, uploaded_assets |  |  | Required<br>`GET /incidents/{id}` | The PDF is made by WeasyPrint.<br>License gate: incidents, kubernetes.<br>Also calls: WeasyPrint. |
| GET `incidents/by-alerts` | Phase 3 | browser session, provider tenant only, alerts.view; the result is not limited to alerts the caller can see |  |  |  | Required<br>`GET /incidents/by-alerts?ids={ids}` | License gate: incidents. |
| POST `incidents/for-outages` | Phase 3 | browser session, provider tenant only, alerts.view; only incidents and alerts the caller can see | Reads alert_rule_owners, kubernetes_clusters |  |  | Required<br>`POST /incidents/for-outages` | License gate: incidents, kubernetes. |

## Firewall and SSH

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `firewall` | Phase 1 | node.view on the connection, not for vDC (IaaS) tenants | Reads Connection | `GET /cluster/firewall/aliases`<br>`GET /cluster/firewall/groups`<br>`GET /cluster/firewall/groups/{groupName}`<br>`GET /cluster/firewall/ipset`<br>`GET /cluster/firewall/ipset/{name}`<br>`GET /cluster/firewall/options`<br>`GET /cluster/firewall/rules`<br>`GET /cluster/resources?type=vm`<br>and 3 more |  | Optional<br>`GET /firewall/status/{connectionId}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `firewall/aliases/[connectionId]` | Phase 1 | node.view on the connection; vDC tenants get names only | Reads Connection | `GET /cluster/firewall/aliases` |  | Optional<br>`GET /firewall/aliases/{connectionId}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/aliases/[connectionId]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/aliases` |  | Optional<br>`POST /firewall/aliases/{connectionId}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/aliases/[connectionId]/[name]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `PUT /cluster/firewall/aliases/{name}` |  | Optional<br>`PUT /firewall/aliases/{connectionId}/{name}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| DELETE `firewall/aliases/[connectionId]/[name]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `DELETE /cluster/firewall/aliases/{name}` |  | Optional<br>`DELETE /firewall/aliases/{connectionId}/{name}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `firewall/cluster/[connectionId]` | Phase 1 | node.view on the connection, not for vDC (IaaS) tenants | Reads Connection | `GET /cluster/firewall/options`<br>`GET /cluster/firewall/rules` |  | Optional<br>`GET /firewall/cluster/{connectionId}/options`<br>`GET /firewall/cluster/{connectionId}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/cluster/[connectionId]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/rules` |  | Optional<br>`POST /firewall/cluster/{connectionId}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/cluster/[connectionId]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `PUT /cluster/firewall/options` |  | Optional<br>`PUT /firewall/cluster/{connectionId}/options` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/cluster/[connectionId]/rules` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/rules` |  | Optional<br>`POST /firewall/cluster/{connectionId}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/cluster/[connectionId]/rules/[pos]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `PUT /cluster/firewall/rules/{pos}` |  | Optional<br>`PUT /firewall/cluster/{connectionId}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| DELETE `firewall/cluster/[connectionId]/rules/[pos]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `DELETE /cluster/firewall/rules/{pos}` |  | Optional<br>`DELETE /firewall/cluster/{connectionId}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `firewall/coverage/[connectionId]` | Phase 1 | node.view on the connection, not for vDC (IaaS) tenants | Reads Connection | `GET /cluster/resources`<br>`GET /nodes/{node}/{type}/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/firewall/options` |  | Optional<br>`GET /firewall/vms/{connectionId}/{node}/{type}/{vmid}/options` | Computed in the background; the answer carries a computing flag until it is ready. |
| GET `firewall/group-usage/[connectionId]` | Phase 1 | node.view on the connection, not for vDC (IaaS) tenants | Reads Connection | `GET /cluster/resources`<br>`GET /nodes/{node}/{type}/{vmid}/firewall/rules` |  | Optional<br>`GET /firewall/vms/{connectionId}/{node}/{type}/{vmid}/rules`<br>`GET /microseg/{connectionId}/status` | Computed in the background with a computing flag; micro-segmentation status is added when the orchestrator answers. |
| GET `firewall/groups/[connectionId]` | Phase 1 | node.view on the connection; vDC tenants get names only | Reads Connection | `GET /cluster/firewall/groups`<br>`GET /cluster/firewall/groups/{groupName}` |  | Optional<br>`GET /firewall/groups/{connectionId}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/groups/[connectionId]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/groups` |  | Optional<br>`POST /firewall/groups/{connectionId}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| DELETE `firewall/groups/[connectionId]/[groupName]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `DELETE /cluster/firewall/groups/{name}` |  | Optional<br>`DELETE /firewall/groups/{connectionId}/{groupName}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/groups/[connectionId]/[groupName]/rules` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/groups/{groupName}` |  | Optional<br>`POST /firewall/groups/{connectionId}/{groupName}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/groups/[connectionId]/[groupName]/rules/[pos]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `PUT /cluster/firewall/groups/{groupName}/{pos}` |  | Optional<br>`PUT /firewall/groups/{connectionId}/{groupName}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| DELETE `firewall/groups/[connectionId]/[groupName]/rules/[pos]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `DELETE /cluster/firewall/groups/{groupName}/{pos}` |  | Optional<br>`DELETE /firewall/groups/{connectionId}/{groupName}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `firewall/ipsets/[connectionId]` | Phase 1 | node.view on the connection; vDC tenants get names only | Reads Connection | `GET /cluster/firewall/ipset`<br>`GET /cluster/firewall/ipset/{name}` |  | Optional<br>`GET /firewall/ipsets/{connectionId}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/ipsets/[connectionId]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/ipset` |  | Optional<br>`POST /firewall/ipsets/{connectionId}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/ipsets/[connectionId]/[ipsetName]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/ipset` |  |  | Always goes to Proxmox directly; the comment is changed by a POST with rename. |
| DELETE `firewall/ipsets/[connectionId]/[ipsetName]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `DELETE /cluster/firewall/ipset/{name}` |  | Optional<br>`DELETE /firewall/ipsets/{connectionId}/{ipsetName}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/ipsets/[connectionId]/[ipsetName]/entries` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /cluster/firewall/ipset/{ipsetName}` |  | Optional<br>`POST /firewall/ipsets/{connectionId}/{ipsetName}/entries` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| DELETE `firewall/ipsets/[connectionId]/[ipsetName]/entries/[cidr]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `DELETE /cluster/firewall/ipset/{ipsetName}/{cidr}` |  | Optional<br>`DELETE /firewall/ipsets/{connectionId}/{ipsetName}/entries/{cidr}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `firewall/logs/[connectionId]` | Phase 1 | node.view on the connection; vDC tenants can only read the log of a guest in their own vDC | Reads Connection | `GET /cluster/firewall/aliases`<br>`GET /cluster/firewall/groups`<br>`GET /cluster/firewall/groups/{groupName}`<br>`GET /cluster/firewall/ipset`<br>`GET /cluster/firewall/ipset/{name}`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes`<br>`GET /nodes/{node}/firewall/log?{params}`<br>and 2 more |  | Optional<br>`GET /firewall/aliases/{connectionId}`<br>`GET /firewall/groups/{connectionId}`<br>`GET /firewall/ipsets/{connectionId}`<br>`GET /firewall/nodes/{connectionId}/{node}/log?start&limit&withTotal&since&until`<br>`GET /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/log?start&limit&withTotal&since&until`<br>and 1 more | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `firewall/microseg/[connectionId]/[...path]` | Phase 3 | node.view on the connection, and on every linked connection for policy paths; not for vDC (IaaS) tenants |  |  |  | Required<br>`GET /microseg/{connectionId}/clusters`<br>`GET /microseg/{connectionId}/{allowlisted path}` | Pure proxy limited to the paths listed in src/lib/microseg/proxyRoutes.ts, with its own audit rules. |
| POST `firewall/microseg/[connectionId]/[...path]` | Phase 3 | node.manage (node.view for membership and preview) on the connection, and on every linked connection for policy paths; not for vDC (IaaS) tenants |  |  |  | Required<br>`GET /microseg/{connectionId}/clusters`<br>`POST /microseg/{connectionId}/{allowlisted path}` | Pure proxy limited to the paths listed in src/lib/microseg/proxyRoutes.ts, with its own audit rules. |
| PUT `firewall/microseg/[connectionId]/[...path]` | Phase 3 | node.manage on the connection, and on every linked connection for policy paths; not for vDC (IaaS) tenants |  |  |  | Required<br>`GET /microseg/{connectionId}/clusters`<br>`PUT /microseg/{connectionId}/{allowlisted path}` | Pure proxy limited to the paths listed in src/lib/microseg/proxyRoutes.ts, with its own audit rules. |
| DELETE `firewall/microseg/[connectionId]/[...path]` | Phase 3 | node.manage on the connection, and on every linked connection for policy paths; not for vDC (IaaS) tenants |  |  |  | Required<br>`GET /microseg/{connectionId}/clusters`<br>`DELETE /microseg/{connectionId}/{allowlisted path}` | Pure proxy limited to the paths listed in src/lib/microseg/proxyRoutes.ts, with its own audit rules. |
| GET `firewall/nodes/[connectionId]/[node]` | Phase 1 | node.view on the connection, not for vDC (IaaS) tenants | Reads Connection | `GET /nodes/{node}/firewall/options`<br>`GET /nodes/{node}/firewall/rules` |  | Optional<br>`GET /firewall/nodes/{connectionId}/{node}/options`<br>`GET /firewall/nodes/{connectionId}/{node}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/nodes/[connectionId]/[node]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /nodes/{node}/firewall/rules` |  | Optional<br>`POST /firewall/nodes/{connectionId}/{node}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/nodes/[connectionId]/[node]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `PUT /nodes/{node}/firewall/options` |  | Optional<br>`PUT /firewall/nodes/{connectionId}/{node}/options` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/nodes/[connectionId]/[node]/rules` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `POST /nodes/{node}/firewall/rules` |  | Optional<br>`POST /firewall/nodes/{connectionId}/{node}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/nodes/[connectionId]/[node]/rules/[pos]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `PUT /nodes/{node}/firewall/rules/{pos}` |  | Optional<br>`PUT /firewall/nodes/{connectionId}/{node}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| DELETE `firewall/nodes/[connectionId]/[node]/rules/[pos]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `DELETE /nodes/{node}/firewall/rules/{pos}` |  | Optional<br>`DELETE /firewall/nodes/{connectionId}/{node}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/publish/[connectionId]` | Phase 1 | node.manage on the connection, not for vDC (IaaS) tenants | Reads Connection | `GET /cluster/firewall/options`<br>`PUT /cluster/firewall/options`<br>`GET /cluster/firewall/rules`<br>`POST /cluster/firewall/rules`<br>`DELETE /cluster/firewall/rules/{pos}`<br>`PUT /cluster/firewall/rules/{pos}`<br>`GET /nodes/{node}/firewall/options`<br>`PUT /nodes/{node}/firewall/options`<br>and 12 more |  |  | Writes one step at a time with digest checks, a 55 second budget and an in-memory lock per connection. |
| GET `firewall/vms/[connectionId]/[node]/[vmType]/[vmid]` | Phase 1 | node.view on the connection (not a VM permission); vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{vmType}/{vmid}/firewall/options`<br>`GET /nodes/{node}/{vmType}/{vmid}/firewall/rules` |  | Optional<br>`GET /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/options`<br>`GET /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| POST `firewall/vms/[connectionId]/[node]/[vmType]/[vmid]` | Phase 1 | node.manage on the connection (not a VM permission); vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/{vmType}/{vmid}/firewall/rules` |  | Optional<br>`POST /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/rules` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/vms/[connectionId]/[node]/[vmType]/[vmid]` | Phase 1 | node.manage on the connection (not a VM permission); vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`PUT /nodes/{node}/{vmType}/{vmid}/firewall/options` |  | Optional<br>`PUT /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/options` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `firewall/vms/[connectionId]/[node]/[vmType]/[vmid]/log` | Phase 1 | node.view on the connection (not a VM permission); vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{vmType}/{vmid}/firewall/log?{params}`<br>`GET /nodes/{node}/{vmType}/{vmid}/firewall/log?{q}` |  | Optional<br>`GET /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/log?start&limit&withTotal=1`<br>`GET /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/log?{query}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/vms/[connectionId]/[node]/[vmType]/[vmid]/nic-firewall` | Phase 1 | node.manage on the connection (not a VM permission); vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/{vmType}/{vmid}/config`<br>`PUT /nodes/{node}/{vmType}/{vmid}/config` |  | Optional<br>`PUT /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/nic-firewall` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| PUT `firewall/vms/[connectionId]/[node]/[vmType]/[vmid]/rules/[pos]` | Phase 1 | node.manage on the connection (not a VM permission); vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`PUT /nodes/{node}/{vmType}/{vmid}/firewall/rules/{pos}` |  | Optional<br>`PUT /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| DELETE `firewall/vms/[connectionId]/[node]/[vmType]/[vmid]/rules/[pos]` | Phase 1 | node.manage on the connection (not a VM permission); vDC tenants only for guests in their own vDC | Reads Connection | `GET /cluster/resources?type=vm`<br>`DELETE /nodes/{node}/{vmType}/{vmid}/firewall/rules/{pos}` |  | Optional<br>`DELETE /firewall/vms/{connectionId}/{node}/{vmType}/{vmid}/rules/{pos}` | Falls back to Proxmox directly only when the orchestrator is unreachable; any other orchestrator error is returned. |
| GET `ssh/allowlist` | Phase 3 | connection.view |  |  |  | Required<br>`GET /ssh/allowlist` | Only relays the orchestrator's own command allowlist. |
| GET `ssh/host-keys` | Phase 1 | connection.view; hosts of the caller's permitted connections only; a provider user with the permission tenant-wide sees every key | Reads Connection, ManagedHost, ssh_host_keys |  |  |  |  |
| DELETE `ssh/host-keys/[host]` | Phase 1 | connection.manage; hosts of the caller's permitted connections only; a provider user with the permission tenant-wide reaches every key | Reads Connection, ManagedHost<br>Writes ssh_host_keys |  |  |  |  |
| POST `ssh/host-keys/confirm` | Phase 1 | connection.manage, signed-in session only (no API token); hosts of the caller's permitted connections only; a provider user with the permission tenant-wide reaches every key | Reads Connection, ManagedHost<br>Writes ssh_host_keys |  |  |  |  |
| GET `ssh/sudo-rules` | Phase 1 | connection.view | Reads settings |  |  | Optional<br>`GET /ssh/sudo-rules` | The orchestrator adds its own sudo rules; without it only the built-in rules are returned. |

## Backups and templates

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `backups/coverage` | Phase 1 | vm.view; guests filtered by the caller's vm.view scopes and, for vDC tenants, by their pools | Reads Connection, settings | `GET /cluster/backup`<br>`GET /cluster/resources?type=vm`<br>`GET /cluster/tasks`<br>`GET /nodes`<br>`GET /nodes/{node}/qemu/{vmid}/config` |  |  | Fans out to every Proxmox connection; creation times are read only when a grace period is set. |
| GET `backups/restore-drills` | Phase 3 | backup.view; provider tenant only |  |  |  | Required<br>`GET /restore-drills?limit={limit}&offset={offset}[&schedule_id={scheduleId}]` | License gate: backup_restore_drills. |
| POST `backups/restore-drills` | Phase 3 | vm.backup and backup.restore on the target node, backup.view on the PBS; provider tenant only | Reads Connection | `GET /storage` |  | Required<br>`POST /restore-drills` | Answers 202; the drill itself runs in the orchestrator.<br>License gate: backup_restore_drills. |
| GET `backups/restore-drills/[id]` | Phase 3 | backup.view; provider tenant only |  |  |  | Required<br>`GET /restore-drills/{id}` | License gate: backup_restore_drills. |
| POST `backups/restore-drills/[id]/cancel` | Phase 3 | backup.restore on the drill's target node; provider tenant only |  |  |  | Required<br>`GET /restore-drills/{id}`<br>`POST /restore-drills/{id}/cancel` | The node is read from the drill held by the orchestrator, not from the request.<br>License gate: backup_restore_drills. |
| POST `backups/restore-drills/[id]/cleanup` | Phase 3 | backup.restore on the drill's target node; provider tenant only |  |  |  | Required<br>`GET /restore-drills/{id}`<br>`POST /restore-drills/{id}/cleanup` | The node is read from the drill held by the orchestrator, not from the request.<br>License gate: backup_restore_drills. |
| GET `backups/restore-drills/[id]/evidence` | Phase 3 | backup.view; provider tenant only | Reads Connection, settings, uploaded_assets |  |  | Required<br>`GET ORCH/api/v1/restore-drills/{id}/evidence` | Streams a PDF: the evidence JSON comes from the orchestrator and is rendered locally with WeasyPrint.<br>License gate: backup_restore_drills.<br>Also calls: WeasyPrint. |
| GET `backups/restore-drills/[id]/screenshot` | Phase 3 | backup.view; provider tenant only |  |  |  | Required<br>`GET ORCH/api/v1/restore-drills/{id}/screenshot` | Image proxied from the orchestrator.<br>License gate: backup_restore_drills. |
| POST `backups/restore-drills/preflight` | Phase 3 | vm.backup and backup.restore on the target node, backup.view on the PBS; provider tenant only | Reads Connection | `GET /storage` |  | Required<br>`POST /restore-drills/preflight` | License gate: backup_restore_drills. |
| GET `backups/restore-drills/schedules` | Phase 3 | backup.view; provider tenant only |  |  |  | Required<br>`GET /restore-drills/schedules?limit={limit}&offset={offset}` | License gate: backup_restore_drills. |
| POST `backups/restore-drills/schedules` | Phase 3 | vm.backup and backup.restore on the target node, backup.view on the PBS; provider tenant only | Reads Connection | `GET /storage` |  | Required<br>`POST /restore-drills/schedules` | License gate: backup_restore_drills. |
| GET `backups/restore-drills/schedules/[id]` | Phase 3 | backup.view; provider tenant only |  |  |  | Required<br>`GET /restore-drills/schedules/{id}` | License gate: backup_restore_drills. |
| PUT `backups/restore-drills/schedules/[id]` | Phase 3 | vm.backup and backup.restore on the target node, backup.view on the PBS; provider tenant only; checked on both the stored schedule and the new target | Reads Connection | `GET /storage` |  | Required<br>`GET /restore-drills/schedules/{id}`<br>`PUT /restore-drills/schedules/{id}` | License gate: backup_restore_drills. |
| DELETE `backups/restore-drills/schedules/[id]` | Phase 3 | vm.backup and backup.restore on the target node, backup.view on the PBS; provider tenant only; judged on the stored schedule |  |  |  | Required<br>`DELETE /restore-drills/schedules/{id}`<br>`GET /restore-drills/schedules/{id}` | Answers 204 with no body.<br>License gate: backup_restore_drills. |
| POST `backups/restore-drills/schedules/[id]/run` | Phase 3 | vm.backup and backup.restore on the target node, backup.view on the PBS; provider tenant only; judged on the stored schedule |  |  |  | Required<br>`GET /restore-drills/schedules/{id}`<br>`POST /restore-drills/schedules/{id}/run` | Answers 202; the drill runs in the orchestrator.<br>License gate: backup_restore_drills. |
| GET `backups/restore-drills/settings` | Phase 3 | backup.view; provider tenant only |  |  |  | Required<br>`GET /restore-drills/settings` | License gate: backup_restore_drills. |
| PUT `backups/restore-drills/settings` | Phase 3 | admin.settings; provider tenant only |  |  |  | Required<br>`PUT /restore-drills/settings` | License gate: backup_restore_drills. |
| GET `guest-file-restore/jobs` | Phase 1 | backup.view, on the connection when connId is given; without connId every job of the tenant is listed | Reads settings<br>Writes guest_file_restore_jobs |  |  |  | The read also deletes expired jobs and marks stale ones failed. |
| POST `guest-file-restore/jobs` | Phase 1 | backup.restore on the target guest and backup.view on the source connection or PBS; vDC tenants limited to their own backups; SSH host must be a guest address unless provider super admin | Reads Connection, ManagedHost, settings, vdc_pbs_pve_storages<br>Writes guest_file_restore_jobs | `GET /cluster/resources`<br>`GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/qemu/{vmid}/agent/exec`<br>`GET /nodes/{node}/qemu/{vmid}/agent/exec-status?pid={pid}`<br>`POST /nodes/{node}/qemu/{vmid}/agent/file-write`<br>`GET /nodes/{node}/qemu/{vmid}/agent/get-osinfo`<br>`GET /nodes/{node}/qemu/{vmid}/agent/info`<br>`POST /nodes/{node}/qemu/{vmid}/agent/ping`<br>and 8 more |  |  | Long-running background job in the web process (after()); streams files from PVE or PBS into the guest by guest agent or by SSH/SFTP with credentials from the request.<br>Also calls: guest SSH. |
| GET `guest-file-restore/jobs/[id]` | Phase 1 | backup.view on the job's target connection | Writes guest_file_restore_jobs |  |  |  | The read also writes: a stale job is marked failed after two minutes without an update. |
| POST `guest-file-restore/jobs/[id]/cancel` | Phase 1 | backup.restore on the target guest | Writes guest_file_restore_jobs |  |  |  | Aborts an in-process job; when the job runs in another process only the row is marked cancelled. |
| POST `guest-file-restore/probe` | Phase 1 | backup.restore on the target guest; SSH host must be a guest address unless provider super admin | Reads Connection, ManagedHost, settings | `GET /cluster/resources?type=vm`<br>`POST /nodes/{node}/qemu/{vmid}/agent/exec`<br>`GET /nodes/{node}/qemu/{vmid}/agent/exec-status?pid={pid}`<br>`GET /nodes/{node}/qemu/{vmid}/agent/get-osinfo`<br>`GET /nodes/{node}/qemu/{vmid}/agent/info`<br>`POST /nodes/{node}/qemu/{vmid}/agent/ping`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/{type}/{vmid}/agent/network-get-interfaces`<br>and 1 more |  |  | Connects to the guest itself with SSH credentials from the request; answers 200 with ok:false when unreachable.<br>Also calls: guest SSH. |
| GET `pbs-storages` | Phase 1 | backup.view; connections filtered by the caller's backup.view scope | Reads Connection | `GET /cluster/resources`<br>`GET /storage` |  |  |  |
| GET `pbs/[id]/access/acl` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /access/acl` |  |  |  |
| GET `pbs/[id]/access/roles` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /access/roles` |  |  |  |
| GET `pbs/[id]/access/users` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /access/users?include_tokens=1` |  |  |  |
| GET `pbs/[id]/backups` | Phase 1 | backup.view on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection, storage_policies, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `Backup Server: GET /admin/datastore`<br>`Backup Server: GET /admin/datastore/{storeName}/namespace`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots?ns={ns}`<br>`Backup Server: GET /admin/datastore/{store}/groups`<br>`Backup Server: GET /admin/datastore/{store}/groups?ns={ns}` |  |  | Served from an in-memory cache that refreshes in the background; noCache=1 forces a full read. |
| DELETE `pbs/[id]/backups/[backupId]` | Phase 1 | backup.delete on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection | `Backup Server: DELETE /admin/datastore/{datastore}/snapshots?backup-type={type}&backup-id={vmid}&backup-time={time}[&ns={ns}]` |  |  | Also clears the in-memory backup list cache. |
| GET `pbs/[id]/backups/[backupId]/content` | Phase 1 | backup.view on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection | `Backup Server: GET /admin/datastore/{datastore}/catalog?backup-type={type}&backup-id={vmid}&backup-time={time}&filepath={base64}[&ns={ns}]`<br>`Backup Server: GET /admin/datastore/{datastore}/snapshots?backup-type={type}&backup-id={vmid}[&ns={ns}]` |  |  | A catalog error answers 200 with an error field and an empty list. |
| GET `pbs/[id]/backups/[backupId]/download` | Phase 1 | backup.view on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection | `Backup Server: GET /admin/datastore/{datastore}/download-decoded?backup-type={type}&backup-id={vmid}&backup-time={time}&file-name={file}[&ns={ns}]` |  |  | Streams a decoded .blob file straight from PBS; other file types are refused. |
| POST `pbs/[id]/backups/[backupId]/verify` | Phase 1 | vm.backup on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection | `Backup Server: POST /admin/datastore/{datastore}/verify` |  |  |  |
| GET `pbs/[id]/backups/trends` | Phase 1 | backup.view on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `Backup Server: GET /admin/datastore`<br>`Backup Server: GET /admin/datastore/{storeName}/namespace`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots?ns={ns}` |  |  |  |
| GET `pbs/[id]/certificates` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/certificates/info` |  |  |  |
| GET `pbs/[id]/datastores` | Phase 1 | backup.view on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `Backup Server: GET /admin/datastore`<br>`Backup Server: GET /admin/datastore/{storeName}/status` |  |  |  |
| GET `pbs/[id]/datastores/[store]/rrd` | Phase 1 | backup.view on the PBS; vDC tenants limited to datastores they are bound to | Reads Connection | `Backup Server: GET /admin/datastore/{store}/rrd?timeframe={timeframe}&cf={cf}` |  |  | A PBS error is returned as an empty series. |
| GET `pbs/[id]/disks` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/disks/list` |  |  | Returns an empty list when the PBS version lacks the endpoint. |
| GET `pbs/[id]/disks/directory` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/disks/directory` |  |  | Returns an empty list when the PBS version lacks the endpoint. |
| GET `pbs/[id]/disks/zfs` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/disks/zfs` |  |  | Returns an empty list when the PBS version lacks the endpoint. |
| GET `pbs/[id]/info` | Phase 1 | backup.view on the PBS | Reads Connection |  |  |  | Returns only the base URL from the database; makes no PBS call. |
| GET `pbs/[id]/jobs` | Phase 1 | backup.job.view on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `Backup Server: GET /admin/datastore`<br>`Backup Server: GET /admin/datastore/{store}/gc`<br>`Backup Server: GET /admin/prune`<br>`Backup Server: GET /admin/sync`<br>`Backup Server: GET /admin/verify`<br>`Backup Server: GET /config/tape-backup-job`<br>`Backup Server: GET /tape/backup` |  |  | Every PBS read is tolerant: a failure gives an empty list, and /tape/backup is only a fallback. |
| POST `pbs/[id]/jobs/gc/[jobId]/run` | Phase 1 | backup.job.run on the PBS | Reads Connection | `Backup Server: POST /admin/datastore/{datastore}/gc` |  |  | The job id is the datastore name with an optional gc- prefix. |
| POST `pbs/[id]/jobs/prune` | Phase 1 | backup.job.create on the PBS | Reads Connection | `Backup Server: POST /config/prune` |  |  |  |
| PUT `pbs/[id]/jobs/prune/[jobId]` | Phase 1 | backup.job.edit on the PBS | Reads Connection | `Backup Server: PUT /config/prune/{jobId}` |  |  |  |
| DELETE `pbs/[id]/jobs/prune/[jobId]` | Phase 1 | backup.job.delete on the PBS | Reads Connection | `Backup Server: DELETE /config/prune/{jobId}` |  |  |  |
| POST `pbs/[id]/jobs/sync` | Phase 1 | backup.job.create on the PBS | Reads Connection | `Backup Server: POST /config/sync` |  |  |  |
| PUT `pbs/[id]/jobs/sync/[jobId]` | Phase 1 | backup.job.edit on the PBS | Reads Connection | `Backup Server: PUT /config/sync/{jobId}` |  |  |  |
| DELETE `pbs/[id]/jobs/sync/[jobId]` | Phase 1 | backup.job.delete on the PBS | Reads Connection | `Backup Server: DELETE /config/sync/{jobId}` |  |  |  |
| POST `pbs/[id]/jobs/sync/[jobId]/run` | Phase 1 | backup.job.run on the PBS | Reads Connection | `Backup Server: POST /admin/sync/{jobId}/run` |  |  |  |
| POST `pbs/[id]/jobs/tape` | Phase 1 | backup.job.create on the PBS | Reads Connection | `Backup Server: POST /config/tape-backup-job` |  |  |  |
| PUT `pbs/[id]/jobs/tape/[jobId]` | Phase 1 | backup.job.edit on the PBS | Reads Connection | `Backup Server: PUT /config/tape-backup-job/{jobId}` |  |  |  |
| DELETE `pbs/[id]/jobs/tape/[jobId]` | Phase 1 | backup.job.delete on the PBS | Reads Connection | `Backup Server: DELETE /config/tape-backup-job/{jobId}` |  |  |  |
| POST `pbs/[id]/jobs/tape/[jobId]/run` | Phase 1 | backup.job.run on the PBS | Reads Connection | `Backup Server: POST /tape/backup` |  |  | Posts {id} to /tape/backup rather than to a per-job path; check against a real PBS before copying it. |
| POST `pbs/[id]/jobs/verify` | Phase 1 | backup.job.create on the PBS | Reads Connection | `Backup Server: POST /config/verify` |  |  |  |
| PUT `pbs/[id]/jobs/verify/[jobId]` | Phase 1 | backup.job.edit on the PBS | Reads Connection | `Backup Server: PUT /config/verify/{jobId}` |  |  |  |
| DELETE `pbs/[id]/jobs/verify/[jobId]` | Phase 1 | backup.job.delete on the PBS | Reads Connection | `Backup Server: DELETE /config/verify/{jobId}` |  |  |  |
| POST `pbs/[id]/jobs/verify/[jobId]/run` | Phase 1 | backup.job.run on the PBS | Reads Connection | `Backup Server: POST /admin/verify/{jobId}/run` |  |  |  |
| GET `pbs/[id]/notes` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/config` |  |  |  |
| PUT `pbs/[id]/notes` | Phase 1 | node.manage on the PBS | Reads Connection | `Backup Server: PUT /nodes/localhost/config` |  |  |  |
| GET `pbs/[id]/notifications/endpoints` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/notifications/endpoints/gotify`<br>`Backup Server: GET /config/notifications/endpoints/sendmail`<br>`Backup Server: GET /config/notifications/endpoints/smtp`<br>`Backup Server: GET /config/notifications/endpoints/webhook` |  |  |  |
| GET `pbs/[id]/notifications/matchers` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/notifications/matchers` |  |  |  |
| GET `pbs/[id]/notifications/targets` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/notifications/targets` |  |  |  |
| GET `pbs/[id]/pve-storages` | Phase 1 | backup.view on the PBS; vDC tenants limited to their own datastore namespaces; Proxmox clusters filtered by backup.view on each connection and by tenant scope | Reads Connection | `GET /storage` |  |  |  |
| GET `pbs/[id]/remotes` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/remote` |  |  |  |
| GET `pbs/[id]/repositories` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/apt/repositories` |  |  |  |
| POST `pbs/[id]/repositories` | Phase 1 | node.manage on the PBS | Reads Connection | `Backup Server: POST /nodes/localhost/apt/repositories`<br>`Backup Server: PUT /nodes/localhost/apt/repositories` |  |  | op=toggle sends POST and op=add sends PUT. |
| GET `pbs/[id]/rrd` | Phase 1 | backup.view on the PBS; vDC tenants need a binding on this PBS | Reads Connection | `Backup Server: GET /nodes/localhost/rrd?timeframe={timeframe}&cf={cf}`<br>`Backup Server: GET /rrd?timeframe={timeframe}&cf={cf}`<br>`Backup Server: GET /status/rrd?timeframe={timeframe}&cf={cf}` |  |  | The second and third paths are fallbacks tried when the first is empty. |
| GET `pbs/[id]/s3-endpoints` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/s3` |  |  | Returns notSupported when the PBS version lacks the endpoint. |
| GET `pbs/[id]/services` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/services` |  |  |  |
| POST `pbs/[id]/services/[service]/[action]` | Phase 1 | node.manage on the PBS | Reads Connection | `Backup Server: POST /nodes/localhost/services/{service}/{action}` |  |  | Action is limited to start, stop, restart or reload. |
| GET `pbs/[id]/status` | Phase 1 | backup.view on the PBS; vDC tenants limited to their own datastore namespaces | Reads Connection | `Backup Server: GET /admin/datastore`<br>`Backup Server: GET /admin/datastore/{storeName}/status`<br>`Backup Server: GET /status`<br>`Backup Server: GET /version` |  |  |  |
| GET `pbs/[id]/subscription` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/subscription` |  |  |  |
| GET `pbs/[id]/syslog` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/journal?lastentries={n}[&since={since}][&until={until}]`<br>`Backup Server: GET /nodes/localhost/syslog?start=0&limit={n}[&since={since}][&until={until}]` |  |  | The syslog path is a fallback used only when the journal answers 404. |
| GET `pbs/[id]/tape/changers` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/changer`<br>`Backup Server: GET /tape/changer` |  |  | The second path is a fallback; returns notSupported when both are missing. |
| GET `pbs/[id]/tape/drives` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/tape-drive`<br>`Backup Server: GET /tape/drive` |  |  | The second path is a fallback; returns notSupported when both are missing. |
| GET `pbs/[id]/tape/jobs` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/tape-backup-job` |  |  | Returns notSupported when the PBS version lacks the endpoint. |
| GET `pbs/[id]/tape/media` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /tape/media/list` |  |  | Returns notSupported when the PBS version lacks the endpoint. |
| GET `pbs/[id]/tape/media-pools` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/media-pool` |  |  | Returns notSupported when the PBS version lacks the endpoint. |
| GET `pbs/[id]/tasks` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/tasks?limit={limit}&start={start}[&running=1][&errors=1][&userfilter=][&typefilter=][&since=][&until=]` |  |  | Lists only running tasks unless running is set to another value than 1. |
| GET `pbs/[id]/tasks/[upid]/log` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/tasks/{encodedUpid}/log?start={start}&limit={limit}`<br>`Backup Server: GET /nodes/localhost/tasks/{encodedUpid}/status` |  |  | Read failures are returned as an empty log and a null status. |
| GET `pbs/[id]/traffic-control` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /config/traffic-control` |  |  |  |
| GET `pbs/[id]/update` | Phase 3 | backup.view on the PBS | Reads Connection |  |  | Required<br>`GET /rolling-updates/{runId}`<br>`GET /rolling-updates?connection_id={id}` | The run lives in the orchestrator; without it the route still answers with the SSH setting and run null. |
| POST `pbs/[id]/update` | Phase 3 | node.manage on the PBS | Reads Connection |  |  | Required<br>`POST /rolling-updates/pbs` | Sends the decrypted SSH credentials of the PBS to the orchestrator, which runs the update. |
| DELETE `pbs/[id]/update` | Phase 3 | node.manage on the PBS | Reads Connection |  |  | Required<br>`GET /rolling-updates/{runId}`<br>`POST /rolling-updates/{runId}/cancel` | Checks that the run belongs to this PBS before cancelling it. |
| POST `pbs/[id]/update/preflight` | Phase 3 | node.manage on the PBS | Reads Connection | `GET /cluster/backup`<br>`GET /storage` |  | Required<br>`POST /rolling-updates/pbs/preflight` | Sends the decrypted SSH credentials of the PBS to the orchestrator; the list of backup jobs is read from Proxmox locally. |
| GET `pbs/[id]/updates` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/apt/update` |  |  |  |
| GET `pbs/[id]/updates/changelog` | Phase 1 | backup.view on the PBS | Reads Connection | `Backup Server: GET /nodes/localhost/apt/changelog?name={name}&version={version}` |  |  |  |
| POST `pbs/[id]/updates/refresh` | Phase 1 | node.manage on the PBS | Reads Connection | `Backup Server: POST /nodes/localhost/apt/update` |  |  |  |
| GET `templates/blueprints` | Phase 1 | vm.view; own blueprints plus provider ones shared with or granted to the tenant | Reads blueprints, catalog_grants, vdcs |  |  |  | Cloud-init secrets are stripped. |
| POST `templates/blueprints` | Phase 1 | vm.create | Reads tenants<br>Writes blueprints, catalog_grants |  |  |  | Sharing and tenant grants apply only from the provider tenant. |
| GET `templates/blueprints/[id]` | Phase 1 | vm.view; own blueprint or a provider one shared with or granted to the tenant | Reads blueprints, catalog_grants, vdcs |  |  |  | Cloud-init secrets are stripped. |
| PUT `templates/blueprints/[id]` | Phase 1 | vm.create; own tenant's blueprints only | Reads tenants<br>Writes blueprints, catalog_grants |  |  |  | Sharing and tenant grants apply only from the provider tenant. |
| DELETE `templates/blueprints/[id]` | Phase 1 | vm.create; own tenant's blueprints only | Writes blueprints |  |  |  |  |
| GET `templates/catalog` | Phase 1 | vm.view; custom images limited to own, shared or granted ones | Reads catalog_grants, custom_images, settings, tenants, vdcs |  |  |  |  |
| POST `templates/catalog/refresh` | Phase 1 | admin.settings, provider tenant only | Writes settings |  |  |  | Downloads the image list from the ProxCenter GitHub repository unless TEMPLATE_CATALOG_URL is set; choose our own source.<br>Also calls: HTTPS image catalog (raw.githubusercontent.com or TEMPLATE_CATALOG_URL). |
| PUT `templates/catalog/settings` | Phase 1 | admin.settings, provider tenant only | Writes settings |  |  |  |  |
| GET `templates/check-image` | Phase 1 | vm.view, not checked against the connection; vDC tenants limited to their storages | Reads Connection, catalog_grants, custom_images, settings, tenants, vdcs | `GET /nodes/{node}/storage/{storage}/content` |  |  | A Proxmox read failure is reported as image not present. |
| GET `templates/custom-images` | Phase 1 | vm.view; own tenant's images only | Reads catalog_grants, custom_images |  |  |  |  |
| POST `templates/custom-images` | Phase 1 | vm.create; volume images also need vm.clone on the VM that owns the source disk, and tenants are limited to their own connections and storages | Reads Connection, tenants<br>Writes catalog_grants, custom_images | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/storage/{storage}/content` |  |  | vDC tenants may not register URL images. |
| GET `templates/custom-images/[id]` | Phase 1 | vm.view; own tenant's images only | Reads catalog_grants, custom_images |  |  |  |  |
| PUT `templates/custom-images/[id]` | Phase 1 | vm.create; volume images also need vm.clone on the VM that owns the source disk, and tenants are limited to their own connections and storages; own tenant's images only | Reads Connection, tenants<br>Writes catalog_grants, custom_images | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/storage/{storage}/content` |  |  | vDC tenants may not register URL images. |
| DELETE `templates/custom-images/[id]` | Phase 1 | vm.create; own tenant's images only | Writes custom_images |  |  |  |  |
| POST `templates/deploy` | Phase 1 | vm.create, not checked against the target connection or node; vDC tenants limited to their nodes, storages, networks and quota; by option also vm.start (API tokens only), vm.clone on the source VM, storage.content for a cloud-init file, node.manage and provider tenant for HA, vm.config.nic.mac / vm.config.nic.vlan outside the provider, admin.settings and provider tenant for a target vDC | Reads Connection, catalog_grants, custom_images, settings, storage_policies, tenant_network_members, tenant_networks, tenants, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_quotas and 7 more<br>Writes blueprints, deployments, vdc_ipam_allocations | `GET /access/permissions?path=/`<br>`GET /access/permissions?path=/nodes/{node}`<br>`GET /access/permissions?path=/storage/{storage}`<br>`POST /cluster/ha/resources`<br>`GET /cluster/nextid?vmid={vmid}`, only with a key<br>`GET /cluster/resources?type=node`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/capabilities/qemu/cpu`<br>`GET /nodes/{node}/lxc/{vmid}/snapshot`<br>and 19 more |  |  | Long-running background work in the web process: image download, VM creation, cloud-init and start; quota is reserved in memory and IPAM is released on failure.<br>With a key, a number that a guest has, or that another deployment under way will use, is refused with 409 and `NUMBER_TAKEN`, see `docs/safe-retries.md`.<br>Also calls: HTTPS image checksum file of the image vendor. |
| GET `templates/deployments` | Phase 1 | vm.view; own tenant's deployments | Reads deployments |  |  |  | Stored secrets and, for vDC tenants, host names are removed. With a key, one that failed has `guestMade`, see `docs/safe-retries.md`. |
| GET `templates/deployments/[id]` | Phase 1 | vm.view; own tenant's deployments; API tokens limited to their connections | Reads deployments |  |  |  | Stored secrets and, for vDC tenants, host names are removed. With a key, one that failed has `guestMade`, see `docs/safe-retries.md`. |
| DELETE `templates/deployments/[id]` | Phase 1 | vm.create; own tenant's deployments | Writes deployments |  |  |  | Deletes only the record, never stops the deployment, and answers ok even when nothing was deleted. |
| GET `templates/hardware-hints` | Phase 1 | vm.create; image must be visible to the tenant | Reads Connection, catalog_grants, custom_images, vdcs | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/qemu/{vmid}/config` |  |  | Any failure answers 200 with null. |
| GET `templates/network-options` | Phase 1 | vm.view; own tenant's vDCs only | Reads vdc_subnets, vdc_vnets, vdcs |  |  |  |  |

## Hypervisor migration

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `hyperv/[id]/status` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: Hyper-V WinRM. |
| GET `hyperv/[id]/vms` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: Hyper-V WinRM. |
| GET `hyperv/[id]/vms/[vmid]` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: Hyper-V WinRM. |
| GET `migrations` | Phase 1 | vm.migrate; jobs filtered by the caller's vm.migrate infrastructure scope | Reads migration_jobs |  |  |  |  |
| POST `migrations` | Phase 1 | vm.migrate on the source connection and on the target node; also connection.manage on the source when a copy adapter is pinned, and vm.config.nic.mac / vm.config.nic.vlan on the target outside the provider tenant | Reads Connection, ManagedHost<br>Writes migration_jobs, ssh_host_keys | `GET /cluster/nextid`<br>`GET /cluster/nextid?vmid={from}`<br>`GET /cluster/options`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>`POST /nodes/{node}/qemu`<br>`PUT /nodes/{node}/qemu/{targetVmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>and 24 more | The full migration command set. See [SSH commands used by migrations](#ssh-commands-used-by-migrations). | Optional | Long-running background migration in the web process (hours to days for warm jobs); SSH goes through the orchestrator when present and falls back to ssh2. The license only gates the zeroing and copy rate limits, which are silently ignored without it.<br>License gate: vmware_migration.<br>Also calls: Hyper-V WinRM, Nutanix API, VMware SOAP, XCP-ng XAPI, Xen Orchestra REST API. |
| GET `migrations/[id]` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Reads migration_jobs |  |  |  |  |
| POST `migrations/[id]/cancel` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Writes migration_jobs |  |  |  | Signals the in-process pipeline and writes the row; the pipeline does the cleanup later. |
| GET `migrations/[id]/copy-rate` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Reads Connection, migration_batches, migration_jobs |  |  |  |  |
| PATCH `migrations/[id]/copy-rate` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Writes migration_jobs |  |  |  | License gate: vmware_migration. |
| POST `migrations/[id]/cutover` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Writes migration_jobs |  |  |  | Only records the request; the running warm pipeline picks it up from the row. |
| POST `migrations/[id]/force-poweroff` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Writes migration_jobs |  |  |  | Only records the request; the running warm pipeline powers the source off. |
| POST `migrations/[id]/retry` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope; then vm.migrate on the source connection and on the target node; also connection.manage on the source when a copy adapter is pinned, and vm.config.nic.mac / vm.config.nic.vlan on the target outside the provider tenant | Reads Connection, ManagedHost, migration_batches<br>Writes migration_jobs, ssh_host_keys | `GET /cluster/nextid`<br>`GET /cluster/nextid?vmid={from}`<br>`GET /cluster/options`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>`POST /nodes/{node}/qemu`<br>`PUT /nodes/{node}/qemu/{targetVmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>and 24 more | The full migration command set. See [SSH commands used by migrations](#ssh-commands-used-by-migrations). | Optional | Long-running background migration in the web process (hours to days for warm jobs); SSH goes through the orchestrator when present and falls back to ssh2. Creates a new job that leaves its batch.<br>Also calls: Hyper-V WinRM, Nutanix API, VMware SOAP, XCP-ng XAPI, Xen Orchestra REST API. |
| POST `migrations/[id]/root-choice` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Writes migration_jobs |  |  |  | Only records the choice for the waiting virt-v2v pipeline. |
| GET `migrations/[id]/sync-interval` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Reads Connection, migration_jobs |  |  |  |  |
| PATCH `migrations/[id]/sync-interval` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Reads Connection<br>Writes migration_jobs |  |  |  |  |
| GET `migrations/[id]/test` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Reads Connection, migration_jobs | `GET /nodes/{node}/network?type=any_bridge`<br>`GET /nodes/{node}/status`<br>`GET /nodes/{node}/storage?content=images&enabled=1` |  |  |  |
| POST `migrations/[id]/test` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope; outside the provider tenant a VLAN tag also needs vm.config.nic.vlan on the target connection | Reads Connection<br>Writes migration_jobs | `GET /nodes/{node}/network?type=any_bridge`<br>`GET /nodes/{node}/status`<br>`GET /nodes/{node}/storage?content=images&enabled=1` |  |  | Only records the request; the running warm pipeline starts the test VM. |
| DELETE `migrations/[id]/test` | Phase 1 | vm.migrate; job must be within the caller's vm.migrate infrastructure scope | Writes migration_jobs |  |  |  | Only records the stop request. |
| GET `migrations/batches` | Phase 1 | vm.migrate; batches filtered by tenant connections and the caller's vm.migrate scope | Reads Connection, migration_batches, migration_jobs |  |  |  |  |
| POST `migrations/batches` | Phase 1 | vm.migrate on the source connection and on the target node; also connection.manage on the source when a copy adapter is pinned, and vm.config.nic.mac / vm.config.nic.vlan on the target outside the provider tenant; plus connection.view and vm.migrate on both connections | Reads Connection, ManagedHost, users<br>Writes migration_batches, migration_jobs, ssh_host_keys | `GET /cluster/nextid`<br>`GET /cluster/nextid?vmid={from}`<br>`GET /cluster/options`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>`POST /nodes/{node}/qemu`<br>`PUT /nodes/{node}/qemu/{targetVmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>and 24 more | The full migration command set. See [SSH commands used by migrations](#ssh-commands-used-by-migrations). | Optional | Long-running background migration in the web process (hours to days for warm jobs); SSH goes through the orchestrator when present and falls back to ssh2. Rights of the batch creator are checked again before each queued job starts.<br>License gate: vmware_migration.<br>Also calls: Hyper-V WinRM, Nutanix API, VMware SOAP, XCP-ng XAPI, Xen Orchestra REST API. |
| GET `migrations/batches/[id]` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope | Reads Connection, migration_batches, migration_jobs |  |  |  |  |
| POST `migrations/batches/[id]/cancel-queued` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope | Writes migration_batches, migration_jobs |  |  |  | Only queued jobs are cancelled; running ones continue. |
| GET `migrations/batches/[id]/copy-rate` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope | Reads Connection, migration_batches |  |  |  |  |
| POST `migrations/batches/[id]/copy-rate` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope | Writes migration_batches |  |  |  | License gate: vmware_migration. |
| POST `migrations/batches/[id]/cutover` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope | Reads migration_batches<br>Writes migration_jobs |  |  |  |  |
| POST `migrations/batches/[id]/pause` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope | Writes migration_batches |  |  |  |  |
| POST `migrations/batches/[id]/resume` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope; queued jobs start with the rights of the batch creator, checked again | Reads Connection, ManagedHost, users<br>Writes migration_batches, migration_jobs, ssh_host_keys | `GET /cluster/nextid`<br>`GET /cluster/nextid?vmid={from}`<br>`GET /cluster/options`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{nodeName}/network`<br>`POST /nodes/{node}/qemu`<br>`PUT /nodes/{node}/qemu/{targetVmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>and 24 more | The full migration command set. See [SSH commands used by migrations](#ssh-commands-used-by-migrations). | Optional | Long-running background migration in the web process (hours to days for warm jobs); SSH goes through the orchestrator when present and falls back to ssh2. Resuming starts queued jobs before the response is sent.<br>Also calls: Hyper-V WinRM, Nutanix API, VMware SOAP, XCP-ng XAPI, Xen Orchestra REST API. |
| POST `migrations/batches/[id]/sync-interval` | Phase 1 | vm.migrate; batch must be within the tenant's and the caller's vm.migrate infrastructure scope | Reads migration_batches<br>Writes migration_jobs |  |  |  |  |
| POST `migrations/batches/cold-source-check` | Phase 1 | vm.migrate on the source connection and on every target node, plus connection.view on both connections | Reads Connection, ManagedHost<br>Writes ssh_host_keys |  | `migration.common: timeout 5 getent hosts {host}; timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}' for each NFC download endpoint` | Optional | Opens and aborts a real VMware export lease to learn the download hosts, then probes them from the nodes over SSH.<br>Also calls: VMware SOAP. |
| POST `migrations/batches/copy-check` | Phase 1 | vm.migrate on the source connection and on every target node, plus connection.view on both connections | Reads Connection, ManagedHost<br>Writes ssh_host_keys |  | `migration.warm: timeout 5 bash -c 'exec 3<>/dev/tcp/{address}/{port}' for ports 902 and 443, plus timeout 5 getent hosts {vcenterHost} and a port 4...` | Optional | Probes the VMware copy addresses from the nodes over SSH.<br>Also calls: VMware SOAP. |
| POST `migrations/batches/space-check` | Phase 1 | vm.migrate on the source connection and on every target node, plus connection.view on both connections | Reads Connection | `GET /nodes/{node}/storage/{storage}/status` |  |  | Reads exact disk sizes from VMware or XAPI sources and falls back to the sizes in the request.<br>Also calls: VMware SOAP, XCP-ng XAPI. |
| GET `migrations/network-maps` | Phase 1 | vm.migrate on both the source and the target connection | Reads settings |  |  |  | Stored in settings under migration.networkMap:{source}:{target}. |
| PUT `migrations/network-maps` | Phase 1 | vm.migrate on both the source and the target connection | Reads Connection<br>Writes settings |  |  |  | Stored in settings under migration.networkMap:{source}:{target}. |
| POST `migrations/preflight` | Phase 1 | vm.migrate on the target node and on the source connection when given; plus connection.view on the source for the source checks | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/options`<br>`GET /nodes`<br>`GET /nodes/{nodeName}/network`<br>`GET /nodes/{node}/status`<br>`GET /nodes/{node}/storage/{storage}/status` | `migration.v2v: rm -f /tmp/.virtio-win-download.exit /usr/share/virtio-win/virtio-win.iso && mkdir -p /usr/share/virtio-win && nohup bash -c "curl -...`<br>`migration.v2v: rm -f /tmp/.virtio-win-download.exit /usr/share/virtio-win/virtio-win.iso && mkdir -p /usr/share/virtio-win && nohup bash -c "export...`<br>`migration.v2v: df -B1 --output=target,avail,size,fstype \| tail -n +2 \| awk '$4 !~ /tmpfs\|devtmpfs\|squashfs\|overlay/ && $1 !~ /^\/mnt\/hyperv/ && $1...`<br>`migration.v2v: df -B1 /tmp \| tail -1 \| awk '{print $4}'`<br>`migration.warm: probe: command -v nbdkit; nbdkit nbd --version; command -v nbd-client; command -v nbdinfo; modprobe nbd; test -e /dev/nbd0`<br>and 23 more | Optional | The action field selects a check, or an installation that changes the node (packages, virt-v2v backport, virtio-win ISO); it is not audited.<br>Also calls: VMware SOAP. |
| GET `migrations/stats` | Phase 1 | vm.migrate; counts filtered by the caller's vm.migrate infrastructure scope | Reads Connection, migration_jobs |  |  |  |  |
| GET `migrations/sync-interval` | Phase 1 | vm.migrate, not checked against the source connection | Reads Connection |  |  |  | An unknown or invisible connection returns the 60-second default. |
| POST `migrations/warm-node-setup` | Phase 1 | vm.migrate on the target node | Reads Connection, ManagedHost<br>Writes ssh_host_keys | `GET /cluster/options` | `migration.warm: bash -c '[export http_proxy/https_proxy;] set -eo pipefail; require Debian 13; apt-get install -y nbdkit nbd-client nbdkit-plugin-v...`<br>`migration.warm: probe: command -v nbdkit; command -v nbd-client; find /usr/lib /usr/lib64 -name nbdkit-vddk-plugin.so; ls and readlink -f {libdir}/...` | Optional | License-gated; runs a root install script on the node for up to 15 minutes within the request.<br>License gate: vmware_migration. |
| GET `nutanix/[id]/status` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: Nutanix API. |
| GET `nutanix/[id]/vms` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: Nutanix API. |
| GET `nutanix/[id]/vms/[vmid]` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: Nutanix API. |
| GET `vmware/[id]/status` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: VMware SOAP. |
| GET `vmware/[id]/vms` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: VMware SOAP. |
| GET `vmware/[id]/vms/[vmid]` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Also calls: VMware SOAP. |
| GET `vmware/[id]/vms/[vmid]/copy-interfaces` | Phase 1 | connection.view on the connection, which must be one the tenant can migrate from | Reads Connection |  |  |  | Also calls: VMware SOAP. |
| POST `vmware/[id]/vms/networks` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Read-only despite being a POST; the body lists up to 500 VM ids.<br>Also calls: VMware SOAP. |
| GET `xcpng/[id]/status` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Uses XAPI or the Xen Orchestra REST API depending on the connection subtype.<br>Also calls: XCP-ng XAPI, Xen Orchestra REST API. |
| GET `xcpng/[id]/vms` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Uses XAPI or the Xen Orchestra REST API depending on the connection subtype.<br>Also calls: XCP-ng XAPI, Xen Orchestra REST API. |
| GET `xcpng/[id]/vms/[vmid]` | Phase 1 | connection.view, not checked against this connection; the row must be visible to the tenant | Reads Connection |  |  |  | Uses XAPI or the Xen Orchestra REST API depending on the connection subtype.<br>Also calls: XCP-ng XAPI, Xen Orchestra REST API. |

## Kubernetes

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `k8s/backup-targets` | Phase 1 | k8s.manage held globally in the tenant | Reads backup_targets, k8s_etcd_settings, k8s_velero_settings, kubernetes_clusters, tenants |  |  |  | The secret keys are never returned.<br>License gate: kubernetes. |
| POST `k8s/backup-targets` | Phase 1 | k8s.manage held globally in the tenant | Reads tenants<br>Writes backup_targets |  |  |  | License gate: kubernetes. |
| PATCH `k8s/backup-targets/[targetId]` | Phase 1 | k8s.manage held globally in the tenant | Reads k8s_etcd_settings, k8s_project_namespaces, k8s_projects, kubernetes_clusters, tenants<br>Writes backup_targets, k8s_velero_settings |  |  | Optional<br>`POST /k8s/helm/install` | After saving, rewrites the S3 secret in every cluster that uses the target; for clusters with Velero it also starts a chart reinstall in the orchestrator, and names the clusters that failed.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/backup-targets/[targetId]` | Phase 1 | k8s.manage held globally in the tenant | Reads k8s_etcd_settings, k8s_velero_settings, kubernetes_clusters, tenants<br>Writes backup_targets |  |  |  | Refused with 409 while a cluster uses the target; nothing is deleted in the bucket.<br>License gate: kubernetes. |
| POST `k8s/backup-targets/test` | Phase 1 | k8s.manage held globally in the tenant | Reads Connection, backup_targets, tenants |  |  |  | Sends one signed S3 list request; for a tenant other than the provider, addresses of the provider's own hosts are blocked.<br>License gate: kubernetes.<br>Also calls: S3-compatible storage. |
| GET `k8s/clusters` | Phase 1 | k8s.view on at least one cluster or project; results filtered to those clusters, and a project member gets name and state only | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes. |
| POST `k8s/clusters` | Phase 1 | k8s.manage held globally in the tenant; connection.view on the Proxmox connection to link it | Reads Connection, kubernetes_objects, provisioning_runs, tenants<br>Writes kubernetes_clusters |  |  | Optional | The license node count reads two tables the orchestrator owns and answers 503 when they are missing, so the import fails without them; without that quota check no orchestrator is needed.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]` | Phase 1 | k8s.view on the cluster; a project member gets name and state only | Reads tenants<br>Writes kubernetes_clusters |  |  |  | With refresh=1 it probes the cluster and saves the health.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PATCH `k8s/clusters/[id]` | Phase 1 | k8s.manage on the cluster; connection.view on the Proxmox connection to link it | Reads Connection, kubernetes_objects, provisioning_runs, tenants<br>Writes kubernetes_clusters |  |  | Optional | Replacing the kubeconfig with another cluster's counts nodes for the license from tables the orchestrator owns, and answers 503 when they are missing; without that quota check no orchestrator is needed.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]` | Phase 1 | k8s.manage on the cluster; destroying the VMs also needs k8s.provision held globally and vm.delete on each Proxmox connection | Reads Connection, k8s_csi_identities, k8s_infra_bricks, k8s_projects, k8s_user_access_limits, settings, tenants, users<br>Writes k8s_relay_tokens, k8s_user_accesses, kubernetes_cluster_nodes, kubernetes_clusters, rbac_user_permissions, rbac_user_roles, vdc_ipam_allocations | `GET /access/acl`<br>`PUT /access/acl`<br>`DELETE /access/roles/PxcCsi`<br>`DELETE /access/users/{pveUser}`<br>`GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/status/current`<br>`POST /nodes/{node}/qemu/{vmid}/status/stop`<br>and 3 more |  | Optional<br>`POST /k8s/provision/{provisioningRunId}/destroy`<br>`POST /k8s/provision/{provisioningRunId}/detach`<br>`DELETE /rules/{id}`<br>`GET /rules?source=stored`<br>`POST ORCH/api/v1/k8s/relay/revoke` | Stops and deletes the node VMs directly in Proxmox within the request, which can take minutes; the orchestrator calls (run teardown, DRS rules, relay calls) are best effort.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/access` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | Reads five RBAC lists and keeps them in memory for a minute.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/actions` | Phase 1 | k8s.manage on the cluster, or in the caller's project that holds the namespace | Reads kubernetes_clusters, tenants |  |  |  | Restart, scale, rollback or pod delete by the action in the body.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/applications` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/certificates` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | Opens its own TLS connection to the API server to read the certificate.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/costs` | Phase 1 | k8s.view on the cluster | Reads k8s_cost_rates, k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | Reads OpenCost inside the cluster through the Kubernetes API's service proxy; answers are kept in memory for five minutes.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/costs/rates` | Phase 1 | k8s.view on the cluster | Reads k8s_cost_rates, kubernetes_cluster_nodes, kubernetes_clusters, tenants |  |  |  | Host capacity comes from the in-memory Proxmox inventory cache, not from a live call.<br>License gate: kubernetes. |
| PUT `k8s/clusters/[id]/costs/rates` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants<br>Writes k8s_cost_rates |  |  |  | The body is checked before the permission, so a bad body answers 400 first.<br>License gate: kubernetes. |
| DELETE `k8s/clusters/[id]/costs/rates` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants<br>Writes k8s_cost_rates |  |  |  | License gate: kubernetes. |
| GET `k8s/clusters/[id]/custom-resources` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/deploy-options` | Phase 1 | k8s.manage on the cluster, or in the caller's projects (their namespaces only) | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/etcd` | Phase 1 | k8s.view on the cluster and backup.view | Reads Connection, backup_targets, k8s_etcd_settings, kubernetes_clusters, tenants |  |  | Optional<br>`GET /k8s/provision/{provisioningRunId}` | Snapshots come from the cluster, or from S3 when it does not answer; the orchestrator adds the running operation, the first server and whether a rebuild is allowed. Only k3s and RKE2 clusters deployed by ProxCenter are supported.<br>License gate: kubernetes.<br>Also calls: Kubernetes API, S3-compatible storage. |
| PUT `k8s/clusters/[id]/etcd` | Phase 3 | k8s.manage on the cluster; also k8s.manage held globally when an S3 target is chosen | Reads backup_targets, kubernetes_clusters, tenants<br>Writes k8s_etcd_settings |  |  | Required<br>`PUT /k8s/provision/{provisioningRunId}/etcd/settings` | Writes or removes the S3 secret in the cluster before calling the orchestrator, so a failed call leaves that change behind.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/etcd/rebuild` | Phase 3 | k8s.manage on the cluster, backup.restore, and both vm.create and vm.delete on the cluster's Proxmox connection; signed-in user with two-factor who enters password and code again | Reads Connection, backup_targets, k8s_etcd_settings, kubernetes_clusters, tenants<br>Writes login_throttles, user_totp_recovery_codes, users |  |  | Required<br>`GET /k8s/provision/{provisioningRunId}`<br>`POST /k8s/provision/{provisioningRunId}/etcd/rebuild` | Destroys and recreates every VM of the cluster in the orchestrator, then restores the snapshot; tenants limited to a virtual datacenter are refused.<br>License gate: kubernetes.<br>Also calls: S3-compatible storage. |
| POST `k8s/clusters/[id]/etcd/restore` | Phase 3 | k8s.manage on the cluster and backup.restore; signed-in user with two-factor who enters password and code again | Reads backup_targets, k8s_etcd_settings, kubernetes_clusters, tenants<br>Writes login_throttles, user_totp_recovery_codes, users |  |  | Required<br>`GET /k8s/provision/{provisioningRunId}`<br>`POST /k8s/provision/{provisioningRunId}/etcd/restore` | The orchestrator runs the restore on the first server; the S3 keys are sent to it in this call.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/etcd/snapshot` | Phase 3 | k8s.manage on the cluster | Reads backup_targets, k8s_etcd_settings, kubernetes_clusters, tenants |  |  | Required<br>`POST /k8s/provision/{provisioningRunId}/etcd/snapshot` | License gate: kubernetes. |
| DELETE `k8s/clusters/[id]/etcd/snapshot` | Phase 3 | k8s.manage on the cluster and backup.delete | Reads Connection, backup_targets, k8s_etcd_settings, kubernetes_clusters, tenants |  |  | Required<br>`POST /k8s/provision/{provisioningRunId}/etcd/snapshot/delete` | Deleting a file on a server goes through the orchestrator; deleting an S3 copy or a failed record does not, and could be ported earlier.<br>License gate: kubernetes.<br>Also calls: Kubernetes API, S3-compatible storage. |
| GET `k8s/clusters/[id]/events` | Phase 1 | k8s.view on the cluster; a project member gets only its projects' namespaces | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/exec` | Phase 1 | k8s.exec on the cluster, or in the caller's project that holds the namespace; the platform pod-access switch must be on; needs a browser session, not an API token | Reads kubernetes_clusters, settings, tenants |  |  |  | Checks for a shell, then stores a single-use session in process memory that ws-proxy trades for the live terminal; the credential never reaches the browser.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/files` | Phase 1 | k8s.exec on the cluster, or in the caller's project that holds the namespace; the platform pod-access switch must be on | Reads kubernetes_clusters, settings, tenants |  |  |  | Runs a listing command in the container, 1,000 entries at most.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/files/download` | Phase 1 | k8s.exec on the cluster, or in the caller's project that holds the namespace; the platform pod-access switch must be on | Reads kubernetes_clusters, settings, tenants |  |  |  | Runs a command in the container to read the file, 20 MB at most, held in memory and not streamed.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/gitops` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/gitops/[kind]/[namespace]/[name]` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/gitops/[kind]/[namespace]/[name]` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants |  |  |  | Only asks Argo CD or Flux to sync, suspend or resume.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/helm/catalog/package` | Phase 3 | k8s.view on the cluster or in any of the caller's projects there | Reads kubernetes_clusters, tenants |  |  | Required<br>`POST /k8s/helm/catalog/package` | The orchestrator reads Artifact Hub; Node never contacts it.<br>License gate: kubernetes. |
| GET `k8s/clusters/[id]/helm/catalog/search` | Phase 3 | k8s.view on the cluster or in any of the caller's projects there | Reads kubernetes_clusters, tenants |  |  | Required<br>`POST /k8s/helm/catalog/search` | The orchestrator searches Artifact Hub; Node never contacts it.<br>License gate: kubernetes. |
| POST `k8s/clusters/[id]/helm/chart/inspect` | Phase 3 | k8s.view on the cluster or in any of the caller's projects there | Reads kubernetes_clusters, tenants |  |  | Required<br>`POST /k8s/helm/chart/inspect` | Read only; if the browser drops the request, the orchestrator call is cancelled too.<br>License gate: kubernetes. |
| GET `k8s/clusters/[id]/helm/operations/[opId]` | Phase 3 | k8s.view on the cluster, or in the caller's project that holds the operation's namespace | Reads kubernetes_clusters, tenants |  |  | Required<br>`GET /k8s/helm/operations/{opId}` | The operation lives in the orchestrator; one of another cluster answers 404.<br>License gate: kubernetes. |
| GET `k8s/clusters/[id]/helm/releases` | Phase 1 | k8s.view on the cluster; a project member gets only its projects' namespaces | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/helm/releases` | Phase 3 | k8s.manage on the cluster (acts with ProxCenter's credential), or k8s.manage in the project that holds the namespace, signed-in user only, acting as itself in the cluster (needs the cluster's relay switch on and the write role: k8s.manage and k8s.exec there) | Reads kubernetes_clusters, settings, tenants<br>Writes k8s_helm_release_sources |  |  | Required<br>`POST /k8s/helm/chart/inspect`<br>`POST /k8s/helm/release/install` | Namespaces of the ProxCenter infrastructure charts are refused.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/helm/releases/[namespace]/[name]` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/helm/releases/[namespace]/[name]/progress` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/helm/releases/[namespace]/[name]/proxmox` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads k8s_infra_bricks, kubernetes_clusters, tenants |  |  |  | Despite the name it calls only the Kubernetes API, not Proxmox.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/helm/releases/[namespace]/[name]/revisions/[revision]` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads kubernetes_clusters, tenants |  |  |  | Decodes the release secret Helm stores in the cluster and masks secret values.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/helm/releases/[namespace]/[name]/rollback` | Phase 3 | k8s.manage on the cluster (acts with ProxCenter's credential), or k8s.manage in the project that holds the namespace, signed-in user only, acting as itself in the cluster (needs the cluster's relay switch on and the write role: k8s.manage and k8s.exec there) | Reads kubernetes_clusters, settings, tenants |  |  | Required<br>`POST /k8s/helm/rollback` | The orchestrator runs helm rollback in the background; the answer is 202 with an operation id.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/helm/releases/[namespace]/[name]/source` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads k8s_helm_release_sources, kubernetes_clusters, tenants |  |  |  | Secret values are masked; the upgrade route puts the real ones back.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/helm/releases/[namespace]/[name]/uninstall` | Phase 3 | k8s.manage on the cluster (acts with ProxCenter's credential), or k8s.manage in the project that holds the namespace, signed-in user only, acting as itself in the cluster (needs the cluster's relay switch on and the write role: k8s.manage and k8s.exec there) | Reads kubernetes_clusters, settings, tenants<br>Writes k8s_helm_release_sources |  |  | Required<br>`POST /k8s/helm/uninstall` | The orchestrator runs helm uninstall in the background; the recorded chart source is deleted as soon as it starts.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/helm/releases/[namespace]/[name]/upgrade` | Phase 3 | k8s.manage on the cluster (acts with ProxCenter's credential), or k8s.manage in the project that holds the namespace, signed-in user only, acting as itself in the cluster (needs the cluster's relay switch on and the write role: k8s.manage and k8s.exec there) | Reads kubernetes_clusters, settings, tenants<br>Writes k8s_helm_release_sources |  |  | Required<br>`POST /k8s/helm/chart/inspect`<br>`POST /k8s/helm/release/upgrade` | Masked values are restored from the current release before sending; namespaces of the ProxCenter infrastructure charts are refused.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/history` | Phase 1 | k8s.view on the cluster; user emails shown only with admin.audit | Reads audit_logs, kubernetes_clusters, tenants |  |  | Optional<br>`GET /k8s/events/settings`<br>`GET /k8s/events?cluster={id}&since={since}&until={until}&limit=5000&namespace={namespace}` | Merges live cluster events and audit rows; the orchestrator adds stored older events and the retention setting.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/infra` | Phase 1 | k8s.view on the cluster | Reads Connection, kubernetes_cluster_nodes, kubernetes_clusters, tenants<br>Writes k8s_csi_identities, k8s_infra_bricks, k8s_policy_settings | `GET /access/acl`<br>`PUT /access/acl`<br>`DELETE /access/roles/PxcCsi`<br>`DELETE /access/users/{pveUser}`<br>`GET /cluster/resources?type=vm` |  | Optional<br>`GET /k8s/helm/bricks`<br>`GET /k8s/helm/operations/{operationId}` | This read finishes pending installs and uninstalls: it can write the database, delete the CSI user and role in Proxmox and change Kyverno objects. The orchestrator only adds operation results and chart versions.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/infra` | Phase 3 | k8s.manage on the cluster; also connection.manage on the Proxmox connection when the CSI driver needs a new Proxmox identity | Reads Connection, k8s_project_namespaces, k8s_projects, kubernetes_cluster_nodes, kubernetes_clusters, tenants<br>Writes k8s_csi_identities, k8s_infra_bricks | `GET /access/acl`<br>`PUT /access/acl`<br>`GET /access/roles`<br>`POST /access/roles`<br>`DELETE /access/roles/PxcCsi`<br>`PUT /access/roles/PxcCsi`<br>`GET /access/users`<br>`POST /access/users`<br>and 7 more |  | Required<br>`POST /k8s/helm/install` | Creates the CSI user, token, role and ACLs in Proxmox, then the orchestrator installs the chart in the background; tenants limited to a virtual datacenter cannot install the CSI driver.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/infra` | Phase 3 | k8s.manage on the cluster | Reads Connection, kubernetes_clusters, tenants<br>Writes k8s_csi_identities, k8s_infra_bricks, k8s_policy_settings | `GET /access/acl`<br>`PUT /access/acl`<br>`DELETE /access/roles/PxcCsi`<br>`DELETE /access/users/{pveUser}` |  | Required<br>`GET /k8s/helm/operations/{id}`<br>`POST /k8s/helm/uninstall` | Waits up to 20 seconds for the uninstall, then answers 202 and leaves the cleanup to the next GET.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/infra/sync` | Phase 1 | k8s.manage on the cluster | Reads Connection, k8s_infra_bricks, kubernetes_cluster_nodes, kubernetes_clusters, tenants<br>Writes k8s_csi_identities | `PUT /access/acl`<br>`GET /cluster/resources?type=vm`<br>`GET /cluster/status` |  |  | Updates node labels and the CSI ACLs in Proxmox; it grants only VMs the deployment recorded or the driver already holds, and returns commands for the others.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/infra/volumes` | Phase 1 | k8s.view on the cluster | Reads k8s_infra_bricks, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/integrations` | Phase 1 | k8s.view on the cluster; a project member learns only whether Kyverno runs | Reads k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/kubeconfig` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants |  |  |  | Returns the cluster's stored credential without contacting the cluster; the export is audited.<br>License gate: kubernetes. |
| POST `k8s/clusters/[id]/kubectl` | Phase 3 | k8s.manage on the cluster (acts with ProxCenter's credential), or k8s.view on the cluster or in a project, signed-in user only, acting as itself (needs the cluster's relay switch on) | Reads kubernetes_clusters, settings, tenants |  |  | Required<br>`POST /k8s/kubectl/run` | The orchestrator runs the kubectl command; every command is audited with its exit code.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/logs` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads kubernetes_clusters, tenants |  |  |  | Returns a tail, not a live stream.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/manifest` | Phase 1 | k8s.manage on the cluster, or in the caller's project that holds the namespace (namespaced kinds only) | Reads kubernetes_clusters, tenants |  |  |  | Returns true secret values; reading a Secret is audited.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/manifest` | Phase 1 | k8s.manage on the cluster (acts with ProxCenter's credential), or k8s.manage in a project, signed-in user only, acting as itself (needs the cluster's relay switch on and the write role) | Reads kubernetes_clusters, settings, tenants |  |  |  | Runs as a dry run unless dryRun is false; each object written gets its own audit row.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/metrics` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/metrics/series` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads k8s_metrics_sources, k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | Prometheus problems answer 200 with an error code.<br>License gate: kubernetes.<br>Also calls: External Prometheus (when set as the source), Kubernetes API. |
| GET `k8s/clusters/[id]/metrics/source` | Phase 1 | k8s.view on the cluster | Reads k8s_metrics_sources, kubernetes_clusters, tenants |  |  |  | The stored token is never returned.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PUT `k8s/clusters/[id]/metrics/source` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants<br>Writes k8s_metrics_sources |  |  |  | Stores the token encrypted; contacts nothing.<br>License gate: kubernetes. |
| DELETE `k8s/clusters/[id]/metrics/source` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants<br>Writes k8s_metrics_sources |  |  |  | License gate: kubernetes. |
| POST `k8s/clusters/[id]/metrics/source/test` | Phase 1 | k8s.manage on the cluster | Reads k8s_metrics_sources, k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | Not audited, because it stores nothing.<br>License gate: kubernetes.<br>Also calls: External Prometheus (when set as the source), Kubernetes API. |
| GET `k8s/clusters/[id]/metrics/top` | Phase 1 | k8s.view on the cluster | Reads k8s_metrics_sources, k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: External Prometheus (when set as the source), Kubernetes API. |
| POST `k8s/clusters/[id]/namespaces` | Phase 1 | k8s.manage on the cluster, or k8s.namespaces in the project named in the body | Reads k8s_projects, k8s_user_access_limits, kubernetes_clusters, settings, tenants, users<br>Writes k8s_project_namespaces, k8s_user_accesses |  |  |  | In a project it also updates the members' personal kubectl accesses and the network isolation in the cluster.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/namespaces/[name]` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads k8s_infra_bricks, k8s_project_namespaces, k8s_projects, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PATCH `k8s/clusters/[id]/namespaces/[name]` | Phase 1 | k8s.manage on the cluster | Reads k8s_project_namespaces, k8s_projects, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/namespaces/[name]` | Phase 1 | k8s.manage on the cluster, or k8s.namespaces in the project that holds the namespace | Reads k8s_projects, kubernetes_clusters, tenants<br>Writes k8s_project_namespaces |  |  |  | Deletes everything in the namespace; protected namespaces answer 409.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/node-backups` | Phase 1 | k8s.view on the cluster and backup.view; VMs filtered by the caller's infrastructure scope | Reads Connection, kubernetes_cluster_nodes, kubernetes_clusters, settings, tenants, vdc_pbs_namespaces, vdc_pbs_pve_storages, vdcs | `GET /cluster/backup`<br>`GET /cluster/resources?type=vm`<br>`Backup Server: GET /admin/datastore`<br>`Backup Server: GET /admin/datastore/{storeName}/namespace`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots`<br>`Backup Server: GET /admin/datastore/{storeName}/snapshots?ns={ns}`<br>`Backup Server: GET /admin/datastore/{store}/groups`<br>`Backup Server: GET /admin/datastore/{store}/groups?ns={ns}` |  |  | PBS results come from a shared cache and may still be loading (pending).<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/node-vms` | Phase 1 | k8s.view on the cluster; VMs filtered by the caller's infrastructure scope | Reads Connection, kubernetes_cluster_nodes, kubernetes_clusters, tenants | `GET /cluster/resources?type=vm` |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/nodes/[node]/cordon` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants |  |  |  | Cordons or uncordons, by the unschedulable flag.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/nodes/[node]/drain` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants |  |  |  | Evicts pods in one bounded pass and reports what remains; a dry run is not audited.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/policies` | Phase 1 | k8s.view on the cluster | Reads k8s_infra_bricks, k8s_policy_settings, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PUT `k8s/clusters/[id]/policies` | Phase 1 | k8s.manage on the cluster | Reads k8s_infra_bricks, kubernetes_clusters, tenants<br>Writes k8s_policy_settings |  |  |  | Writes the policies to the cluster first and saves the settings only if that worked; needs the Kyverno that ProxCenter installed.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/policies/network` | Phase 1 | k8s.view on the cluster; a project member gets only its projects' namespaces | Reads k8s_infra_bricks, k8s_policy_settings, k8s_project_namespaces, k8s_projects, kubernetes_clusters, rbac_user_roles, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/policies/network` | Phase 1 | k8s.view on the cluster or in a project, and to write: k8s.manage on the cluster, or k8s.namespaces in the project that holds the namespace | Reads k8s_project_namespaces, k8s_projects, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/policies/network` | Phase 1 | k8s.view on the cluster or in a project, and to write: k8s.manage on the cluster, or k8s.namespaces in the project that holds the namespace | Reads kubernetes_clusters, tenants |  |  |  | Takes the target in the request body; removes only policies ProxCenter wrote.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/policies/violations` | Phase 1 | k8s.view on the cluster; a project member gets only its projects' namespaces | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/projects` | Phase 1 | k8s.view on the cluster (all projects, with member counts), or the caller's own projects only | Reads k8s_infra_bricks, k8s_policy_settings, k8s_project_namespaces, k8s_projects, kubernetes_clusters, rbac_user_roles, settings, tenants |  |  |  | License gate: kubernetes. |
| POST `k8s/clusters/[id]/projects` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants<br>Writes k8s_projects |  |  |  | License gate: kubernetes. |
| PATCH `k8s/clusters/[id]/projects/[projectId]` | Phase 1 | k8s.manage on the cluster | Reads k8s_project_namespaces, kubernetes_clusters, tenants<br>Writes k8s_projects |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/projects/[projectId]` | Phase 1 | k8s.manage on the cluster | Reads k8s_project_namespaces, k8s_user_access_limits, kubernetes_clusters, settings, tenants, users<br>Writes k8s_projects, k8s_user_accesses, rbac_user_permissions, rbac_user_roles |  |  |  | Also deletes the role assignments scoped to the project; its namespaces stay.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/projects/[projectId]/isolation` | Phase 1 | k8s.manage on the cluster, or k8s.namespaces in this project | Reads k8s_project_namespaces, k8s_projects, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/projects/[projectId]/namespaces` | Phase 1 | k8s.manage on the cluster | Reads k8s_projects, k8s_user_access_limits, kubernetes_clusters, settings, tenants, users<br>Writes k8s_project_namespaces, k8s_user_accesses |  |  |  | Also raises the namespace's Pod Security level and updates the members' personal kubectl accesses in the cluster.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/projects/[projectId]/namespaces` | Phase 1 | k8s.manage on the cluster | Reads k8s_projects, k8s_user_access_limits, kubernetes_clusters, settings, tenants, users<br>Writes k8s_project_namespaces, k8s_user_accesses |  |  |  | Takes the namespace in the request body; the namespace stays in the cluster.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PATCH `k8s/clusters/[id]/projects/exposure` | Phase 1 | k8s.manage on the cluster | Reads k8s_infra_bricks, tenants<br>Writes k8s_policy_settings, kubernetes_clusters |  |  |  | Updates the Kyverno rule in the cluster first; if that fails nothing is saved.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/pull-secrets` | Phase 1 | k8s.manage on the cluster | Reads container_registries, kubernetes_clusters, tenants |  |  |  | Copies the registry's stored credentials into the cluster.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/pull-secrets` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/relay` | Phase 1 | signed-in user with k8s.view on the cluster or in a project, own token only; k8s.manage on the cluster also lists every token | Reads k8s_relay_tokens, k8s_user_access_limits, kubernetes_clusters, settings, tenants, users |  |  |  | License gate: kubernetes. |
| POST `k8s/clusters/[id]/relay` | Phase 1 | signed-in user with k8s.view on the cluster or in a project, two-factor on, who enters password and code again | Reads k8s_user_access_limits, kubernetes_clusters, tenants, tls_certificates<br>Writes k8s_relay_tokens, login_throttles, settings, user_totp_recovery_codes, users |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Issuing the token is database work only and the orchestrator call just ends calls on the replaced token, but the relay that the token opens runs in the orchestrator, so tokens are useless until Phase 3.<br>License gate: kubernetes. |
| DELETE `k8s/clusters/[id]/relay` | Phase 1 | signed-in user with k8s.view on the cluster or in a project, own token; k8s.manage on the cluster for another user's | Reads kubernetes_clusters, tenants, users<br>Writes k8s_relay_tokens |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Revokes in the database; the orchestrator call only ends open calls and its failure is ignored.<br>License gate: kubernetes. |
| GET `k8s/clusters/[id]/relay/sessions` | Phase 1 | k8s.manage on the cluster | Reads k8s_relay_streams, k8s_relay_tokens, kubernetes_clusters, tenants |  |  |  | No Node code writes k8s_relay_streams, so open calls appear only when the orchestrator relay runs.<br>License gate: kubernetes. |
| DELETE `k8s/clusters/[id]/relay/sessions/[tokenId]` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants, users<br>Writes k8s_relay_tokens |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | Revokes in the database; the orchestrator call only ends open calls and its failure is ignored.<br>License gate: kubernetes. |
| PATCH `k8s/clusters/[id]/relay/settings` | Phase 1 | k8s.manage on the cluster | Reads tenants<br>Writes k8s_relay_tokens, kubernetes_clusters |  |  | Optional<br>`POST ORCH/api/v1/k8s/relay/revoke` | The same switch lets project members apply YAML and use Helm as themselves, so it matters in Phase 1; the orchestrator call only ends open calls when turned off.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/resources` | Phase 1 | k8s.view on the cluster; a project member gets only its projects' namespaces and no cluster-wide kinds except Namespace | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/revisions` | Phase 1 | k8s.view on the cluster, or in the caller's project that holds the namespace | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/shells` | Phase 1 | k8s.exec on the cluster, or in the caller's project that holds the namespace; the platform pod-access switch must be on; namespaces the caller may not use are left out | Reads kubernetes_clusters, settings, tenants |  |  |  | Always answers 200, even when every namespace is refused; runs a test command once per image.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/topology` | Phase 1 | k8s.view on the cluster; Proxmox VMs filtered by the caller's infrastructure scope | Reads Connection, kubernetes_cluster_nodes, kubernetes_clusters, tenants | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/lxc/{vmid}/config`<br>`GET /nodes/{node}/qemu/{vmid}/config` |  | Optional<br>`GET /k8s/events?cluster={id}&since={since}&until={until}&limit=5000&namespace={namespace}` | The orchestrator adds warning counts for the last hour. Reads the config of up to 1,000 VMs to match them to nodes.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/traffic` | Phase 1 | k8s.view on the cluster | Reads k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | Reads Hubble flows with gRPC over a Kubernetes port-forward, and Istio metrics from the in-cluster Prometheus.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/traffic/policy` | Phase 1 | k8s.view on the cluster | Reads k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | Reads Hubble flows with gRPC over a Kubernetes port-forward, and Istio metrics from the in-cluster Prometheus.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/traffic/policy` | Phase 1 | k8s.manage on the cluster | Reads k8s_project_namespaces, kubernetes_clusters, tenants |  |  |  | Computes the suggestion again before writing it.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/traffic/policy` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, tenants |  |  |  | Removes only policies ProxCenter wrote.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/upgrade` | Phase 3 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  | Required<br>`GET /k8s/provision/{runId}` | The running version comes from the orchestrator; available releases are read from the internet and cached for an hour.<br>License gate: kubernetes.<br>Also calls: GitHub git tags of k3s and RKE2, pkgs.k8s.io apt index (kubeadm). |
| POST `k8s/clusters/[id]/upgrade` | Phase 3 | k8s.provision held globally in the tenant | Reads kubernetes_clusters, tenants |  |  | Required<br>`GET /k8s/provision/{runId}`<br>`POST /k8s/provision/{runId}/upgrade` | The orchestrator upgrades the nodes one by one over SSH in the background; the workers GET follows it.<br>License gate: kubernetes. |
| GET `k8s/clusters/[id]/user-access` | Phase 1 | signed-in user with k8s.view on the cluster or in a project, own access only; k8s.manage on the cluster also lists every access | Reads k8s_user_access_limits, kubernetes_clusters, settings, tenants, users<br>Writes k8s_user_accesses |  |  |  | For a cluster manager this read also cleans up expired accesses, writing to the database and the cluster.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/user-access` | Phase 1 | signed-in user with k8s.view on the cluster or in a project, two-factor on, who enters password and code again | Reads k8s_user_access_limits, kubernetes_clusters, settings, tenants<br>Writes k8s_user_accesses, login_throttles, user_totp_recovery_codes, users |  |  |  | Creates a service account and token in the cluster and returns the kubeconfig once.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/user-access` | Phase 1 | signed-in user with k8s.view on the cluster or in a project, own access; k8s.manage on the cluster for another user's | Reads k8s_user_access_limits, kubernetes_clusters, settings, tenants, users<br>Writes k8s_user_accesses |  |  |  | A cluster that does not answer leaves the revocation pending for a background retry.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/user-access/limits` | Phase 1 | k8s.manage on the cluster | Reads k8s_user_access_limits, kubernetes_clusters, tenants, user_tenants, users |  |  |  | License gate: kubernetes. |
| PUT `k8s/clusters/[id]/user-access/limits` | Phase 1 | k8s.manage on the cluster | Reads kubernetes_clusters, settings, tenants, users<br>Writes k8s_user_access_limits, k8s_user_accesses |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PATCH `k8s/clusters/[id]/user-access/settings` | Phase 1 | k8s.manage on the cluster | Reads k8s_user_access_limits, settings, tenants, users<br>Writes k8s_user_accesses, kubernetes_clusters |  |  |  | Turning it off removes every personal access from the cluster.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/velero` | Phase 1 | k8s.view on the cluster and backup.view | Reads backup_targets, kubernetes_clusters, tenants<br>Writes k8s_velero_settings |  |  | Optional<br>`GET /k8s/helm/operations/{operationId}` | This read records the result of a pending install and forgets a Velero that is gone; the orchestrator is asked only while an install runs.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PUT `k8s/clusters/[id]/velero` | Phase 3 | k8s.manage on the cluster and also held globally, and backup.view | Reads backup_targets, k8s_project_namespaces, k8s_projects, kubernetes_clusters, tenants<br>Writes k8s_velero_settings |  |  | Required<br>`POST /k8s/helm/install`<br>`GET /k8s/helm/operations/{operationId}` | Writes the S3 secret in the cluster, then the orchestrator installs the chart in the background.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/velero/backups` | Phase 1 | k8s.manage on the cluster and backup.view | Reads kubernetes_clusters, tenants |  |  |  | Works only on a Velero that ProxCenter installed, and that install is Phase 3.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/velero/backups` | Phase 1 | k8s.manage on the cluster and backup.delete | Reads kubernetes_clusters, tenants |  |  |  | Asks Velero to delete the backup and its stored data; works only on a Velero that ProxCenter installed, and that install is Phase 3.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/velero/restores` | Phase 1 | k8s.manage on the cluster and backup.restore | Reads kubernetes_clusters, tenants |  |  |  | Works only on a Velero that ProxCenter installed, and that install is Phase 3.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| PUT `k8s/clusters/[id]/velero/schedules` | Phase 1 | k8s.manage on the cluster and backup.view | Reads kubernetes_clusters, tenants |  |  |  | Works only on a Velero that ProxCenter installed, and that install is Phase 3.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| DELETE `k8s/clusters/[id]/velero/schedules` | Phase 1 | k8s.manage on the cluster and backup.view | Reads kubernetes_clusters, tenants |  |  |  | Needs backup.view, not backup.delete; works only on a Velero that ProxCenter installed, and that install is Phase 3.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/vulnerabilities` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/vulnerabilities/[namespace]/[name]` | Phase 1 | k8s.view on the cluster | Reads kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/[id]/workers` | Phase 3 | k8s.view on the cluster | Reads k8s_infra_bricks, kubernetes_clusters, tenants<br>Writes kubernetes_cluster_nodes |  |  | Required<br>`GET /k8s/provision/{runId}`<br>`GET /k8s/provision/{runId}/logs?limit=300`<br>`POST /rules`<br>`DELETE /rules/{id}`<br>`GET /rules?source=stored` | Once a worker change has completed, this read updates the node mapping, deletes the Node objects of removed workers and rewrites the DRS rules.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/[id]/workers` | Phase 3 | k8s.provision held globally in the tenant, plus vm.create to add and vm.delete to remove, on the cluster's Proxmox connection | Reads Connection, kubernetes_clusters, tenants | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/qemu/{vmid}/config`<br>`GET /nodes/{node}/storage` |  | Required<br>`GET /k8s/provision/{runId}`<br>`POST /k8s/provision/{runId}/workers` | Node only checks the VMs; the orchestrator creates or destroys them in the background. Tenants limited to a virtual datacenter are refused.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/clusters/counts` | Phase 1 | k8s.view on at least one cluster; results filtered to the clusters the caller may view | Reads kubernetes_clusters, tenants |  |  |  | Clusters known to be down are not contacted.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/provision` | Phase 3 | k8s.provision held globally in the tenant, and vm.create on the Proxmox connection; also connection.manage there when the CSI driver is chosen | Reads Connection, kubernetes_clusters, tenants<br>Writes k8s_infra_bricks | `GET /cluster/resources?type=vm`<br>`GET /nodes/{node}/storage` |  | Required<br>`POST /k8s/provision` | The orchestrator builds the VMs in the background; X-Idempotency-Key makes a retry find its run. Tenants limited to a virtual datacenter are refused.<br>License gate: kubernetes. |
| GET `k8s/clusters/provision/[runId]` | Phase 3 | k8s.provision held globally in the tenant | Reads tenants |  |  | Required<br>`GET /k8s/provision/{runId}` | Returns the new cluster's admin kubeconfig to a browser session without an audit row; API tokens get the nodes only.<br>License gate: kubernetes. |
| GET `k8s/clusters/provision/[runId]/logs` | Phase 3 | k8s.provision held globally in the tenant | Reads tenants |  |  | Required<br>`GET /k8s/provision/{runId}/logs`<br>`GET /k8s/provision/{runId}/logs?limit={limit}` | Node does not check that the run belongs to the caller's tenant; it relies on the orchestrator and the tenant header.<br>License gate: kubernetes. |
| POST `k8s/clusters/provision/[runId]/register` | Phase 3 | k8s.provision held globally in the tenant | Reads Connection, k8s_project_namespaces, k8s_projects, kubernetes_objects, provisioning_runs, tenants<br>Writes k8s_csi_identities, k8s_infra_bricks, kubernetes_cluster_nodes, kubernetes_clusters | `GET /access/acl`<br>`PUT /access/acl`<br>`GET /access/roles`<br>`POST /access/roles`<br>`PUT /access/roles/PxcCsi`<br>`GET /access/users`<br>`POST /access/users`<br>`DELETE /access/users/{pveUser}/token/csi`<br>and 4 more |  | Required<br>`POST /k8s/helm/install`<br>`GET /k8s/provision/{runId}`<br>`POST /k8s/provision/{runId}/recover`<br>`POST /rules`<br>`DELETE /rules/{id}`<br>and 1 more | Registers a finished run and starts its CSI and MetalLB charts, which can create the Proxmox identity; safe to repeat. It uses a database lock shared with the orchestrator.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| POST `k8s/clusters/validate` | Phase 1 | k8s.manage held globally in the tenant | Reads tenants |  |  |  | Contacts the API server named in the submitted kubeconfig; stores nothing and is not audited.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/fleet/problems` | Phase 3 | k8s.view on at least one cluster; results filtered to the clusters the caller may view | Reads kubernetes_clusters, tenants |  |  | Required<br>`GET /k8s/fleet/problems?clusters={ids}` | The data comes from the orchestrator's periodic sweep of the clusters.<br>License gate: kubernetes. |
| GET `k8s/fleet/search` | Phase 3 | k8s.view on at least one cluster; results filtered to the clusters the caller may view | Reads kubernetes_clusters, tenants |  |  | Required<br>`GET /k8s/fleet/search?clusters={ids}&q={q}&limit={limit}&kind={kind}` | The data comes from the orchestrator's periodic sweep of the clusters.<br>License gate: kubernetes. |
| GET `k8s/fleet/summary` | Phase 3 | k8s.view on at least one cluster; results filtered to the clusters the caller may view | Reads kubernetes_clusters, tenants |  |  | Required<br>`GET /k8s/fleet/summary?clusters={ids}` | The data comes from the orchestrator's periodic sweep of the clusters.<br>License gate: kubernetes. |
| GET `k8s/node-quota` | Phase 3 | k8s.view on at least one cluster; the figures only for the provider tenant with admin.settings, others get only whether the license is full | Reads kubernetes_clusters, kubernetes_objects, provisioning_runs |  |  | Required | It makes no orchestrator call but counts from two tables the orchestrator owns, and answers 503 without them; it exists only for the license quota, so it may be dropped.<br>License gate: kubernetes. |
| GET `k8s/projects` | Phase 1 | k8s.view on at least one cluster; results filtered to clusters the caller views whole | Reads k8s_project_namespaces, k8s_projects, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes. |
| GET `k8s/registries` | Phase 1 | k8s.view on at least one whole cluster (project members are refused) | Reads container_registries, tenants |  |  |  | License gate: kubernetes. |
| POST `k8s/registries` | Phase 1 | k8s.manage held globally in the tenant | Reads Connection, tenants<br>Writes container_registries |  |  |  | Saves the registry even when the check that follows fails.<br>License gate: kubernetes.<br>Also calls: container registry. |
| PATCH `k8s/registries/[id]` | Phase 1 | k8s.manage held globally in the tenant | Reads Connection, tenants<br>Writes container_registries |  |  |  | Saves first, then checks the registry; the stored secret is kept only for the same registry address and TLS settings.<br>License gate: kubernetes.<br>Also calls: container registry. |
| DELETE `k8s/registries/[id]` | Phase 1 | k8s.manage held globally in the tenant | Reads tenants<br>Writes container_registries |  |  |  | Pull secrets already written to clusters stay there.<br>License gate: kubernetes. |
| POST `k8s/registries/[id]/check` | Phase 1 | k8s.manage held globally in the tenant | Reads Connection, tenants<br>Writes container_registries |  |  |  | License gate: kubernetes.<br>Also calls: container registry. |
| GET `k8s/registries/[id]/pull-secrets` | Phase 1 | k8s.view on at least one whole cluster (project members are refused); clusters filtered to those the caller may view | Reads container_registries, kubernetes_clusters, tenants |  |  |  | License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/registries/[id]/repositories` | Phase 1 | k8s.view on at least one whole cluster (project members are refused) | Reads Connection, container_registries, tenants |  |  |  | Up to 1,000 repositories, read page by page.<br>License gate: kubernetes.<br>Also calls: container registry. |
| GET `k8s/registries/[id]/tags` | Phase 1 | k8s.view on at least one whole cluster (project members are refused) | Reads Connection, container_registries, tenants |  |  |  | License gate: kubernetes.<br>Also calls: container registry. |
| GET `k8s/registries/[id]/usage` | Phase 1 | k8s.view on at least one whole cluster (project members are refused); clusters filtered to those the caller may view | Reads container_registries, kubernetes_clusters, tenants |  |  |  | Scans the workloads of every cluster in the tenant and caches the result for 30 seconds, then filters it.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |
| GET `k8s/settings` | Phase 3 | admin.settings.view held globally, provider tenant only (others get 404) |  |  |  | Required<br>`GET /k8s/provision/settings` | Deployment limits are kept in the orchestrator.<br>License gate: kubernetes. |
| PUT `k8s/settings` | Phase 3 | admin.settings held globally, provider tenant only (others get 404) |  |  |  | Required<br>`GET /k8s/provision/settings`<br>`PUT /k8s/provision/settings` | Deployment limits are kept and checked in the orchestrator.<br>License gate: kubernetes. |
| GET `k8s/settings/audit` | Phase 1 | admin.settings.view held globally, provider tenant only (others get 404) | Reads settings |  |  |  | License gate: kubernetes. |
| PUT `k8s/settings/audit` | Phase 1 | admin.settings held globally, provider tenant only (others get 404) | Writes settings |  |  |  | Clears the in-memory cache of cluster audits.<br>License gate: kubernetes. |
| GET `k8s/settings/events` | Phase 3 | admin.settings.view held globally, provider tenant only (others get 404) |  |  |  | Required<br>`GET /k8s/events/settings` | License gate: kubernetes. |
| PUT `k8s/settings/events` | Phase 3 | admin.settings held globally, provider tenant only (others get 404) |  |  |  | Required<br>`GET /k8s/events/settings`<br>`PUT /k8s/events/settings` | License gate: kubernetes. |
| GET `k8s/settings/monitoring` | Phase 3 | admin.settings.view held globally, provider tenant only (others get 404) |  |  |  | Required<br>`GET /k8s/fleet/settings` | License gate: kubernetes. |
| PUT `k8s/settings/monitoring` | Phase 3 | admin.settings held globally, provider tenant only (others get 404) |  |  |  | Required<br>`GET /k8s/fleet/settings`<br>`PUT /k8s/fleet/settings` | License gate: kubernetes. |
| GET `k8s/settings/pod-access` | Phase 1 | admin.settings.view held globally, provider tenant only (others get 404) | Reads settings |  |  |  | License gate: kubernetes. |
| PUT `k8s/settings/pod-access` | Phase 1 | admin.settings held globally, provider tenant only (others get 404) | Reads k8s_user_access_limits, kubernetes_clusters, users<br>Writes k8s_user_accesses, settings |  |  |  | A change also updates every personal kubectl access in every cluster before answering.<br>License gate: kubernetes.<br>Also calls: Kubernetes API. |

## ProxCenter high availability

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `ha/cluster` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`GET {ORCHESTRATOR_URL}/api/v1/ha/cluster` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability. Deliberately has no license check. |
| GET `ha/config` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`GET {ORCHESTRATOR_URL}/api/v1/ha/config` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability. Deliberately has no license check. |
| PUT `ha/config` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`PUT {ORCHESTRATOR_URL}/api/v1/ha/config` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| POST `ha/deploy` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/deploy` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability. An empty body is accepted as a retry.<br>License gate: control_plane_ha. |
| GET `ha/deploy/status` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`GET {ORCHESTRATOR_URL}/api/v1/ha/deploy/status` | Server-sent event stream passed through from the orchestrator.<br>License gate: control_plane_ha. |
| GET `ha/images` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`GET {ORCHESTRATOR_URL}/api/v1/ha/images` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability. |
| POST `ha/images/update` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/images/update` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| POST `ha/maintenance/[node]` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/maintenance/{node}` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| DELETE `ha/maintenance/[node]` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`DELETE {ORCHESTRATOR_URL}/api/v1/ha/maintenance/{node}` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| POST `ha/pause` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/pause` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| POST `ha/reinit/[node]` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/reinit/{node}` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability. Can take up to five minutes.<br>License gate: control_plane_ha. |
| POST `ha/resume` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/resume` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| POST `ha/security-upgrade` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/security-upgrade` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| POST `ha/switchover` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/switchover` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| PUT `ha/sync-mode` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`PUT {ORCHESTRATOR_URL}/api/v1/ha/sync-mode` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |
| POST `ha/validate` | Phase 3 | admin.settings, provider tenant only |  |  |  | Required<br>`POST {ORCHESTRATOR_URL}/api/v1/ha/validate` | Plain proxy to the orchestrator, which owns ProxCenter's own high availability.<br>License gate: control_plane_ha. |

## Orchestrator

| Route | Phase | Permission | Database tables | Proxmox calls | SSH commands | Orchestrator | Notes |
|---|---|---|---|---|---|---|---|
| GET `orchestrator/alerts` | Phase 3 | connection.view (any scope); results filtered by tenant, alert-rule owner, vDC pool and infrastructure scope; Kubernetes alerts need k8s.view on the cluster | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs<br>Writes alert_silences | `GET /pools/{poolName}` |  | Required<br>`GET /alerts?connection_id={connectionId}&status={status}&limit=500&offset={offset}` | Pages through active, acknowledged and resolved alerts, adds local silences, and also deletes expired silences in the background.<br>License gate: kubernetes. |
| DELETE `orchestrator/alerts` | Phase 3 | alerts.manage; non-provider tenants must name a connection they can reach; tenants and scoped provider users clear only the alerts they can see | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /pools/{poolName}` |  | Required<br>`DELETE /alerts`<br>`DELETE /alerts/{id}`<br>`POST /alerts/{id}/resolve`<br>`DELETE /alerts?connection_id={connectionId}`<br>`GET /alerts?connection_id={connectionId}&status=active&limit=500` | Near duplicate of DELETE alerts/clear; an unrestricted provider user who names no connection clears the whole fleet in one call.<br>License gate: kubernetes. |
| GET `orchestrator/alerts/[id]` | Phase 3 | alerts.view; 404 unless the alert is visible to the caller (tenant, alert-rule owner, vDC pool and infrastructure scope; Kubernetes alerts need k8s.view on the cluster) | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /pools/{poolName}` |  | Required<br>`GET /alerts/{id}` | Every error, including an orchestrator outage, is answered as 404.<br>License gate: kubernetes. |
| DELETE `orchestrator/alerts/[id]` | Phase 3 | alerts.manage; 404 unless the alert is visible to the caller (tenant, alert-rule owner, vDC pool and infrastructure scope; Kubernetes alerts need k8s.view on the cluster) | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /pools/{poolName}` |  | Required<br>`DELETE /alerts/{id}`<br>`GET /alerts/{id}` | An alert attached to an incident answers 409, and only the provider tenant is told an incident is the reason.<br>License gate: kubernetes. |
| POST `orchestrator/alerts/[id]/acknowledge` | Phase 3 | alerts.manage; 404 unless the alert is visible to the caller (tenant, alert-rule owner, vDC pool and infrastructure scope; Kubernetes alerts need k8s.view on the cluster) | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /pools/{poolName}` |  | Required<br>`GET /alerts/{id}`<br>`POST /alerts/{id}/acknowledge` | The acknowledging name comes from the session, not from the request body.<br>License gate: kubernetes. |
| POST `orchestrator/alerts/[id]/resolve` | Phase 3 | alerts.manage; 404 unless the alert is visible to the caller (tenant, alert-rule owner, vDC pool and infrastructure scope; Kubernetes alerts need k8s.view on the cluster) | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /pools/{poolName}` |  | Required<br>`GET /alerts/{id}`<br>`POST /alerts/{id}/resolve` | License gate: kubernetes. |
| GET `orchestrator/alerts/active` | Phase 3 | alerts.view; results filtered by tenant, alert-rule owner, vDC pool and infrastructure scope; Kubernetes alerts need k8s.view on the cluster | Reads Connection, alert_rule_owners, alert_silences, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets and 1 more | `GET /pools/{poolName}` |  | Required<br>`GET /alerts/active`<br>`GET /alerts/active?connection_id={connectionId}` | Silenced alerts are removed using the local alert_silences table; a refused or timed-out orchestrator returns an empty list.<br>License gate: kubernetes. |
| POST `orchestrator/alerts/backup-coverage/check` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`POST /alerts/backup-coverage/check` | Starts a background pass in the orchestrator; without ORCHESTRATOR_URL it does nothing and answers 202 with started false. |
| DELETE `orchestrator/alerts/clear` | Phase 3 | alerts.manage; connection must be reachable by the tenant; tenants and scoped provider users clear only the alerts they can see | Reads Connection, alert_rule_owners, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /pools/{poolName}` |  | Required<br>`GET /alerts/active`<br>`DELETE /alerts/{id}`<br>`POST /alerts/{id}/resolve`<br>`DELETE /alerts?connection_id={connectionId}`<br>`GET /alerts?connection_id={connectionId}&status=active&limit=500` | Tenants delete their visible alerts one by one, scoped provider users resolve theirs one by one, and only an unrestricted provider user uses the bulk clear per connection.<br>License gate: kubernetes. |
| POST `orchestrator/alerts/events` | Phase 3 | alerts.manage; events are kept only if the caller could read them with connection.view in its tenant, vDC and infrastructure scope | Reads Connection, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs | `GET /pools/{poolName}` |  | Required<br>`POST /alerts/events` | The browser relays Proxmox events so the orchestrator can apply alert rules; events outside the scope are dropped silently. |
| GET `orchestrator/alerts/rules` | Phase 3 | connection.view (any scope); results filtered by rule owner, vDC connections and infrastructure scope | Reads alert_rule_owners |  |  | Required<br>`GET /alerts/rules` | A refused or timed-out orchestrator returns an empty list. |
| POST `orchestrator/alerts/rules` | Phase 3 | alerts.manage (any scope); connection must be reachable by the tenant | Reads Connection, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs<br>Writes alert_rule_owners |  |  | Required<br>`POST /alerts/rules` | Picks the connection for a tenant that has exactly one, pins node_pattern to its vDC nodes, and records the rule owner locally. |
| GET `orchestrator/alerts/rules/[id]` | Phase 3 | connection.view (any scope); rule must be owned by the tenant (rules without a recorded owner belong to the provider) | Reads alert_rule_owners |  |  | Required<br>`GET /alerts/rules/{id}` | Unlike the rule list, it does not apply the infrastructure scope. |
| PUT `orchestrator/alerts/rules/[id]` | Phase 3 | alerts.manage (any scope); rule must be owned by the tenant (rules without a recorded owner belong to the provider) | Reads alert_rule_owners, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets, vdcs |  |  | Required<br>`GET /alerts/rules/{id}`<br>`PUT /alerts/rules/{id}` | For tenants node_pattern is rewritten to their vDC nodes; a changed connection_id is not checked against the tenant. |
| DELETE `orchestrator/alerts/rules/[id]` | Phase 3 | alerts.manage (any scope); rule must be owned by the tenant (rules without a recorded owner belong to the provider) | Writes alert_rule_owners |  |  | Required<br>`DELETE /alerts/rules/{id}`<br>`GET /alerts/rules/{id}` |  |
| POST `orchestrator/alerts/rules/[id]/toggle` | Phase 3 | alerts.manage (any scope); rule must be owned by the tenant (rules without a recorded owner belong to the provider) | Reads alert_rule_owners |  |  | Required<br>`POST /alerts/rules/{id}/toggle` |  |
| GET `orchestrator/alerts/summary` | Phase 3 | connection.view (any scope); counts cover only alerts visible to the caller | Reads Connection, alert_rule_owners, alert_silences, kubernetes_clusters, storage_policies, vdc_iso_libraries, vdc_nodes, vdc_pbs_namespaces, vdc_shared_bridges, vdc_storage_policies, vdc_storages, vdc_vnets and 1 more | `GET /pools/{poolName}` |  | Required<br>`GET /alerts?status={status}&limit=500&offset={offset}` | Counts are recomputed here from the full alert feed, not read from the orchestrator summary.<br>License gate: kubernetes. |
| GET `orchestrator/ceph/[connectionId]/history` | Phase 3 | connection.view on the connection; IaaS tenants get 404; connection must be reachable by the tenant |  |  |  | Required<br>`GET /ceph/{connectionId}/history?from={from}&to={to}&step={step}&top={top}&osds={osds}&osd_io=1` | Enterprise edition only: any other edition gets 404 before the orchestrator is called.<br>License gate: any Enterprise edition. |
| GET `orchestrator/drs/check-migration/[vmid]` | Phase 3 | automation.view, global grant; connection must be reachable by the tenant |  |  |  | Required<br>`GET /drs/check-migration/{vmid}?connection_id={connectionId}&node={node}&type={type}&target_node={targetNode}` | On any orchestrator error it answers that the migration is possible and safe, without having checked. |
| POST `orchestrator/drs/enforce-rules` | Phase 3 | automation.execute, global grant, provider tenant only |  |  |  | Required<br>`POST /drs/enforce-rules` | Starts migrations across the whole fleet. |
| POST `orchestrator/drs/evaluate` | Phase 3 | automation.execute, global grant |  |  |  | Required<br>`POST /drs/evaluate` | Evaluates the whole fleet but has no provider-tenant check and writes no audit row. |
| GET `orchestrator/drs/migrations` | Phase 3 | automation.view, global grant; results filtered by tenant connections |  |  |  | Required<br>`GET /drs/migrations`<br>`GET /drs/migrations/active`<br>`GET /drs/migrations?limit={limit}` | Rows without a connection are shown to every tenant, and any error returns an empty list. |
| GET `orchestrator/drs/migrations/[id]/progress` | Phase 3 | automation.view, global grant; 404 if the migration belongs to a connection outside the tenant |  |  |  | Required<br>`GET /drs/migrations`<br>`GET /drs/migrations/{id}/progress` | The tenant check is skipped when the migration is not in the list or the list call fails. |
| GET `orchestrator/drs/recommendations` | Phase 3 | automation.view, global grant; results filtered to connections the tenant owns | Reads Connection |  |  | Required<br>`GET /drs/recommendations`<br>`GET /drs/recommendations?validate=true` | Any error returns an empty list, and rows without a connection are shown to every tenant. |
| POST `orchestrator/drs/recommendations` | Phase 3 | automation.manage, global grant |  |  |  | Required<br>`POST /drs/evaluate` | Same call as POST drs/evaluate under a different permission, also with no provider-tenant check and no audit row. |
| POST `orchestrator/drs/recommendations/[id]/[action]` | Phase 3 | vm.migrate for execute, automation.manage for approve and reject, global grant; recommendation must be on a connection the tenant owns | Reads Connection |  |  | Required<br>`GET /drs/migrations/active`<br>`GET /drs/recommendations`<br>`POST /drs/recommendations/{id}/approve`<br>`POST /drs/recommendations/{id}/execute`<br>`POST /drs/recommendations/{id}/reject`<br>and 1 more | Execute answers 429 when active migrations reach the configured limit (default 2); an unknown recommendation id is passed to the orchestrator. |
| GET `orchestrator/drs/rules` | Phase 3 | automation.view (any scope); results filtered to connections the tenant owns | Reads Connection |  |  | Required<br>`GET /rules` | Any error returns an empty list. |
| POST `orchestrator/drs/rules` | Phase 3 | automation.manage (any scope); connection must be owned by the tenant | Reads Connection |  |  | Required<br>`POST /rules` | The rule id is always generated here so a posted id cannot overwrite another rule. |
| PUT `orchestrator/drs/rules/[id]` | Phase 3 | automation.manage (any scope); rule must be on a connection the tenant owns; rules without a connection are provider only; a new connection must be owned too | Reads Connection |  |  | Required<br>`GET /rules`<br>`PUT /rules/{id}` |  |
| DELETE `orchestrator/drs/rules/[id]` | Phase 3 | automation.manage (any scope); rule must be on a connection the tenant owns; rules without a connection are provider only | Reads Connection |  |  | Required<br>`GET /rules`<br>`DELETE /rules/{id}` |  |
| POST `orchestrator/drs/rules/[id]/enforce` | Phase 3 | automation.execute, global grant; rule must be on a connection the tenant owns; rules without a connection are provider only | Reads Connection |  |  | Required<br>`POST /drs/enforce-rules`<br>`GET /rules` | Starts migrations. |
| GET `orchestrator/drs/settings` | Phase 3 | automation.view (any scope) | Reads settings |  |  | Required<br>`GET /drs/settings` | Only max_pending_recommendations is stored locally; on any orchestrator error the built-in defaults are returned as if they were the real settings. |
| PUT `orchestrator/drs/settings` | Phase 3 | automation.manage (any scope), provider tenant only | Writes settings |  |  | Required<br>`PUT /drs/settings` | max_pending_recommendations is saved locally before the orchestrator call, so it persists even when that call fails. |
| GET `orchestrator/drs/status` | Phase 3 | automation.view, global grant; counts filtered by tenant connections, guest and node rows also by the connection.view infrastructure scope |  |  |  | Required<br>`GET /drs/migrations/active`<br>`GET /drs/recommendations`<br>`GET /drs/status` | On any error it reports DRS as disabled. |
| GET `orchestrator/health` | Phase 3 | signed-in user, no permission check |  |  |  | Required<br>`GET /health` | Relays the orchestrator health; when it cannot be reached it returns an offline status with HTTP 200. |
| GET `orchestrator/host-drains` | Phase 3 | tasks.view; results filtered to clusters the tenant owns and to node.view on every drained node |  |  |  | Required<br>`GET ORCH/api/v1/host-drains`<br>`GET ORCH/api/v1/host-drains?connection_id={connectionId}` |  |
| POST `orchestrator/host-drains` | Phase 3 | node.manage on every drained node; node.manage on every imposed target node; vm.migrate on every guest the drain moves; only tenants that own the cluster (provider or MSP) | Reads Connection, ManagedHost | `GET /cluster/resources` |  | Required<br>`POST ORCH/api/v1/host-drains` | Long-running work in the orchestrator; when entering maintenance the decrypted SSH credentials are sent in the request body. |
| GET `orchestrator/host-drains/[id]` | Phase 3 | tasks.view, plus node.view on every drained node; only tenants that own the cluster (provider or MSP) |  |  |  | Required<br>`GET ORCH/api/v1/host-drains/{id}` |  |
| POST `orchestrator/host-drains/[id]/cancel` | Phase 3 | node.manage on every drained node; only tenants that own the cluster (provider or MSP) |  |  |  | Required<br>`GET ORCH/api/v1/host-drains/{id}`<br>`POST ORCH/api/v1/host-drains/{id}/cancel` | The permission is checked after the drain is read; migrations already running are left to finish. |
| POST `orchestrator/host-drains/plan` | Phase 3 | node.view on every drained node; node.manage on every imposed target node; vm.migrate on every guest the drain moves; only tenants that own the cluster (provider or MSP) | Reads Connection | `GET /cluster/resources` |  | Required<br>`POST ORCH/api/v1/host-drains/plan` | Dry run; target nodes the caller cannot manage are excluded, checked against the live cluster. |
| GET `orchestrator/jobs` | Phase 1 | tasks.view; non-provider results filtered by tenant connections, host drains by node.view, IaaS tenants see only their own hypervisor migrations | Reads Connection, migration_jobs |  |  | Optional<br>`GET ORCH/api/v1/drs/migrations/active`<br>`GET ORCH/api/v1/drs/migrations/{id}/progress`<br>`GET ORCH/api/v1/drs/migrations?limit=50`<br>`GET ORCH/api/v1/host-drains?limit=50`<br>`GET ORCH/api/v1/replication/jobs`<br>and 3 more | Hypervisor migrations come from the local migration_jobs table and work in Phase 1; rolling updates, DRS, host drains and Site Recovery rows come from the orchestrator, and each source is skipped when it fails. |
| GET `orchestrator/metrics` | Phase 3 | automation.view, global grant; results filtered by tenant connections |  |  |  | Required<br>`GET /metrics` | Any error returns an empty object. |
| GET `orchestrator/metrics/[connectionId]` | Phase 3 | automation.view, global grant; connection must be reachable by the tenant |  |  |  | Required<br>`GET /metrics/{connectionId}` |  |
| GET `orchestrator/metrics/[connectionId]/history` | Phase 3 | automation.view, global grant; connection must be reachable by the tenant |  |  |  | Required<br>`GET /metrics/{connectionId}/history`<br>`GET /metrics/{connectionId}/history?from={from}&to={to}` |  |
| GET `orchestrator/metrics/[connectionId]/vms/[vmid]/disk-latency` | Phase 3 | vm.view on the VM; connection must be reachable by the tenant; IaaS tenants only for guests in their vDC pools | Reads Connection | `GET /cluster/resources?type=vm` |  | Required<br>`GET /metrics/{connectionId}/vms/{vmid}/disk-latency`<br>`GET /metrics/{connectionId}/vms/{vmid}/disk-latency?from={from}&to={to}&step={step}` | QEMU guests only; the Proxmox call runs only for IaaS tenants. |
| GET `orchestrator/notifications/channels` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`GET /notifications/channels` | The orchestrator masks channel secrets in its answer. |
| POST `orchestrator/notifications/channels` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`POST /notifications/channels` |  |
| PUT `orchestrator/notifications/channels/[id]` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`PUT /notifications/channels/{id}` |  |
| DELETE `orchestrator/notifications/channels/[id]` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`DELETE /notifications/channels/{id}` |  |
| POST `orchestrator/notifications/channels/test` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`POST /notifications/channels/test` | A delivery failure is answered as HTTP 200 with success false. |
| GET `orchestrator/notifications/history` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`GET /notifications/history?limit=500&offset=0` | Reads the newest 500 rows and pages through them here, so older history cannot be reached. |
| GET `orchestrator/notifications/retention` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`GET /notifications/retention` |  |
| PUT `orchestrator/notifications/retention` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`PUT /notifications/retention` |  |
| GET `orchestrator/notifications/settings` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`GET /notifications/settings` |  |
| PUT `orchestrator/notifications/settings` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`PUT /notifications/settings` |  |
| POST `orchestrator/notifications/test` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`POST /notifications/test` |  |
| POST `orchestrator/notifications/test-connection` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`POST /notifications/test-connection` | Errors are answered as HTTP 200 with success false. |
| POST `orchestrator/replication/check-ssh` | Phase 3 | automation.manage, global grant; named clusters must be reachable by the tenant |  |  |  | Required<br>`POST /replication/check-ssh` | The cluster check is skipped when the body leaves the cluster out. Errors are answered as HTTP 200 with connected false. |
| POST `orchestrator/replication/emergency/start-vm` | Phase 3 | automation.manage, global grant; target cluster must be reachable by the tenant |  |  |  | Required<br>`POST /replication/emergency/start-vm` | The cluster check is skipped when the body leaves the cluster out. Can take up to 55 seconds and may roll disks back to a restore point. |
| POST `orchestrator/replication/emergency/stop-vm` | Phase 3 | automation.manage, global grant; target cluster must be reachable by the tenant |  |  |  | Required<br>`POST /replication/emergency/stop-vm` | The cluster check is skipped when the body leaves the cluster out. Can take up to 55 seconds. |
| GET `orchestrator/replication/executions/[id]` | Phase 3 | automation.view, global grant; execution's plan clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/executions/{id}`<br>`GET /replication/plans/{plan_id}` | If the plan lookup fails, the tenant check is skipped and access is allowed. |
| POST `orchestrator/replication/executions/[id]/cancel` | Phase 3 | automation.manage, global grant; execution's plan clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/executions/{id}`<br>`POST /replication/executions/{id}/cancel`<br>`GET /replication/plans/{plan_id}` | If the plan lookup fails, the tenant check is skipped and access is allowed. |
| GET `orchestrator/replication/executions/[id]/events` | Phase 3 | automation.view, global grant; execution's plan clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/executions/{id}`<br>`GET /replication/executions/{id}/events`<br>`GET /replication/executions/{id}/events?after={after}`<br>`GET /replication/plans/{plan_id}` | If the plan lookup fails, the tenant check is skipped and access is allowed. |
| GET `orchestrator/replication/executions/[id]/screenshots` | Phase 3 | automation.view, global grant; execution's plan clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/executions/{id}`<br>`GET /replication/executions/{id}/screenshots`<br>`GET /replication/plans/{plan_id}` | If the plan lookup fails, the tenant check is skipped and access is allowed. |
| GET `orchestrator/replication/executions/[id]/screenshots/[vmid]` | Phase 3 | automation.view, global grant; execution's plan clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/executions/{id}`<br>`GET /replication/plans/{plan_id}`<br>`GET ORCH/api/v1/replication/executions/{id}/screenshots/{vmid}` | Returns a PNG image. If the plan lookup fails, the tenant check is skipped and access is allowed. |
| GET `orchestrator/replication/jobs` | Phase 3 | automation.view, global grant; results filtered by tenant connections |  |  |  | Required<br>`GET /replication/jobs` | The provider also sees jobs whose connection was deleted; any error returns an empty list. |
| POST `orchestrator/replication/jobs` | Phase 3 | automation.manage, global grant; named clusters must be reachable by the tenant |  |  |  | Required<br>`POST /replication/jobs` | The cluster check is skipped when the body leaves the cluster out. |
| GET `orchestrator/replication/jobs/[id]` | Phase 3 | automation.view, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}` | The provider can also read a job whose connection was deleted. |
| PUT `orchestrator/replication/jobs/[id]` | Phase 3 | automation.manage, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`PUT /replication/jobs/{id}` | Clusters in the new body are not checked against the tenant. |
| DELETE `orchestrator/replication/jobs/[id]` | Phase 3 | automation.manage, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`DELETE /replication/jobs/{id}`<br>`GET /replication/jobs/{id}` | The provider can also delete a job whose connection was deleted. |
| POST `orchestrator/replication/jobs/[id]/cancel` | Phase 3 | automation.manage, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`POST /replication/jobs/{id}/cancel` | Stops only the sync in progress; the schedule is kept. |
| GET `orchestrator/replication/jobs/[id]/logs` | Phase 3 | automation.view, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`GET /replication/jobs/{id}/logs` | Any error returns an empty list. |
| POST `orchestrator/replication/jobs/[id]/pause` | Phase 3 | automation.manage, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`POST /replication/jobs/{id}/pause` | Clears the schedule only; a running sync continues. |
| POST `orchestrator/replication/jobs/[id]/resume` | Phase 3 | automation.manage, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`POST /replication/jobs/{id}/resume` |  |
| POST `orchestrator/replication/jobs/[id]/sync` | Phase 3 | automation.manage, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`POST /replication/jobs/{id}/sync` | Starts background work in the orchestrator. |
| GET `orchestrator/replication/jobs/[id]/throughput` | Phase 3 | automation.view, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`GET /replication/jobs/{id}/throughput?window={window}` | Any error returns an empty list. |
| GET `orchestrator/replication/jobs/[id]/vms` | Phase 3 | automation.view, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`GET /replication/jobs/{id}/vms` | Any error returns an empty list. |
| POST `orchestrator/replication/jobs/[id]/vms/[vmid]/reseed` | Phase 3 | automation.manage, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`POST /replication/jobs/{id}/vms/{vmId}/reseed` | Needs confirm true in the body and queues a full copy. |
| GET `orchestrator/replication/jobs/[id]/vms/[vmid]/restore-points` | Phase 3 | automation.view, global grant; job's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/jobs/{id}`<br>`GET /replication/jobs/{id}/vms/{vmId}/restore-points` |  |
| GET `orchestrator/replication/plans` | Phase 3 | automation.view, global grant; results filtered by tenant connections |  |  |  | Required<br>`GET /replication/plans` | On any error it returns two hard-coded sample plans instead of an error; do not port that without a decision. |
| POST `orchestrator/replication/plans` | Phase 3 | automation.manage, global grant; named clusters must be reachable by the tenant |  |  |  | Required<br>`POST /replication/plans` | The cluster check is skipped when the body leaves the cluster out. |
| GET `orchestrator/replication/plans/[id]` | Phase 3 | automation.view, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}` | The provider can also read a plan whose connection was deleted. |
| PUT `orchestrator/replication/plans/[id]` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`PUT /replication/plans/{id}` | Clusters in the new body are not checked against the tenant. |
| DELETE `orchestrator/replication/plans/[id]` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`DELETE /replication/plans/{id}`<br>`GET /replication/plans/{id}` | The provider can also delete a plan whose connection was deleted. |
| POST `orchestrator/replication/plans/[id]/cleanup-test` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/cleanup-test` | Runs in the background in the orchestrator. |
| POST `orchestrator/replication/plans/[id]/failback` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/failback` | Long-running disaster recovery action. |
| POST `orchestrator/replication/plans/[id]/failback-cancel` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/failback-cancel` |  |
| POST `orchestrator/replication/plans/[id]/failback-cutover` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/failback-cutover` | Long-running disaster recovery action. |
| POST `orchestrator/replication/plans/[id]/failover` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/failover` | Long-running disaster recovery action. |
| POST `orchestrator/replication/plans/[id]/guests/[vmid]/failback` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/guests/{vmid}/failback` | Writes its own audit row for success or failure. |
| POST `orchestrator/replication/plans/[id]/guests/[vmid]/failback-cancel` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/guests/{vmid}/failback-cancel` | Writes its own audit row for success or failure. |
| POST `orchestrator/replication/plans/[id]/guests/[vmid]/failback-cutover` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/guests/{vmid}/failback-cutover` | Writes its own audit row for success or failure. |
| POST `orchestrator/replication/plans/[id]/guests/[vmid]/failover` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/guests/{vmid}/failover` | Only restore_point is forwarded from the body; writes its own audit row for success or failure. |
| GET `orchestrator/replication/plans/[id]/history` | Phase 3 | automation.view, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`GET /replication/plans/{id}/history` | Any error returns an empty list. |
| DELETE `orchestrator/replication/plans/[id]/history` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`DELETE /replication/plans/{id}/history` |  |
| GET `orchestrator/replication/plans/[id]/restore-points` | Phase 3 | automation.view, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`GET /replication/plans/{id}/restore-points` |  |
| POST `orchestrator/replication/plans/[id]/test-failover` | Phase 3 | automation.manage, global grant; plan's source and target clusters must be reachable by the tenant |  |  |  | Required<br>`GET /replication/plans/{id}`<br>`POST /replication/plans/{id}/test-failover` | Long-running; the audit row records it with the action failover. |
| POST `orchestrator/replication/preflight` | Phase 3 | automation.manage, global grant; named clusters must be reachable by the tenant |  |  |  | Required<br>`POST /replication/preflight` | The cluster check is skipped when the body leaves the cluster out. |
| GET `orchestrator/replication/snapshots` | Phase 3 | automation.view, global grant; results filtered by tenant connections |  |  |  | Required<br>`GET /replication/snapshots`<br>`GET /replication/snapshots?cluster_id={clusterId}&vmid={vmid}` | Not paged, so it can time out on large estates; errors answer 502. |
| POST `orchestrator/replication/snapshots` | Phase 3 | automation.manage, global grant; snapshots on clusters outside the tenant are dropped silently |  |  |  | Required<br>`POST /replication/snapshots/delete` | Despite the method and path it deletes snapshots; it does not create them. |
| POST `orchestrator/replication/snapshots/delete` | Phase 3 | automation.manage, global grant; snapshots on clusters outside the tenant are dropped silently |  |  |  | Required<br>`POST /replication/snapshots/delete` | Same handler as POST replication/snapshots. |
| GET `orchestrator/replication/snapshots/usage` | Phase 3 | automation.view, global grant; cluster must be reachable by the tenant |  |  |  | Required<br>`GET /replication/snapshots/usage?cluster={cluster}&pool={pool}&image={image}&snap={snap}&storage_engine={engine}&node={node}` |  |
| GET `orchestrator/replication/status` | Phase 3 | automation.view, global grant; sites and job counts filtered by tenant connections |  |  |  | Required<br>`GET /replication/jobs`<br>`GET /replication/status` | Job counts are recomputed here from the visible jobs. |
| GET `orchestrator/reports` | Phase 3 | reports.view (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`GET /reports?limit={limit}&offset={offset}&type={type}&status={status}` |  |
| POST `orchestrator/reports` | Phase 3 | reports.manage (any scope); IaaS tenants limited to the alerts and inventory types, the vdc type is super admin only; connections forced to the tenant's own | Reads Connection | `GET /cluster/resources?type=vm` |  | Required<br>`POST /reports` | Generated in the background (202); the Proxmox call runs only for IaaS tenants. |
| GET `orchestrator/reports/[id]` | Phase 3 | reports.view (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`GET /reports/{id}` |  |
| DELETE `orchestrator/reports/[id]` | Phase 3 | reports.manage (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`DELETE /reports/{id}` |  |
| GET `orchestrator/reports/[id]/download` | Phase 3 | reports.view (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`GET ORCH/api/v1/reports/{id}/download`<br>`GET ORCH/api/v1/reports/{id}/download?format=csv` | Streams a PDF, or a CSV with format=csv. |
| GET `orchestrator/reports/languages` | Phase 3 | reports.view (any scope) |  |  |  | Required<br>`GET /reports/languages` |  |
| POST `orchestrator/reports/preview` | Phase 3 | admin.settings (global grant) |  |  |  | Required<br>`POST ORCH/api/v1/reports/preview` | Streams a sample PDF, with a 90 second limit; nothing is stored. |
| GET `orchestrator/reports/schedules` | Phase 3 | reports.view (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`GET /reports/schedules` |  |
| POST `orchestrator/reports/schedules` | Phase 3 | reports.manage (any scope); IaaS tenants limited to the alerts and inventory types, the vdc type is super admin only; connections forced to the tenant's own | Reads Connection | `GET /cluster/resources?type=vm` |  | Required<br>`POST /reports/schedules` | The Proxmox call runs only for IaaS tenants, and their guest list is computed here at save time. |
| GET `orchestrator/reports/schedules/[id]` | Phase 3 | reports.view (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`GET /reports/schedules/{id}` |  |
| PUT `orchestrator/reports/schedules/[id]` | Phase 3 | reports.manage (any scope); IaaS tenants limited to the alerts and inventory types, the vdc type is super admin only; connections forced to the tenant's own; tenant ownership is enforced by the orchestrator from the X-Tenant-ID header | Reads Connection | `GET /cluster/resources?type=vm` |  | Required<br>`PUT /reports/schedules/{id}` | The Proxmox call runs only for IaaS tenants, and their guest list is computed here at save time. |
| DELETE `orchestrator/reports/schedules/[id]` | Phase 3 | reports.manage (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`DELETE /reports/schedules/{id}` |  |
| POST `orchestrator/reports/schedules/[id]/run` | Phase 3 | reports.manage (any scope); tenant ownership is enforced by the orchestrator from the X-Tenant-ID header |  |  |  | Required<br>`POST /reports/schedules/{id}/run` | Generated in the background (202). |
| GET `orchestrator/reports/types` | Phase 3 | reports.view (any scope); IaaS tenants see only the alerts and inventory types, the vdc type is super admin only |  |  |  | Required<br>`GET /reports/types` |  |
| GET `orchestrator/rolling-updates` | Phase 3 | automation.view (any scope); results filtered by tenant connections, or by the current vDC for IaaS tenants |  |  |  | Required<br>`GET ORCH/api/v1/rolling-updates`<br>`GET ORCH/api/v1/rolling-updates?connection_id={connectionId}` |  |
| POST `orchestrator/rolling-updates` | Phase 3 | automation.execute (any scope); connection must be in the caller's own tenant | Reads Connection, ManagedHost |  |  | Required<br>`POST ORCH/api/v1/rolling-updates` | Long-running work that updates nodes one by one; needs SSH enabled, sends decrypted SSH credentials in the body and refuses free-form commands. |
| GET `orchestrator/rolling-updates/[id]` | Phase 3 | automation.view (any scope); update must be on a connection the tenant can reach |  |  |  | Required<br>`GET ORCH/api/v1/rolling-updates/{id}` |  |
| POST `orchestrator/rolling-updates/[id]/[action]` | Phase 3 | automation.execute (any scope); update must be on a connection the tenant can reach |  |  |  | Required<br>`GET ORCH/api/v1/rolling-updates/{id}`<br>`POST ORCH/api/v1/rolling-updates/{id}/approve`<br>`POST ORCH/api/v1/rolling-updates/{id}/cancel`<br>`POST ORCH/api/v1/rolling-updates/{id}/pause`<br>`POST ORCH/api/v1/rolling-updates/{id}/resume` | Actions are pause, resume, cancel and approve; the tenant check is skipped when the lookup of the update fails. |
| POST `orchestrator/rolling-updates/preflight` | Phase 3 | automation.execute (any scope); connection must be in the caller's own tenant | Reads Connection, ManagedHost |  |  | Required<br>`POST ORCH/api/v1/rolling-updates/preflight` | Decrypted SSH credentials are sent in the request body; free-form commands are refused. |
| GET `orchestrator/sflow` | Phase 3 | connection.view (any scope), provider tenant only |  |  |  | Required<br>`GET /sflow/agents?{query}`<br>`GET /sflow/health?{query}`<br>`GET /sflow/status?{query}`<br>`GET /sflow/top-talkers?{query}` | All query parameters except endpoint are forwarded unchanged. |
| GET `orchestrator/sflow/agents` | Phase 1 | connection.view; results filtered to connections where the caller holds connection.view | Reads Connection, ManagedHost<br>Writes ssh_host_keys |  | `sflow.probe: ip -o link 2>/dev/null`<br>`sflow.probe: which ovs-vsctl 2>/dev/null && sudo ovs-vsctl list-br`<br>`guest.macs: sudo grep -H "^net" /etc/pve/nodes/*/qemu-server/*.conf /etc/pve/nodes/*/lxc/*.conf 2>/dev/null \|\| true`<br>`sflow.probe: sudo ovs-vsctl --version 2>/dev/null \| head -1 \|\| true`<br>`sflow.probe: sudo ovs-vsctl list sflow 2>/dev/null \| grep -E 'targets\|agent\|sampling\|polling' \|\| true`<br>and 1 more | Optional<br>`PUT /sflow/expected-agents`<br>`POST /sflow/portmap` | The status is read from the nodes over SSH and cached for 30 seconds per tenant; the orchestrator only receives the port map and, from the provider, the expected agents. |
| POST `orchestrator/sflow/agents` | Phase 1 | connection.manage on the connection of each node | Reads Connection, ManagedHost<br>Writes settings, ssh_host_keys |  | `sflow.configure: for br in $(sudo ovs-vsctl list-br); do sudo ovs-vsctl -- --id=@s create sflow target='"{collectorTarget}"' agent='"{agentIp}"' he...` | Optional<br>`PUT /sflow/expected-agents` | Nodes are configured over SSH; the orchestrator is only told to expect them, but it is also the collector that receives the data, so nothing reads the flows until Phase 3. |
| POST `orchestrator/sflow/health/check` | Phase 3 | admin.settings (global grant), provider tenant only |  |  |  | Required<br>`POST /sflow/health/check` | Without ORCHESTRATOR_URL it does nothing and answers 202 with started false. |

## SSH commands used by migrations

The handlers that start, retry or resume a migration can reach 232 places that run a command on a node. Each is listed once with one form of its command. `routes.json` has every form.

| Source | Operation | Command |
|---|---|---|
| `migration/adopt-file-volume.ts:103` | migration.common | `mkdir -p {…}{…} && [ "$(stat -c %d {…}{…})" = "$(stat -c %d {…}{…})" ] && [ ! -e {…}{…}' ] && mv -n '{…}' '{…}' && echo ADOPT_OK 2>&1` |
| `migration/adopt-file-volume.ts:162` | migration.common | `qm disk import {targetVmid} '{sourcePath}' '{targetStorage}' --format {format} 2>&1` |
| `migration/adopt-file-volume.ts:179` | migration.common | `rm -f '{sourcePath}'` |
| `migration/cold-source-reach.ts:121` | migration.common | `{cmd}` |
| `migration/mac-conflicts.ts:29` | guest.macs | `sudo grep -H "^net" /etc/pve/nodes/*/qemu-server/*.conf /etc/pve/nodes/*/lxc/*.conf 2>/dev/null \|\| true` |
| `migration/nfc-export.ts:97` | migration.common | `mkdir -p '{outputDir}'` |
| `migration/nfc-export.ts:272` | migration.common | `nohup bash -c '{…}' > /dev/null 2>&1 & echo $!` |
| `migration/nfc-export.ts:364` | migration.common | `head -c 4 '{localPath}' 2>/dev/null \| od -An -c \| tr -d ' \n\t' \|\| echo missing` |
| `migration/pipeline.ts:453` | migration.vmware | `{command}` |
| `migration/pipeline.ts:456` | migration.vmware | `rm -f '/tmp/proxcenter-mig-{id}-esxi.known_hosts'` |
| `migration/pipeline.ts:458` | migration.vmware | `ssh -i /dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/proxcen...` |
| `migration/pipeline.ts:475` | migration.vmware | `umask 077; cat > '/tmp/proxcenter-mig-{id}-esxi.secret'` |
| `migration/pipeline.ts:479` | migration.vmware | `rm -f '/tmp/proxcenter-mig-{id}-esxi.secret'` |
| `migration/pipeline.ts:483` | migration.vmware | `echo ok` |
| `migration/pipeline.ts:493` | migration.vmware | `mkdir -p "/tmp" && test -w "/tmp" && echo OK \|\| echo FAIL` |
| `migration/pipeline.ts:503` | migration.vmware | `which sshpass` |
| `migration/pipeline.ts:535` | migration.vmware | `which sshfs` |
| `migration/pipeline.ts:641` | migration.vmware | `mkdir -p '{imagesDir}'` |
| `migration/pipeline.ts:754` | migration.vmware | `cat > '/tmp/proxcenter-mig-{id}-ctrl{i}.dl.sh' << 'DLEOF' {streamScript} DLEOF` |
| `migration/pipeline.ts:756` | migration.vmware | `nohup bash -c {…} > /dev/null 2>&1 & echo $!` |
| `migration/pipeline.ts:763` | migration.vmware | `echo > '/tmp/proxcenter-mig-{id}-ctrl{i}.pid'` |
| `migration/pipeline.ts:819` | migration.vmware | `cat "/tmp/proxcenter-mig-{id}-ctrl{i}.stderr" 2>/dev/null \| tr -d '\000' \| tail -c 500` |
| `migration/pipeline.ts:821` | migration.vmware | `tail -c 500 "/tmp/proxcenter-mig-{id}-ctrl{i}.progress" 2>/dev/null \| tr '\r' '\n' \| tail -n 3` |
| `migration/pipeline.ts:824` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-ctrl{i}.pid" "/tmp/proxcenter-mig-{id}-ctrl{i}.pid.exit" "/tmp/proxcenter-mig-{id}-ctrl{i}.dl.sh" "/tmp/proxcenter-mig-{id}-c...` |
| `migration/pipeline.ts:881` | migration.vmware | `cat > "/tmp/proxcenter-mig-{id}-clone{i}.sh" << 'CLEOF' {clSetup} {clSshPrefix} -p {…} {…}{…} {…}{…} >'/tmp/proxcenter-mig-{id}-clone{i}.out' 2>'/tmp/proxcen...` |
| `migration/pipeline.ts:892` | migration.vmware | `kill -TERM -{…} 2>/dev/null; i=0; while kill -0 -{…} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 -{…} 2>/dev/null; then kill -K...` |
| `migration/pipeline.ts:903` | migration.vmware | `{clSetup} && {clSshPrefix} -p {p} '{…}' '{…}' 2>/dev/null` |
| `migration/pipeline.ts:921` | migration.vmware | `cat "/tmp/proxcenter-mig-{id}-clone{i}.exit" 2>/dev/null \|\| echo RUNNING` |
| `migration/pipeline.ts:937` | migration.vmware | `cat "/tmp/proxcenter-mig-{id}-clone{i}.stderr" 2>/dev/null \| head -c 500` |
| `migration/pipeline.ts:943` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-clone{i}.sh" "/tmp/proxcenter-mig-{id}-clone{i}.exit" "/tmp/proxcenter-mig-{id}-clone{i}.stderr" "/tmp/proxcenter-mig-{id}-cl...` |
| `migration/pipeline.ts:1003` | migration.vmware | `cat > "/tmp/proxcenter-mig-{id}-ctrl{i}.dl.sh" << 'DLEOF' {setupCmd} {sshPrefix} -p {…} {…}{…} {…}{…} \| dd of='{devicePath}' bs=4M status=progress 2>'/tmp/pr...` |
| `migration/pipeline.ts:1015` | migration.vmware | `echo > "/tmp/proxcenter-mig-{id}-ctrl{i}.pid"` |
| `migration/pipeline.ts:1031` | migration.vmware | `cat "/tmp/proxcenter-mig-{id}-ctrl{i}.pid.exit" 2>/dev/null \|\| echo RUNNING` |
| `migration/pipeline.ts:1036` | migration.vmware | `kill -TERM -{…} 2>/dev/null; i=0; while kill -0 -{…} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 -{…} 2>/dev/null; then kill -K...` |
| `migration/pipeline.ts:1046` | migration.vmware | `tail -c 200 "/tmp/proxcenter-mig-{id}-ctrl{i}.progress" 2>/dev/null \| tr '\r' '\n' \| grep -oP '^\d+' \| tail -1 \|\| echo 0` |
| `migration/pipeline.ts:1077` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-ctrl{i}.pid" "/tmp/proxcenter-mig-{id}-ctrl{i}.pid.exit" "/tmp/proxcenter-mig-{id}-ctrl{i}.dl.sh" "/tmp/proxcenter-mig-{id}-c...` |
| `migration/pipeline.ts:1132` | migration.vmware | `cat > '{imagesDir}/proxcenter-mig-{id}-disk{i}.dl.sh' << 'DLEOF' {downloadScript} DLEOF` |
| `migration/pipeline.ts:1142` | migration.vmware | `echo > '{…}/proxcenter-mig-{id}-disk{i}.pid'` |
| `migration/pipeline.ts:1164` | migration.vmware | `kill -TERM -{…} 2>/dev/null; i=0; while kill -0 -{…} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 -{…} 2>/dev/null; then kill -K...` |
| `migration/pipeline.ts:1197` | migration.vmware | `cat "{imagesDir}/proxcenter-mig-{id}-disk{i}.stats" 2>/dev/null` |
| `migration/pipeline.ts:1225` | migration.vmware | `head -c 500 "/tmp/proxcenter-mig-{id}-disk{i}.vmdk" 2>/dev/null \| tr '\n' ' '` |
| `migration/pipeline.ts:1226` | migration.vmware | `rm -f "{imagesDir}/proxcenter-mig-{id}-disk{i}.vmdk" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid.exit" "{image...` |
| `migration/pipeline.ts:1230` | migration.vmware | `rm -f "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid.exit" "{imagesDir}/proxcenter-mig-{id}-disk{i}.stats" "{imag...` |
| `migration/pipeline.ts:1296` | migration.vmware | `cat > "{tmpPrefix}.sh" << 'ESXIEOF' {setupCmd} {sshPrefix} -p {…} {…}{…} {…}{…} >'{tmpPrefix}.out' 2>'{tmpPrefix}.stderr' EXIT_CODE=$? {cleanupCmd} echo $EXI...` |
| `migration/pipeline.ts:1306` | migration.vmware | `kill -TERM -{…} 2>/dev/null; i=0; while kill -0 -{…} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 -{…} 2>/dev/null; then kill -K...` |
| `migration/pipeline.ts:1309` | migration.vmware | `cat "{tmpPrefix}.stderr" 2>/dev/null \| head -c 500` |
| `migration/pipeline.ts:1310` | migration.vmware | `rm -f "{tmpPrefix}.sh" "{tmpPrefix}.out" "{tmpPrefix}.stderr" "{tmpPrefix}.exit" "{tmpPrefix}.esxi-key"` |
| `migration/pipeline.ts:1330` | migration.vmware | `cat "{tmpPrefix}.exit" 2>/dev/null \|\| echo RUNNING` |
| `migration/pipeline.ts:1345` | migration.vmware | `cat "{tmpPrefix}.out" 2>/dev/null` |
| `migration/pipeline.ts:1366` | migration.vmware | `grep -q '^user_allow_other' /etc/fuse.conf 2>/dev/null \|\| sed -i 's/^#user_allow_other/user_allow_other/' /etc/fuse.conf 2>/dev/null \|\| echo 'user_allow_othe...` |
| `migration/pipeline.ts:1388` | migration.vmware | `{resolveSetup} && {resolveSshPrefix} -p {p} {…}{…}' {…}{…}' 2>/dev/null` |
| `migration/pipeline.ts:1417` | migration.vmware | `umask 077; cat > '{mountPath}.esxi-key'` |
| `migration/pipeline.ts:1421` | migration.vmware | `cat > "{mountPath}.ssh-wrapper.sh" << 'SSHEOF' #!/bin/sh exec ssh -p {esxiSshPort} -i {mountPath}.esxi-key -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 -o KexAl...` |
| `migration/pipeline.ts:1426` | migration.vmware | `mkdir -p '{…}' && sshfs -o '{…}' '{…}' '{…}' 2>&1` |
| `migration/pipeline.ts:1438` | migration.vmware | `cat > "{mountPath}.ssh-wrapper.sh" << 'SSHEOF' #!/bin/sh exec ssh -p {esxiSshPort} -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/proxcenter-mig-{id...` |
| `migration/pipeline.ts:1464` | migration.vmware | `rm -f "{mountPath}.ssh-wrapper.sh" "{mountPath}.esxi-key"` |
| `migration/pipeline.ts:1485` | migration.vmware | `ls "{mountPath}/" \| head -5` |
| `migration/pipeline.ts:1499` | migration.vmware | `fusermount -uz "" 2>/dev/null; rmdir "" 2>/dev/null; rm -f ".esxi-key" ".ssh-wrapper.sh" 2>/dev/null` |
| `migration/pipeline.ts:1517` | migration.vmware | `test -f '/{flatPath}' && echo EXISTS \|\| echo MISSING` |
| `migration/pipeline.ts:1522` | migration.vmware | `test -f '/{relativePath}' && echo EXISTS \|\| echo MISSING` |
| `migration/pipeline.ts:1562` | migration.vmware | `cat > '/tmp/proxcenter-mig-{id}-sshfs{i}.sh' << 'CONVEOF' qemu-img convert -p -f {inputFormat} -O {outputFormat} '{…}' '{…}' 2>'{…}' echo $? > '{…}' CONVEOF` |
| `migration/pipeline.ts:1572` | migration.vmware | `echo > "/tmp/proxcenter-mig-{id}-sshfs{i}.pid"` |
| `migration/pipeline.ts:1584` | migration.vmware | `tail -c 100 "/tmp/proxcenter-mig-{id}-sshfs{i}.progress" 2>/dev/null \| tr '\r' '\n' \| grep -oP '[\d.]+(?=/100%)' \| tail -1 \|\| echo 0` |
| `migration/pipeline.ts:1602` | migration.vmware | `cat "/tmp/proxcenter-mig-{id}-sshfs{i}.exit" 2>/dev/null \|\| echo RUNNING` |
| `migration/pipeline.ts:1607` | migration.vmware | `kill -TERM -{…} 2>/dev/null; i=0; while kill -0 -{…} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 -{…} 2>/dev/null; then kill -K...` |
| `migration/pipeline.ts:1623` | migration.vmware | `tail -c 2000 "/tmp/proxcenter-mig-{id}-sshfs{i}.progress" 2>/dev/null \| tr '\r' '\n' \| grep -v '/100%' \| tail -10` |
| `migration/pipeline.ts:1630` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-sshfs{i}.sh" "/tmp/proxcenter-mig-{id}-sshfs{i}.pid" "/tmp/proxcenter-mig-{id}-sshfs{i}.exit" "/tmp/proxcenter-mig-{id}-sshfs...` |
| `migration/pipeline.ts:1632` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-disk{i}.{importFormat}"` |
| `migration/pipeline.ts:1646` | migration.vmware | `stat -c %s "/tmp/proxcenter-mig-{id}-disk{i}.{importFormat}" 2>/dev/null \|\| echo 0` |
| `migration/pipeline.ts:1726` | migration.vmware | `cat > '/tmp/proxcenter-mig-{id}-sshfsblk{i}.sh' << 'XFEREOF' qemu-img convert -p -f {inputFormat} -O {outputFormat} '{…}' '{…}' 2>'{…}' echo $? > '{…}' XFEREOF` |
| `migration/pipeline.ts:1731` | migration.vmware | `cat > '/tmp/proxcenter-mig-{id}-sshfsblk{i}.sh' << 'XFEREOF' dd if='{…}' of='{…}' bs=4M status=progress 2>'{…}' echo $? > '{…}' XFEREOF` |
| `migration/pipeline.ts:1742` | migration.vmware | `echo > "/tmp/proxcenter-mig-{id}-sshfsblk{i}.pid"` |
| `migration/pipeline.ts:1758` | migration.vmware | `tail -c 100 "/tmp/proxcenter-mig-{id}-sshfsblk{i}.progress" 2>/dev/null \| tr '\r' '\n' \| grep -oP '[\d.]+(?=/100%)' \| tail -1 \|\| echo 0` |
| `migration/pipeline.ts:1764` | migration.vmware | `tail -c 200 "/tmp/proxcenter-mig-{id}-sshfsblk{i}.progress" 2>/dev/null \| tr '\r' '\n' \| grep -oP '^\d+' \| tail -1 \|\| echo 0` |
| `migration/pipeline.ts:1782` | migration.vmware | `cat "/tmp/proxcenter-mig-{id}-sshfsblk{i}.exit" 2>/dev/null \|\| echo RUNNING` |
| `migration/pipeline.ts:1787` | migration.vmware | `kill -TERM -{…} 2>/dev/null; i=0; while kill -0 -{…} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 -{…} 2>/dev/null; then kill -K...` |
| `migration/pipeline.ts:1799` | migration.vmware | `tail -c 2000 "/tmp/proxcenter-mig-{id}-sshfsblk{i}.progress" 2>/dev/null \| tr '\r' '\n' \| grep -v '/100%' \| tail -10` |
| `migration/pipeline.ts:1806` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-sshfsblk{i}.sh" "/tmp/proxcenter-mig-{id}-sshfsblk{i}.pid" "/tmp/proxcenter-mig-{id}-sshfsblk{i}.exit" "/tmp/proxcenter-mig-{...` |
| `migration/pipeline.ts:1882` | migration.vmware | `cat > "{imagesDir}/proxcenter-mig-{id}-disk{i}.dl.sh" << 'DLEOF' {setupCmd} {sshPrefix} -p {…} {…}{…} {…}{…} > '{…}/proxcenter-mig-{…}-disk{…}.vmdk' 2>'{…}.s...` |
| `migration/pipeline.ts:1895` | migration.vmware | `echo > "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid"` |
| `migration/pipeline.ts:1913` | migration.vmware | `cat "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid.exit" 2>/dev/null \|\| echo RUNNING` |
| `migration/pipeline.ts:1918` | migration.vmware | `kill -TERM -{…} 2>/dev/null; i=0; while kill -0 -{…} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 -{…} 2>/dev/null; then kill -K...` |
| `migration/pipeline.ts:1958` | migration.vmware | `cat "{imagesDir}/proxcenter-mig-{id}-disk{i}.stderr" 2>/dev/null \| head -c 500` |
| `migration/pipeline.ts:1960` | migration.vmware | `rm -f "{imagesDir}/proxcenter-mig-{id}-disk{i}.vmdk" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid.exit" "{image...` |
| `migration/pipeline.ts:1965` | migration.vmware | `stat -c %s "/tmp/proxcenter-mig-{id}-disk{i}.vmdk" 2>/dev/null \|\| echo 0` |
| `migration/pipeline.ts:1968` | migration.vmware | `rm -f "{imagesDir}/proxcenter-mig-{id}-disk{i}.vmdk" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid.exit" "{image...` |
| `migration/pipeline.ts:1972` | migration.vmware | `rm -f "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid" "{imagesDir}/proxcenter-mig-{id}-disk{i}.pid.exit" "{imagesDir}/proxcenter-mig-{id}-disk{i}.dl.sh" "/tmp/...` |
| `migration/pipeline.ts:2014` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-disk{i}.vmdk" "/tmp/proxcenter-mig-{id}-disk{i}.{importFormat}"` |
| `migration/pipeline.ts:2018` | migration.vmware | `rm -f "/tmp/proxcenter-mig-{id}-disk{i}.vmdk"` |
| `migration/pipeline.ts:2098` | migration.vmware | `test -f '/{firstFlatPath}' && echo EXISTS \|\| echo MISSING` |
| `migration/pipeline.ts:2101` | migration.vmware | `test -f '/{firstDescriptorPath}' && echo EXISTS \|\| echo MISSING` |
| `migration/pipeline.ts:2120` | migration.vmware | `timeout 10 qemu-img info '/{bootDiskFile}' 2>&1` |
| `migration/pipeline.ts:2126` | migration.vmware | `aa-complain /etc/apparmor.d/usr.bin.kvm 2>/dev/null; if [ -f /etc/apparmor.d/local/usr.bin.kvm ]; then echo '/** rk,' >> /etc/apparmor.d/local/usr.bin.kvm 2>...` |
| `migration/pipeline.ts:2143` | migration.vmware | `modprobe nbd max_part=0 2>/dev/null; which qemu-nbd 2>/dev/null` |
| `migration/pipeline.ts:2223` | migration.vmware | `mkdir -p '{imgDir}'` |
| `migration/pipeline.ts:2232` | migration.vmware | `qemu-img create -f raw '{imgDir}/vm-{targetVmid}-disk-{diskNum}.raw' {sizeGB}G 2>&1` |
| `migration/pipeline.ts:2255` | migration.vmware | `grep '^scsihw:' "/etc/pve/qemu-server/{targetVmid}.conf" 2>/dev/null` |
| `migration/pipeline.ts:2303` | migration.vmware | `sed -i '/^scsi{di}:/d; /^sata{di}:/d; /^ide{di}:/d; /^virtio{di}:/d' "/etc/pve/qemu-server/{targetVmid}.conf"` |
| `migration/pipeline.ts:2306` | migration.vmware | `sed -i '/^args:/d; /^boot:/d' "/etc/pve/qemu-server/{targetVmid}.conf"` |
| `migration/pipeline.ts:2310` | migration.vmware | `printf '%s ' '{…}' >> '{…}'` |
| `migration/pipeline.ts:2334` | migration.vmware | `tail -20 /var/log/pve/qemu-server/{targetVmid}.log 2>/dev/null \| grep -i 'error\|failed\|abort' \| tail -3` |
| `migration/pipeline.ts:2343` | migration.vmware | `modprobe nbd max_part=0 2>/dev/null` |
| `migration/pipeline.ts:2353` | migration.vmware | `fuser -k "/tmp/proxcenter-nbd-{id}-{di}.sock" 2>/dev/null; rm -f "/tmp/proxcenter-nbd-{id}-{di}.sock"` |
| `migration/pipeline.ts:2354` | migration.vmware | `qemu-nbd --fork --persistent --socket='/tmp/proxcenter-nbd-{id}-{di}.sock' --format={raw\|vmdk} --cache=writeback --aio=threads '{mountPath}/{diskFile}' 2>&1` |
| `migration/pipeline.ts:2357` | migration.vmware | `test -S "/tmp/proxcenter-nbd-{id}-{di}.sock" && echo EXISTS` |
| `migration/pipeline.ts:2375` | migration.vmware | `sed -i '/^args:/d' "/etc/pve/qemu-server/{targetVmid}.conf" && printf '%s ' {…}{…}' >> {…}{…}'` |
| `migration/pipeline.ts:2409` | migration.vmware | `echo 'block_job_cancel {driveId}' \| qm monitor {targetVmid} 2>&1` |
| `migration/pipeline.ts:2688` | migration.vmware | `{injectScript}` |
| `migration/pipeline.ts:2704` | migration.vmware | `sed -i '/^args:/d' "/etc/pve/qemu-server/{targetVmid}.conf"` |
| `migration/pipeline.ts:2755` | migration.vmware | `fuser -k "{sockPath}" 2>/dev/null; rm -f "{sockPath}"` |
| `migration/pipeline.ts:2759` | migration.vmware | `aa-enforce /etc/apparmor.d/usr.bin.kvm 2>/dev/null` |
| `migration/pipeline.ts:2766` | migration.vmware | `rbd unmap "{devicePath}" 2>/dev/null` |
| `migration/pipeline.ts:3007` | migration.vmware | `rm -f '{storageTempDir}'/proxcenter-mig-{id}-disk*.vmdk '{storageTempDir}'/proxcenter-mig-{id}-disk*.qcow2 '{storageTempDir}'/proxcenter-mig-{id}-disk*.raw` |
| `migration/pipeline.ts:3011` | migration.vmware | `rm -f /tmp/proxcenter-mig-{id}-disk*.pid* /tmp/proxcenter-mig-{id}-disk*.stats /tmp/proxcenter-mig-{id}-disk*.dl.sh /tmp/proxcenter-mig-{id}-ctrl*.pid* /tmp/...` |
| `migration/pipeline.ts:3014` | migration.vmware | `fusermount -uz /tmp/proxcenter-sshfs-{id} 2>/dev/null; fusermount -uz /tmp/proxcenter-sshfs-{id}-* 2>/dev/null; rmdir /tmp/proxcenter-sshfs-{id}* 2>/dev/null...` |
| `migration/pipeline.ts:3048` | migration.vmware | `pvesm free {…}{…}' 2>&1; {has}; i=0; while has && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done; has; r=$?; if [ $r -eq 0 ]; then echo VOLUME_STILL_PRESENT; el...` |
| `migration/pvesm-alloc.ts:224` | migration.common | `rbd map '{rbdSpec}' 2>&1` |
| `migration/pvesm-alloc.ts:233` | migration.common | `rbd device map '{…}/{…}' 2>&1` |
| `migration/pvesm-alloc.ts:295` | migration.common | `pvesm alloc '{targetStorage}' {targetVmid} '{name}' {sizeKB} --format raw 2>&1` |
| `migration/pvesm-alloc.ts:355` | migration.common | `pvesm path '{volumeId}' 2>/dev/null` |
| `migration/pvesm-alloc.ts:362` | migration.common | `pvesm path '{volumeId}' 2>&1` |
| `migration/v2v-pipeline.ts:543` | migration.v2v | `mkdir -p ''` |
| `migration/v2v-pipeline.ts:582` | migration.v2v | `for p in $(pgrep 'passt\|qemu-system'); do if grep -qzxF {…}{…}' "/proc/$p/environ" 2>/dev/null; then kill "$p"; fi; done` |
| `migration/v2v-pipeline.ts:625` | migration.v2v | `cat '/v2v.exit' 2>/dev/null \|\| echo RUNNING` |
| `migration/v2v-pipeline.ts:633` | migration.v2v | `tail -c 4000 '/v2v.log' 2>/dev/null` |
| `migration/v2v-pipeline.ts:650` | migration.v2v | `cat '/v2v.log' 2>/dev/null` |
| `migration/v2v-pipeline.ts:658` | migration.v2v | `rm -f '/v2v.log' '/v2v.exit'` |
| `migration/v2v-pipeline.ts:688` | migration.v2v | `du -sb '' 2>/dev/null \| awk '{print $1}'` |
| `migration/v2v-pipeline.ts:713` | migration.v2v | `df -h '' 2>/dev/null \| tail -n 1` |
| `migration/v2v-pipeline.ts:1023` | migration.v2v | `which virt-v2v` |
| `migration/v2v-pipeline.ts:1034` | migration.v2v | `PLUGIN=$(ls /usr/lib/*/ntfs-3g/ntfs-plugin-80000017.so 2>/dev/null \| head -1); SD=$(ls -d /usr/lib/*/guestfs/supermin.d 2>/dev/null \| head -1); if [ -n "$PLU...` |
| `migration/v2v-pipeline.ts:1037` | migration.v2v | `bash -c 'export http_proxy={url} https_proxy={url}; {…}{…} rm -rf /var/tmp/.guestfs-*/appliance.d; fi; echo installed'` |
| `migration/v2v-pipeline.ts:1057` | migration.v2v | `virt-v2v --help 2>&1 \| grep -q -- '--block-driver' && echo yes \|\| echo no` |
| `migration/v2v-pipeline.ts:1161` | migration.v2v | `IFS= read -r SSHPASS && export SSHPASS && sshpass -e ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile={knownHostsFile} -o LogLevel=ERROR -o HostKeyAlgo...` |
| `migration/v2v-pipeline.ts:1170` | migration.v2v | `rm -rf '/tmp/v2v-home-{id}'` |
| `migration/v2v-pipeline.ts:1178` | migration.v2v | `cat '{pidPath}'` |
| `migration/v2v-pipeline.ts:1181` | migration.v2v | `kill` |
| `migration/v2v-pipeline.ts:1184` | migration.v2v | `rm -f '{sockPath}' '{pidPath}'` |
| `migration/v2v-pipeline.ts:1194` | migration.v2v | `ssh-keygen -R '{name}' -f /root/.ssh/known_hosts` |
| `migration/v2v-pipeline.ts:1245` | migration.v2v | `echo ok` |
| `migration/v2v-pipeline.ts:1411` | migration.v2v | `mountpoint -q /mnt/hyperv && echo mounted \|\| echo not_mounted` |
| `migration/v2v-pipeline.ts:1416` | migration.v2v | `which mount.cifs` |
| `migration/v2v-pipeline.ts:1419` | migration.v2v | `apt-get update -qq \|\| true; apt-get install -y cifs-utils` |
| `migration/v2v-pipeline.ts:1424` | migration.v2v | `mkdir -p /mnt/hyperv && mount -t cifs //'{smbHost}'/'VMs' /mnt/hyperv -o username='Administrator',password='{substring}',file_mode=0777,dir_mode=0777` |
| `migration/v2v-pipeline.ts:1456` | migration.v2v | `{cmd}` |
| `migration/v2v-pipeline.ts:1506` | migration.v2v | `printf '%s' '{substring}' > '/tmp/v2v-pwfile-{id}' && chmod 600 '/tmp/v2v-pwfile-{id}'` |
| `migration/v2v-pipeline.ts:1587` | migration.v2v | `mkdir -p '{…}/v2v-home-{id}/.ssh' && chmod 700 '{…}/v2v-home-{id}/.ssh'` |
| `migration/v2v-pipeline.ts:1591` | migration.v2v | `{command}` |
| `migration/v2v-pipeline.ts:1593` | migration.v2v | `ssh -i /dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=yes -o UserKnownHostsFile={…}/v2v-home...` |
| `migration/v2v-pipeline.ts:1602` | migration.v2v | `printf '%s' '{…}' > '{…}/v2v-home-{id}/.ssh/id_rsa' && chmod 600 '{…}/v2v-home-{id}/.ssh/id_rsa'` |
| `migration/v2v-pipeline.ts:1613` | migration.v2v | `ssh-keygen -t rsa -b 4096 -f '{…}/v2v-home-{id}/.ssh/id_rsa' -N '' -q -C 'proxcenter-v2v-{id}' 2>&1 && echo KEYGEN_OK` |
| `migration/v2v-pipeline.ts:1618` | migration.v2v | `cat '{…}/v2v-home-{…}/.ssh/id_rsa.pub'` |
| `migration/v2v-pipeline.ts:1630` | migration.v2v | `IFS= read -r SSHPASS && export SSHPASS && sshpass -e ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile={…}/.ssh/known_hosts -o LogLevel=ERROR -o Connect...` |
| `migration/v2v-pipeline.ts:1644` | migration.v2v | `ssh -i '{…}/v2v-home-{id}/.ssh/id_rsa' -o StrictHostKeyChecking=yes -o UserKnownHostsFile={…}/v2v-home-{…}/.ssh/known_hosts -o BatchMode=yes -o ConnectTimeou...` |
| `migration/v2v-pipeline.ts:1670` | migration.v2v | `printf '%s' '{configEscaped}' > '{…}/v2v-home-{id}/.ssh/config' && chmod 600 '{…}/v2v-home-{id}/.ssh/config'` |
| `migration/v2v-pipeline.ts:1683` | migration.v2v | `mkdir -p /root/.ssh && chmod 700 /root/.ssh` |
| `migration/v2v-pipeline.ts:1688` | migration.v2v | `umask 077; cat >> /root/.ssh/known_hosts` |
| `migration/v2v-pipeline.ts:1704` | migration.v2v | `ssh-agent -a '/tmp/v2v-agent-{id}.sock'` |
| `migration/v2v-pipeline.ts:1714` | migration.v2v | `printf '%s' '{agentPid}' > '/tmp/v2v-agent-{id}.pid'` |
| `migration/v2v-pipeline.ts:1717` | migration.v2v | `SSH_AUTH_SOCK='/tmp/v2v-agent-{id}.sock' ssh-add '{…}/v2v-home-{id}/.ssh/id_rsa'` |
| `migration/v2v-pipeline.ts:1757` | migration.v2v | `mkdir -p '/tmp/nutanix-{id}'` |
| `migration/v2v-pipeline.ts:1798` | migration.v2v | `printf '%s' 'header = "{…}" output = "{…}" url = "{…}" silent ' > '{…}/nutanix-{id}/.curlcfg-{i}' && chmod 600 '{…}/nutanix-{id}/.curlcfg-{i}'` |
| `migration/v2v-pipeline.ts:1810` | migration.v2v | `nohup bash -c {…}{…}' > /dev/null 2>&1 & echo $!` |
| `migration/v2v-pipeline.ts:1816` | migration.v2v | `kill -TERM -{output} 2>/dev/null; i=0; while kill -0 -{output} 2>/dev/null && [ $i -lt {…} ]; do sleep 0.5; i=$((i+1)); done; if kill -0 - 2>/dev/null; then ...` |
| `migration/v2v-pipeline.ts:1832` | migration.v2v | `test -f '{…}/nutanix-{id}/disk-{i}.raw'.complete && echo yes \|\| echo no` |
| `migration/v2v-pipeline.ts:1837` | migration.v2v | `stat -c '%s' '{…}/nutanix-{id}/disk-{i}.raw' 2>/dev/null \|\| echo 0` |
| `migration/v2v-pipeline.ts:1869` | migration.v2v | `stat -c '%s' '{…}/nutanix-{id}/disk-{i}.raw'` |
| `migration/v2v-pipeline.ts:1942` | migration.v2v | `which nbdkit >/dev/null 2>&1 && which nbdcopy >/dev/null 2>&1 && echo ok \|\| echo missing` |
| `migration/v2v-pipeline.ts:1953` | migration.v2v | `apt-get update -qq \|\| true; apt-get install -y nbdkit libnbd-bin` |
| `migration/v2v-pipeline.ts:2212` | migration.v2v | `printf '%s' '{…}{…}{…} </devices> </domain> ' > '{libvirtXmlPath}'` |
| `migration/v2v-pipeline.ts:2320` | migration.v2v | `find '{outputDir}' -maxdepth 1 -name '*-sd?' -type f -delete` |
| `migration/v2v-pipeline.ts:2434` | migration.v2v | `rm -f '{p}'` |
| `migration/v2v-pipeline.ts:2446` | migration.v2v | `rm -f '{libvirtXmlPath}'` |
| `migration/v2v-pipeline.ts:2459` | migration.v2v | `find '{outputDir}' -name "*-sda" -type f \| head -1` |
| `migration/v2v-pipeline.ts:2465` | migration.v2v | `which virt-customize && test -f /usr/share/virtio-win/virtio-win.iso && echo ok` |
| `migration/v2v-pipeline.ts:2486` | migration.v2v | `{injectCmd}` |
| `migration/v2v-pipeline.ts:2491` | migration.v2v | `umount '/tmp/virtio-mount-{id}' 2>/dev/null; rmdir '/tmp/virtio-mount-{id}' 2>/dev/null` |
| `migration/v2v-pipeline.ts:2503` | migration.v2v | `find '{outputDir}' -maxdepth 1 -type f -name "*-sd*" \| sort` |
| `migration/v2v-pipeline.ts:2510` | migration.v2v | `echo '{base64 script}' \| base64 -d > '{tempBase}/online-disks-{id}.ps1'; LIBGUESTFS_BACKEND=direct virt-customize --no-network -a '{bootDisk}' --mkdir '{gues...` |
| `migration/v2v-pipeline.ts:2531` | migration.v2v | `cat '{outputDir}'/*.xml 2>/dev/null` |
| `migration/v2v-pipeline.ts:2569` | migration.v2v | `which guestfish >/dev/null 2>&1 && which virt-filesystems >/dev/null 2>&1 && echo ok \|\| echo missing` |
| `migration/v2v-pipeline.ts:2612` | migration.v2v | `bash -c '{fixScript}'` |
| `migration/v2v-pipeline.ts:2841` | migration.v2v | `ls -1 '{outputDir}' \| grep -vE '.(xml\|vmdk\|pid\|exit\|err\|curlcfg)$' \| sort` |
| `migration/v2v-pipeline.ts:2998` | migration.v2v | `stat -c %s '{outputDir}/{diskFile}'` |
| `migration/v2v-pipeline.ts:3057` | migration.v2v | `qemu-img convert -n -p -S 4K -O raw '{outputDir}/{diskFile}' '{devicePath}' 2>&1` |
| `migration/v2v-pipeline.ts:3078` | migration.v2v | `rbd unmap '{devicePath}'` |
| `migration/v2v-pipeline.ts:3109` | migration.v2v | `rm -rf '{outputDir}'` |
| `migration/v2v-pipeline.ts:3124` | migration.v2v | `umount /mnt/hyperv` |
| `migration/v2v-pipeline.ts:3248` | migration.v2v | `rm -rf '/tmp/v2v-{id}'` |
| `migration/v2v-pipeline.ts:3251` | migration.v2v | `rm -f '/tmp/v2v-pwfile-{id}'` |
| `migration/v2v-pipeline.ts:3255` | migration.v2v | `rm -rf '/tmp/nutanix-{id}'` |
| `migration/warm/apply.ts:134` | migration.warm | `{script}` |
| `migration/warm/checksum-detector.ts:62` | migration.warm | `: scan='{…}'; for i in $(seq 0 {…}); do dd if='{…}' bs={…} skip=$i count=1 2>/dev/null \| md5sum \| cut -d' ' -f1; done` |
| `migration/warm/conversion-space.ts:106` | migration.warm | `for d in /var/tmp /tmp; do df -P -B1 "$d" 2>/dev/null \| awk -v d="$d" 'NR==2{print "v2v-space=" d "," $4 "," $6}'; done` |
| `migration/warm/finish.ts:140` | migration.warm | `rbd unmap '{devicePath}' 2>/dev/null` |
| `migration/warm/finish.ts:161` | migration.warm | `pvesm free '{volumeId}' 2>/dev/null` |
| `migration/warm/guest-conversion.ts:550` | migration.warm | `nohup bash -c '{list}' > /dev/null 2>&1 & echo $!` |
| `migration/warm/migration-test.ts:126` | migration.warm | `rmdir --ignore-fail-on-non-empty {list}` |
| `migration/warm/migration-test.ts:209` | migration.warm | `du -B1 -c {list} 2>/dev/null \| tail -n1 \| cut -f1; df -B1 --output=avail '/' \| tail -n1` |
| `migration/warm/nfc-reachability.ts:103` | migration.warm | `{cmd}` |
| `migration/warm/orphan-readers.ts:133` | migration.warm | `pgrep -a -f '^[n]bdkit .* -U /tmp/proxcenter-(vddk\|xapi)-' 2>/dev/null \|\| true` |
| `migration/warm/orphan-readers.ts:160` | migration.warm | `{…}` |
| `migration/warm/target-provision.ts:244` | migration.warm | `blkdiscard '{dev}' 2>/dev/null \|\| true` |
| `migration/warm/vddk-preflight.ts:166` | migration.warm | `{list}` |
| `migration/warm/vddk-reader.ts:179` | migration.warm | `(umask 077; printf '%s' '{…}' > '{…}'); fuser -k '{…}' 2>/dev/null; rm -f '{…}' '{…}'; nohup {list} > '{sock}.log' 2>&1 & echo $!` |
| `migration/warm/vddk-reader.ts:191` | migration.warm | `test -S '{sock}' && echo EXISTS` |
| `migration/warm/vddk-reader.ts:196` | migration.warm | `cat '{sock}.log' 2>/dev/null \| tail -n 20` |
| `migration/warm/vddk-reader.ts:215` | migration.warm | `cat '{sock}.log' 2>/dev/null \| tail -n 40` |
| `migration/warm/vddk-reader.ts:239` | migration.warm | `tail -n 40 '{logFile}' 2>/dev/null` |
| `migration/warm/vddk-reader.ts:250` | migration.warm | `pkill -f '[n]bdkit.*{sock}' 2>/dev/null; rm -f {files}` |
| `migration/warm/warm-pipeline.ts:429` | migration.warm | `out=$(echo \| timeout {THUMBPRINT_TIMEOUT_SEC} openssl s_client -connect {…}{…}' 2>&1); rc=$?; printf '%s ' "$out" \| openssl x509 -fingerprint -sha1 -noout 2>...` |
| `migration/warm/warm-pipeline.ts:1157` | migration.warm | `pkill -f "[n]bdkit.*/tmp/proxcenter-vddk-{id}-" 2>/dev/null; rm -f /tmp/proxcenter-vddk-{id}-*` |
| `migration/warm/xapi-reader.ts:92` | migration.warm | `rm -rf {…}{…}'; (umask 077; mkdir -p {…}{…}'; printf '%s\n' {…}{…}' > {…}{…}'; rm -f {…}{…}'; : > {…}{…}'); fuser -k '{…}' 2>/dev/null; rm -f '{…}' '{…}'; no...` |
| `migration/warm/xapi-reader.ts:133` | migration.warm | `pkill -f {…}{…}' 2>/dev/null; rm -f {files}; rm -rf '{caDir}'` |
| `migration/warm/xapi-reader.ts:154` | migration.warm | `nbdinfo --map --json 'nbd+unix:///?socket={sock}'` |
| `migration/warm/xcpng-node-preflight.ts:43` | migration.warm | `probe: command -v nbdkit; nbdkit nbd --version; command -v nbd-client; command -v nbdinfo; modprobe nbd; test -e /dev/nbd0` |
| `migration/xcpng-pipeline.ts:274` | migration.xcpng | `echo ok` |
| `migration/xcpng-pipeline.ts:373` | migration.xcpng | `mkdir -p ''` |
| `migration/xcpng-pipeline.ts:379` | migration.xcpng | `df -Pk '' \| awk 'NR==2{print $4}'` |
| `migration/xcpng-pipeline.ts:447` | ? | `{nodeIp}` |
| `migration/xcpng-pipeline.ts:464` | migration.xcpng | `rbd unmap '{devicePath}' 2>/dev/null` |
| `migration/xcpng-pipeline.ts:482` | migration.xcpng | `rm -f {list}` |
| `migration/xcpng-pipeline.ts:505` | migration.xcpng | `cat '{…}/proxcenter-mig-{id}-disk{i}.pid.exit' 2>/dev/null \|\| echo RUNNING` |
| `migration/xcpng-pipeline.ts:510` | migration.xcpng | `pkill -P 2>/dev/null; kill 2>/dev/null` |
| `migration/xcpng-pipeline.ts:547` | migration.xcpng | `cat '/proxcenter-mig-{id}-disk{i}.stats' 2>/dev/null` |
| `migration/xcpng-pipeline.ts:572` | migration.xcpng | `stat -c %s '/proxcenter-mig-{id}-disk{i}.vhd' 2>/dev/null \|\| echo 0` |
| `migration/xcpng-pipeline.ts:601` | migration.xcpng | `rm -f '{…}/proxcenter-mig-{…}-disk{…}.pid.exit' '/proxcenter-mig-{id}-disk{i}.stats'; (umask 077; printf '%s ' '{curlConfig}' > '/proxcenter-mig-{id}-disk{i}...` |
| `migration/xcpng-pipeline.ts:610` | migration.xcpng | `echo > '/proxcenter-mig-{id}-disk{i}.pid'` |
| `migration/xcpng-pipeline.ts:650` | migration.xcpng | `rm -f '/proxcenter-mig-{id}-disk{i}.vhd' '/proxcenter-mig-{id}-disk{i}.qcow2'` |
| `migration/xcpng-pipeline.ts:654` | migration.xcpng | `rm -f '/proxcenter-mig-{id}-disk{i}.vhd'` |
| `migration/xcpng-pipeline.ts:802` | migration.xcpng | `rmdir '{dir}' '{slice}' 2>/dev/null; true` |
| `migration/xen-pv-drivers.ts:194` | migration.xcpng | `{list}` |
