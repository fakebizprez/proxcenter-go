# Security gaps to fix in the Go port

The port copies behavior faithfully, except for the gaps below. Go fixes each one when its route is ported. The frozen Node code stays as it is.

For each fix, the harness records the Node behavior, marks the Go result as an intended difference, and tests both an allowed and a refused user.

**Checked** means the code was read a second time to confirm the gap. The others come from one review pass, so confirm them when porting. Unless a row says so, nothing here was tested on a running system. Paths are relative to `legacy/frontend/src/`.

## The general rules

1. A permission check always names the resource it protects. A check that names none needs a global grant.
2. If a permission, tenant or scope lookup fails, the request fails. It never falls back to showing or allowing more.
3. Every connection, cluster or owner id in a request body is checked against the caller's tenant.
4. Anything that changes a node, returns a credential or deletes data writes an audit record.
5. A GET does not change Proxmox, Kubernetes or a guest. That work moves to a background job or an explicit action.

## Phase 1

| Gap | Source | Fix | Checked |
|---|---|---|---|
| A check with no resource passes for a grant on any single VM, node or connection, except for permissions that need a global grant. | `lib/rbac/index.ts:622` | Rule 1. The Go permission check already works this way, and each ported route must use it. | Yes |
| A role whose default scopes are all damaged gives a global grant. | `lib/rbac/index.ts:138` | Such a role grants nothing. Done in `backend/authz`. | Yes |
| With the free edition and no second tenant, Node makes every new user, and every user who signs in without a role, a super administrator. | `lib/auth/communitySuperAdmin.ts:97`, `app/api/v1/users/route.ts` | Grant nothing by default. The administrator picks a role. Done in `backend/signin` and `backend/users`. | Yes |
| Someone who manages one connection can create new ones. | `app/api/v1/connections/route.ts:261` | Need a global `connection.manage` grant. Done in `backend/connections`. | Yes |
| Template deployment does not check the target for `vm.create`, and checks `vm.start` only for API tokens. | `app/api/v1/templates/deploy/route.ts:82` | Check both on the target, for every caller. Done in `backend/templates`. | Yes |
| Migration preflight can install packages as root with only `vm.migrate`, and leaves no audit record. | `app/api/v1/migrations/preflight/route.ts:68` | Move installs to their own action, need `node.manage` on the target node, and audit it. Done in `backend/migrations`. | Yes |
| Preparing a node for warm migration also installs as root with only `vm.migrate`. | `app/api/v1/migrations/warm-node-setup/route.ts` | Need `node.manage` on the node. Done in `backend/migrations`. | No |
| Hypervisor inventory routes do not name the connection they read. | `app/api/v1/vmware/[id]/vms/route.ts:21` and the Hyper-V, Nutanix and XCP-ng equivalents | Check `connection.view` on that connection. Done in `backend/hypervisors`. | Nutanix only |
| Deleting storage content checks the owner only for ISO and import files. | `app/api/v1/connections/[id]/nodes/[node]/storage/[storage]/content/[volid]/route.ts:61` | Check that a disk or backup belongs to one of the tenant's guests. Done in `backend/nodes`. | Yes |
| Cancelling an upload does not check who started it. | `app/api/v1/connections/[id]/nodes/[node]/storage/[storage]/upload/route.ts:155` | Tie the upload to its user and storage. Done in `backend/nodes`. | No |
| Restoring into a virtual datacenter checks only the GPU quota. | `app/api/v1/connections/[id]/nodes/[node]/restore/route.ts:373` | Check CPU, memory, VM count and storage too. Done in `backend/provision` and `backend/quota`. | No |
| The node upgrade route returns a raw terminal ticket with only `node.manage`. | `app/api/v1/connections/[id]/nodes/[node]/apt/upgrade/route.ts:30` | Need `node.console`, and never return the ticket. Done in `backend/nodes`. | Permission only |
| The virtual datacenter list and usage history show everything in the tenant when the grant lookup fails. | `app/api/v1/vdcs/route.ts:58`, `app/api/v1/vdcs/[id]/usage/history/route.ts:55` | Rule 2. Done in `backend/vdc`. | List only |
| Backup Server binding routes check for a super admin but not for the provider tenant. | `app/api/v1/admin/vdcs/[id]/pbs-bindings/route.ts:14` | Add the provider tenant check. Done in `backend/vdcadmin`. | No |
| Deleting a Backup Server binding ignores the virtual datacenter in the URL. | `app/api/v1/admin/vdcs/[id]/pbs-bindings/[bindingId]/route.ts:18` | Check that the binding belongs to it. Done in `backend/vdcadmin`. | No |
| Deleting a virtual datacenter continues when the check for remaining guests fails. | `lib/vdc/index.ts:994` | Rule 2. Done in `backend/vdcadmin`. | No |
| Revoking one session leaves the user's kubectl access in place. | `lib/auth/sessions.ts:183` | Decide what one session should revoke, then make it consistent. Every way to end a session now takes kubectl access away. Done in `backend/signin` and `backend/users`. | No |
| The repeated check of console rights keeps the console open when the lookup fails. | `lib/console/rightsCheck.ts:314` | Retry briefly, then close the console. Done in `backend/console` and `backend/socket`. | No |
| First-run setup is open to anyone who can reach the server until a user exists. | `app/api/v1/auth/setup/route.ts:35` | Always need the setup token. Done in `backend/signin`. | No |
| Login lockouts can be listed and lifted across all tenants. | `lib/auth/loginLockout.ts:306` | Limit to the caller's tenant, except for the provider. Done in `backend/compliance`. | No |
| Someone limited to some machines can lift any alert silence in the tenant. | `app/api/v1/alerts/silence/route.ts:100` | Use the same scope check as creating one. Done in `backend/alerts`. | No |
| Running tasks, storage and resource overviews are not narrowed to the caller's scope. | `app/api/v1/tasks/running/route.ts:194`, `app/api/v1/storage/route.ts:58`, `lib/resources/overviewBuilder.ts:824` | Filter by infrastructure scope. Done in `backend/tasks`, `backend/fleet` and `backend/resources`. | No |
| Favorites use a shared "anonymous" user when there is no session. | `app/api/v1/favorites/route.ts:17` | Refuse without a live session. Done in `backend/session`. | Yes |
| Compliance profiles trust the connection and author sent in the body. | `app/api/v1/compliance/profiles/route.ts:41`, `app/api/v1/compliance/profiles/[profileId]/activate/route.ts:30` | Rule 3, and take the author from the session. Done in `backend/compliance`. | No |
| Anyone with `connection.view` can read the cluster join information. | `app/api/v1/connections/[id]/cluster/config/route.ts:26` | Need `connection.manage` for the join details. Done in `backend/cluster`. | No |
| Deleting a Velero schedule needs only `backup.view`. | `app/api/v1/k8s/clusters/[id]/velero/schedules/route.ts` | Need `backup.delete`. Done in `backend/k8svelero`. | No |
| Reading a finished task can unlock a VM over SSH. | `app/api/v1/tasks/[connectionId]/[node]/[upid]/route.ts:850` | Rule 5. Done in `backend/tasks`: it never unlocks. | Yes |
| Reading Kubernetes workers or infrastructure can delete objects with only `k8s.view`. | `app/api/v1/k8s/clusters/[id]/workers/route.ts:60`, `lib/k8s/infra/install.ts:293` | Rule 5. Done in `backend/k8sbricks` and `backend/k8sbuild`: reading looks into the database and changes nothing. | No |
| Moves between virtual datacenters, energy use and datacenter lists accept a grant on any single object and are not filtered. | `app/api/v1/vdc/moves/route.ts:16`, `app/api/v1/vdcs/[id]/green/route.ts:33`, `app/api/v1/vdcs/[id]/datacenters/route.ts:59` | Rule 1, and filter by scope. Done in `backend/vdc` and `backend/datacenter`. | No |
| The virtual datacenter filter shows everything when a grant has a scope type it does not know. | `lib/rbac/vdcVisibility.ts:17` | Ignore the unknown grant. | No |
| Capturing a Backup Server fingerprint checks for a super admin but not for the provider tenant. | `app/api/v1/admin/pbs-connections/[id]/fingerprint/route.ts:14` | Add the provider tenant check. Done in `backend/providerconns`. | No |
| Shared bridges can be changed with a lower permission through the virtual datacenter update than through their own route. | `app/api/v1/admin/vdcs/[id]/shared-bridges/route.ts:59` | Use the higher permission in both. Done in `backend/vdcadmin`. | No |
| Applying a storage policy reports a VM as unchanged when reading or writing it failed. | `lib/vdc/driveGuard.ts:254` | Report the failure. Done in `backend/provision`. | No |
| Any signed-in user can read all visible roles and the permission catalog. | `lib/auth/actingUser.ts:44` | Need `admin.rbac.view` for browser sessions too. Done in `backend/rbac`. | No |
| Incidents looked up by alert are not limited to alerts the caller can see. | `app/api/v1/incidents/by-alerts/route.ts:22` | Filter by alert visibility. This one is Phase 3. | No |
| The migration interval route does not check the source connection it is asked about. | `app/api/v1/migrations/sync-interval/route.ts:19` | Check `vm.migrate` on that connection. Done in `backend/migrations`. | No |
| The SSHFS check is not tied to a connection or node. | `app/api/v1/connections/[id]/nodes/[node]/check-sshfs/route.ts:24` | Rule 1. Done in `backend/nodes`. | No |
| File restore jobs are listed for the whole tenant when no connection is given. | `app/api/v1/guest-file-restore/jobs/route.ts:46` | Filter by scope, and move cleanup out of the GET. Done in `backend/filerestore`. | No |
| The shared storage check creates and deletes a volume without an audit record. | `app/api/v1/connections/[id]/guests/[type]/[node]/[vmid]/remote-migrate/shared-storage/route.ts:66` | Rule 4. Done in `backend/guests`. | No |
| Several node routes check the connection instead of the node. | `app/api/v1/connections/[id]/nodes/[node]/disks/route.ts:35` and the matching ceph, notes, replication, report, sensors, syslog, system and updates routes | Check the node. Done in `backend/nodes` and `backend/ceph`. | No |
| Automatic high availability settings can be saved for a connection that does not exist. | `app/api/v1/connections/[id]/ha/auto-ha/route.ts:53` | Load the connection first. Done in `backend/ha`. | No |
| High availability writes do not validate the service id, and treat any failed read as "does not exist". | `app/api/v1/connections/[id]/ha/[sid]/route.ts:79` | Validate the id, and create only after a real "not found". Done in `backend/ha`. | No |
| Deleting a connection skips the check for linked features when the orchestrator does not answer. | `lib/connections/connectionUsage.ts:29` | Rule 2. Done in `backend/connections` for links in the database. Links only the orchestrator knows wait for Phase 3. | No |
| For Hyper-V, the setting that skips certificate checks turns encryption off completely. | `app/api/v1/hyperv/[id]/status/route.ts:41` | Keep TLS on, and skip only the certificate check. Done in `backend/hypervisors`. | No |
| Some Kubernetes routes validate the request before checking the permission. | `app/api/v1/k8s/clusters/[id]/shells/route.ts` | Check the permission first. Done in every Kubernetes route Go answers. | No |

## Found while porting

| Gap in Node | Go |
|---|---|
| Any signed-in user could read the visible roles and the permission list. | Closed in `backend/rbac`. |
| An administrator of roles could give permissions they do not hold, or prolong a service desk assignment whose role they could not give. | Closed in `backend/rbac`. |
| A token could be made with reading scopes its maker does not hold. | Closed in `backend/apitoken`. |
| Reading a role, or someone's effective rights, showed protected users and users of other tenants. | Closed in `backend/rbac`. |
| A service account with a protected role could be changed by an ordinary administrator. | Closed in `backend/serviceaccounts`. |
| Key recovery reported success when no recovery key exists. | Closed in `backend/encryption`. |
| First-run setup was open to anyone who reached the server first. | Closed in `backend/signin`: it needs the setup token, which is written to the log. |
| Revoking one of your own sessions left kubectl access in place. | Closed in `backend/signin`. |
| Address management of a tenant network showed guests of other tenants with the same number. | Closed in `backend/vdcnet`. |
| A tenant saving its identity provider could restore an e-mail domain the provider had just removed. | Closed in `backend/tenants`. |
| Tenant network routes accepted a grant on any connection. | Closed in `backend/vdcnet`: they check the vDC's own connection. |
| Name servers of a shared EVPN network could be changed for vDCs where the user has no right. | Closed in `backend/vdcnet`. |
| A zero byte in a request made the audit row fail. | Closed in `backend/audit`. |
| An uploaded SVG logo is served without a content security policy, so its script runs when its address is opened. | Closed in `backend/branding`: drawings get a strict policy. |
| Single sign-on settings let an ordinary administrator choose a default role with network identity permissions. | Closed in `backend/signin` and `backend/tenants`: the default role follows the rules of a mapped one, and nobody saves a role with permissions they do not hold. This also covers LDAP and the identity provider of a tenant. |
| A new issuer or LDAP address keeps the stored secret, which is then sent to the new address. | Closed in `backend/signin` and `backend/tenants`: a changed issuer, token address or LDAP address needs its secret again. |
| Someone with `admin.users` can set the password of a user who has more rights, and take over the account. | Closed in `backend/users`: setting the password of someone else needs every permission that person holds. |
| Someone with `admin.apitokens` in the provider tenant can delete a super admin's tokens. | Closed in `backend/serviceaccounts`: only a super admin lists or changes the tokens of a protected user or service account. Protected users still manage their own. |
| Ending someone else's session leaves their kubectl access in place. | Closed in `backend/users`. |
| A tenant network that is in use can be deleted while a node does not answer. | Closed in `backend/vdcnet`: it refuses when the configuration of any guest cannot be read. |
| When a cluster does not answer, its VNIs count as free, and two networks made at once can pass the quota or get one VNI. | Closed in `backend/vdcnet`: it refuses, for VLAN tags too, and only one network is added at a time. |
| A stored credential of a key service goes to a new address when somebody changes only the address. | Closed in `backend/keyring`: a new address needs the credential again. |
| Another Vault with a key of the same name can replace the one that wrapped the stored keys, which then never open again. | Closed in `backend/keyring`: the new service must open a stored key first. |
| A grant on a tag or pool lets a user make the server ask clusters of other tenants. | Closed in `backend/api`: only connections the caller may use are asked. |
| An ordinary administrator can prolong a grant with network identity permissions, which only a super admin may give. | Closed in `backend/rbac`. |
| The target of a scope is stored in any form, so a grant on a connection can hide a node, and lists show more than the giver may give. | Closed in `backend/rbac` and `backend/authz`: each kind of scope has one form, and a stored one of another form gives nothing. |
| A sign-in with the old password that is still running undoes a reset of the password. | Closed in `backend/signin`: the sign-in fails. |
| When the provider's single sign-on or directory takes over a local account, its password goes, but whoever signed in with it stays signed in. | Closed in `backend/signin`: their sessions end, with their access to clusters. |
| Requiring a group for sign-in through the directory lets everybody in when the list of groups is empty. | Closed in `backend/signin`: the setting needs a group, and without one nobody gets in. |
| Disabling or deleting a tenant ends the sessions of its users and leaves their kubectl access in place. | Closed in `backend/tenant`. |
| A new proxy address for single sign-on, or a new address for the AI assistant, keeps the stored password or key, which is then sent there. | Closed in `backend/signin` and `backend/settings`. |
| Someone with `admin.tenants` can give a new member a role with permissions they do not hold, and change a protected user. | Closed in `backend/tenants`, which now uses the rules of `backend/rbac`. |
| A free address is suggested although the configuration of a guest cannot be read, so it may be in use. | Closed in `backend/vdcnet`. |
| An SSH command that a signal ended counts as a success. | Closed in `backend/nodessh`: it has failed. |
| The output of an SSH command is kept in memory without a limit. | Closed in `backend/nodessh`: above 64 MiB the command is stopped and fails, unless the caller reads the output as it arrives. |
| Someone with `admin.settings` in the provider tenant can point single sign-on at an identity provider of their own, and sign in there as any existing user, a super admin too. | Closed in `backend/signin`: single sign-on and LDAP of the provider are changed by a super admin only. |
| A name such as `..` in a request could reach another Proxmox address. Deleting a snapshot with that name deleted the guest, with only `vm.snapshot`. | Closed for every route in `backend/gateway` and `backend/proxmox`: such a path is refused. |
| A virtual datacenter tenant could write backups to a foreign storage by sending the storage or node as something other than text. | Closed in `backend/backupjobs`. |
| The headers of metric servers and webhooks, which can hold tokens, were written to the audit log, and reading them left no audit row. | Closed in `backend/cluster`. |
| A tenant could upload or delete through a node outside its virtual datacenter. | Closed in `backend/nodes`. |
| Kept sensor readings were shown before the tenant check. | Closed in `backend/nodes`. |
| A grant on one node could change replication jobs of guests on other nodes. | Closed in `backend/nodes`. |
| A failed storage scan could repeat the storage password in an encoded form. | Closed in `backend/nodes`. |
| A hypervisor or Proxmox connection with a new address kept its stored secret in several cases, and sent it there. | Closed in `backend/connections`. |
| A storage could be removed without a readable node list, and any grant showed the pools. | Closed in `backend/clusters`. |
| The backups of a guest accepted a `backup.view` grant on any object, and address lookups trusted the node named in the body. | Closed in `backend/guests`. |
| Preparing a migration took a guest number containing 404 for a missing resource. | Closed in `backend/guests`. |
| Turning off the certificate check of a hypervisor does not ask for its password again. | Closed in `backend/connections`. |
| The login to an XCP-ng pool follows the address a pool member names as its master, without the check on tenant addresses. | Closed in `backend/connections` and `backend/hypervisors`: the login does not follow it. |
| Cluster options write the proxy address, which can hold a password, to the audit log and show it with `connection.view`. | Closed in `backend/audit`, which masks the password in every address it writes, and in `backend/cluster`: only someone with `connection.manage` sees it. |
| The content list of a shared storage shows a tenant the volumes and VM numbers of others. | Closed in `backend/nodes`: a tenant sees the disks and backups of its own guests. |
| The audit row of a download by URL holds the whole address, with any password in it. | Closed in `backend/nodes`. |
| Metrics of several guests can be asked with a type or node that is not checked. | Closed by the rule on paths in `backend/proxmox`, as far as `..` goes. |
| In a move between clusters without a copy, a write that timed out after it worked could leave the guest on both clusters, and a lost answer while taking it off the source undoes nothing. | Closed in `backend/guests/handover.go`: after every lost answer it finds out what happened. The guest goes back to the source only when the target is known not to have it. Otherwise a person gets the commands, in order. |
| Through one node, Proxmox takes the disk service (OSD) of any node in or out, so a grant on one node reached them all. | Closed in `backend/ceph`. |
| A cluster that did not answer counted as using no VNI when an EVPN zone was declared. | Closed in `backend/vdcnet`: it refuses. |
| A tenant user could restore files into, or test, a guest outside their virtual datacenters. | Closed in `backend/filerestore`. |
| The public backup list showed guests without `backup.view` and backups outside the tenant's namespaces. | Closed in `backend/pbs`. |
| The check of the SSH address of a file restore ignored failed name lookups, and errors showed tenants internal addresses. | Closed in `backend/filerestore`. |
| A virtual datacenter tenant could stop any task, and the public metrics gave them every storage of the provider. | Closed in `backend/tasks` and `backend/inventory`. |
| Live events ignored grants on guests, and health score, forecast, plan and report were not narrowed. | Closed in `backend/inventory` and `backend/resources`. |
| Migration to another cluster restored high availability and replication of any id with only `vm.migrate`. | Closed in `backend/moves`. |
| A move resumed after a restart could delete a new guest that had taken the same number, and a copy whose end was unknown could run twice. | Closed in `backend/moves`: an unknown end is treated as unknown. |
| A tenant's restore without a storage could write to storages outside the virtual datacenter. | Closed in `backend/provision`. |
| The backup metrics of a virtual datacenter tenant count backups of unknown owner in the provider's root namespace. | Closed in `backend/inventory`. |
| A container without `cores` counts as one processor against a quota, although it may use all. | Closed in `backend/provision`: it counts as all processors of its node. Taking the number away counts too. |
| The EFI and TPM disks of a deployment do not count against the storage quota. | Closed in `backend/templates`. |
| A provider's migration into a tenant's virtual datacenter is not held to its quota. | Closed in `backend/moves`: a copy to another cluster must fit in the datacenter it joins, and land on one of its nodes. A migration inside a cluster stays in its datacenter. |
| Removing a network card with `delete` leaves its address reserved. | Closed in `backend/provision`. |
| Deleting an EVPN zone while someone adds a cluster to it can leave the zone in Proxmox without a row. | Closed in `backend/vdcnet`: only one change of a zone runs at a time. |
| Someone with a grant on one connection could trust or forget SSH host keys of others. | Closed in `backend/hostkeys`. |
| A grant on one guest was enough to set the key of the secure notes. | Closed in `backend/securenotes`. |
| The audit log held the hash and salt that prove the key of the secure notes. | Closed in `backend/securenotes`. |
| A new virtual datacenter could take over the pool of another one, or a shared zone, and delete it later. | Closed in `backend/vdcadmin`. |
| A Backup Server binding with an empty namespace gave a tenant the whole datastore. A second binding broke the first, and removing one revoked a token both used. | Closed in `backend/vdcadmin`. |
| A storage policy was taken off a cluster although its storage could not be read. | Closed in `backend/storagepolicy`. |
| Restoring a configuration without a super admin opened first-run setup. | Closed in `backend/configbackup`: such a file is refused. |
| A restored configuration gave the built-in roles the permissions of the file until the next start, also one that was taken off them since. | Closed in `backend/configbackup`: they get those of the running version in the same transaction. |
| The task center shows every migration to anyone with a grant on one object. | Closed in `backend/tasks`. |
| Alert rules store the id of any connection. | Closed in `backend/alerts`. |
| A stored model key can be sent to another address, also through a redirect. | Closed in `backend/settings` and `backend/modelhost`. |
| An approved action of the assistant can run again after a server error, or on a second server. | Closed in `backend/assistant`: it runs at most once. |
| Tools of the assistant show Ceph, migrations and storages beyond the grants of the user, and every virtual datacenter to a grant of an unknown kind. | Closed in `backend/assistant`. |
| The password of the cluster's HTTP proxy was in a command line on the node, where every account can read it. | Closed in `backend/migrations`: it is sent as input. |
| A Hyper-V disk path with `..` led out of the share. | Closed in `backend/hypervisors`. |
| A batch of migrations stored a bridge, node, library folder and disk paths without checking them. | Closed in `backend/migrations`. |
| Single sign-on settings put the password of the proxy in the audit log. | Closed in `backend/audit`. |
| Whoever had the one-time id of a console could connect to it, without a session. | Closed in `backend/console`: only the web session that asked for it can. |
| The shell of a node needed `node.console` on the connection, not on the node. | Closed in `backend/console`. |
| A private key in the certificate field of an upload was stored in the clear. | Closed in `backend/certs`: certificates are written again before they are stored. |
| The cold migrations overwrote a cancellation that is only in the database. | Closed in `backend/migrations/engine`: a job that was cancelled stays so, whatever a step writes later. |
| A single migration and a batch at the same moment could both take one machine. | Closed in `backend/migrations`: all of them take the same lock. |
| Passwords and sessions of ESXi, vCenter, Nutanix, Hyper-V and XCP-ng stood in commands on the node, where each of its users could read them. | Closed in `backend/migrations/engine`: they go there as input. The session of a warm XCP-ng migration is still visible in the arguments of nbdkit, which takes it from nowhere else. |
| A warm migration took a block for equal when it could not be read on either side. | Closed in `backend/migrations/engine`: that ends the migration. |
| After a failed migration, a volume was removed by its name, also when the storage never said that it made it. | Closed in `backend/migrations/engine` before it shipped: it is only told. |
| Reading the kubectl accesses of a cluster deleted accounts in it with only `k8s.view`. | Closed in `backend/k8saccess`: a background job does it. |
| The regular check of kubectl accounts emptied a namespace called `proxcenter-users` that someone else had made. | Closed in `backend/k8saccess`: it leaves that namespace alone. |
| Whoever had the id of a pod terminal could connect to it. | Closed in `backend/k8spods`: only the web session that asked for it can, and its rights are checked again. |
| The list of a registry could send its credentials to another server. | Closed in `backend/k8sregistry`. |
| A line break in the secret of a backup target got into the credentials file of Velero. | Closed in `backend/k8stargets`. |
| The backups of cluster nodes showed a tenant with a virtual datacenter the newest backup on the whole Backup Server. | Closed in `backend/k8snodes`: only the namespaces of the tenant count. |
| The Kubernetes topology told a tenant which guests others have on a shared cluster, through a node with a made-up name. | Closed in `backend/k8stopology`: only the tenant's own guests are compared. |
| The right to see, restore or delete backups on any one object opened those of a whole Kubernetes cluster. | Closed in `backend/k8svelero` and `backend/k8setcd`: it must hold for the cluster. |
| The list of custom resources did not check the namespace in its address. | Closed in `backend/k8sviews`. |
| The addresses of Git repositories could show a password. | Closed in `backend/k8sviews`. |
| The test of a login to a guest sent the password or used the key before the user had seen the host key. | Closed in `backend/filerestore`: with `onlyHostKey` a test shows the key and signs in nowhere. The app asks for that first. |
| A tenant that made, changed or deleted a network applied everything that waited on the whole cluster: the half-done work of an administrator, and the unloaded cards of every node. | Closed in `backend/netguard`: ProxCenter looks first, and changes nothing while something of somebody else waits. |
| Whoever applied the network of a cluster did not see what else that would take. | Closed in `backend/sdn`: it answers with the list, and applies once the digest of that list comes back. |
| When its apply failed, a network over several virtual datacenters went live later without its firewall, which keeps tenants apart. | Closed in `backend/netguard`: the database remembers which networks need it, and it is turned on right after the apply that takes them, or a minute after somebody applied in Proxmox. |
| The sync of a zone finished its deletion when it waited to be deleted, and the sync of an EVPN zone applied a change that parted it from the database. | Closed in `backend/vdcadmin` and `backend/vdcnet`. |
| A client that sent the beginning of a form and stopped kept its connection for good, without an account. Enough of them, and nobody got in. | Closed in `backend/edge/body.go`: a body has 30 seconds of waiting, and each KiB that arrives buys one more. This holds for every route, and an upload that is faster than that goes on as long as it takes. |
| Anybody could give their account a name so long that its session fits into no browser, and never sign in again. | Closed in `backend/users` and `backend/signin`: a name has 200 characters at most, as in an invitation, and the session keeps no more of one that an identity provider sends. |

## Invitations and passwords

These routes are our own, so no recording shows a difference. `docs/invites.md` has the design.

| Danger | What stands in its way |
|---|---|
| Whoever has `admin.users` in a tenant can make an account for any address with a password they know, and would get into the next tenant of that person too. | `backend/signin/own.go` knows which passwords people set themselves. An account with another one joins no tenant with a link until its owner sets a new password, with the link of a letter if there is a mail server. Joining also ends every other session of the account, and an identity provider or a directory that takes an account over with its password ends all of them, so nobody comes along who signed in with a password that is gone. Adding a member as the provider does not ask, as before. |
| A link gives more than its sender may give, or goes on doing so after they lost the right. | The sender is checked when the link is made, and again with the rights of that moment when somebody uses it. A role that changed since makes the link useless. No link gives a protected role. |
| An administrator of a tenant sends a text or a link of their own from the provider's mail server. | The letter has nothing the inviter could write. It names their address only when it is a plain one, because an account can be made with nearly any text for an address. |
| Anybody with one working link fills the audit log of the provider, or guesses at the present password with it. | A form with mistakes leaves no row, and refusals about one link have a limit. Only 5 passwords in 10 minutes are compared with the present one. |
| An administrator finds out who has an account elsewhere. | The answer to an invitation is the same for every address. A reason about an account is only in the log of the provider. |
| Whoever runs a mail server gets an account that reaches many tenants. | Super admins, provider admins, the service desk, and whoever may change something at the provider get no link for a new password. The second factor stays for everybody else. |
| Any site opens a link of its own in the browser of somebody whose invitation is on the screen. The button there would join the other tenant, or change the password of another account. | The form names the link that its page showed (`backend/portal/link.go`), and nothing is sent for another one. The page for a new password says for which address it is. |
| Changing the own password with `PATCH users/{id}` does not ask for the old one. | That route is recorded and stays. `POST auth/password` asks for it, and only that one makes the password the person's own. |

## Guest walls

The original let every guest of a virtual datacenter send with any address of its network: that of a neighbor, of a load balancer or of the gateway. `docs/guest-walls.md` closes that for new guests, and for others as soon as somebody puts a wall up. These gaps were found while it was built, and none of them shipped:

| Gap | Closed |
|---|---|
| An address that could not be taken out of the list of a guest was given out at the second try, although the guest could still use it. | In `backend/walls`: the row says what may still be in Proxmox. |
| A tenant could avoid the wall by making a guest first and putting its card on the network afterwards, or by moving it there from another virtual datacenter. | In `backend/walls`, `backend/provision` and `backend/moves`: such a guest is held like a new one. |
| A tenant could get rid of the wall by replacing the identifier of a machine or the cards of a container. | In `backend/provision` and `backend/walls`. |
| A tenant could get rid of the wall by restoring a backup from before over the guest. When its firewall was off and had a rule, both switches of the wall went off for good. | In `backend/walls`: they stay, and the guest waits for a person when something would wake up. In `backend/provision`: it does not start before its wall is there. |
| Whoever ran one guest could take the shared address of another guest, also of one that they may not see. | In `backend/walls`: the caller must be allowed to change the walls of all guests that have it. |
| An address of a balancer that could not be taken from another guest was given to its machine later, although the caller was told that it failed. | In `backend/walls`: nothing is left of such an attempt, and the job takes an address from others before it gives it to a card. |
| Zones and the firewall pages could switch off what a wall needs. | In `backend/zones` and `backend/firewall`. |
| A copy or a restored backup of a machine whose outbound traffic was blocked would have been open. | In `backend/walls`: it is read from the firewall that came with it. |
| The audit log had only the id of a network, backup job or service account, so nobody could tell later what was deleted. | Closed in `backend/audit` with `Called` and `Made`: the route gives the name that it has read itself, never one from the request. |
| The page of a machine called its outbound traffic blocked, and a card held, although somebody had taken that away in Proxmox. | In `backend/walls` and `backend/portal`: each protection and each card says for itself whether it is in effect. |
| The untouched form for a new rule opened the whole machine. A rule for the private network opened its port on the public address when it was moved up. | In `backend/portal/firewall.go`: both ask first, and name who reaches what. |
| A form for a new rule that was sent twice made two. Whoever deleted one of them believed that the port was closed. | In `backend/firewall/tenant.go`: a rule that says what another one says is refused, also when both come at once. |
| A tenant could fill the file with the rules of a guest, which all nodes share, without end. | In `backend/firewall/tenant.go`: at most 200 rules. |
| A tenant who may write rules could have written one that passes for ours, or have hit one of ours because the list had changed. | In `backend/firewall/tenant.go`: marks are refused, and every change is bound to the list that its caller saw. |

This one stays, and the provider has to know it: a rule without a mark of ours counts as one of the tenant, also when the provider wrote it by hand. `docs/install.md` says before the update where such a rule belongs.

## Public addresses

The original has none. These are the ways in which one tenant could get at the address of another one, or shed what protects its guest. `docs/public-addresses.md` closes them, for a tenant and for the provider:

| Way | Closed |
|---|---|
| A clone, a backup or a snapshot brings the public card of a guest along, with its address and its rules. The address may belong to somebody else by now. | In `backend/provision`: the card is taken out before the guest starts, and a start is left out when that fails. In `backend/guests`: such a rollback is refused. |
| A guest moves to another cluster by a recovery, or comes back from there, with the card of an address that belongs to somebody else by now. | In `backend/recovery`: the card, its rules and its list go before the copy can start, and its cards are looked at again right before that. |
| Somebody puts a card on the public network in Proxmox. | A guest of a virtual datacenter does not start with it (`backend/guests`). With a wall it can send nothing there (`backend/walls`). The hourly look tells the provider. |
| Who may change the cards or the firewall of a guest changes the public card, or deletes the rule that closes it. | Both are refused in `backend/provision` and `backend/firewall`, also in a draft and for the provider. |
| A backup that is restored over its own guest brings back ports that were closed since. | In `backend/provision`: the guest does not start before its rules are those of today. |
| A guest is in no list for a moment, or its number belongs to a new guest, and its address goes to somebody else while it still has it. | `backend/publicips/proof.go` frees an address only when it is proven that the card is gone. |
| The address is taken off between the check of a rollback or a restore and the end of its task, and the card comes back for an address that somebody else gets. | The card is claimed for that time (`backend/publicips/held/claim.go`), and the guest is read again afterwards. |
| Who gets the number of a deleted guest reads the address of the tenant before, or is held back by it. | The kind and the identity count beside the number, and an address is named only to its own tenant (`backend/publicips/held/cards.go`). |
| A balancer puts an address on a machine that it has given back, or on a guest that got the number of its machine. | Both are refused right before the first change (`backend/publicips/owner.go` and `engine.go`). |
| Somebody forgets to name who may come in, and the whole internet reaches SSH or a database. | In `backend/portal/publicips_steps.go`: the page asks first and names what is reached. Through the API nobody asks. |
| Why an address could not be put on a guest was told with the request to Proxmox in it. | In `backend/publicips/engine.go`: only what Proxmox said, without the names of hosts, and the portal shows a number instead. |
| Two providers have the same pool open. Who saves last undoes a reservation of the other one, and a tenant gets the address of a router. | A change names the state it was made from, and anything else is refused with `CHANGED` (`backend/publicips/pools.go`). |
| The provider settles an address by mistake while a guest that nobody can reach still has it. | It types the address, and is refused while the guest surely has the card. A guest that comes back can send nothing there (`walls.Abandon`). |
| An error about an address or a wall names a node, or has the address of a cluster. | A tenant reads only that the cluster does not answer. The words go into the log of the server. |
| The provider changes an address or a DNS zone of a tenant, and nothing tells the tenant who it was. | The log of the tenant has a row too, without the IP address and browser of the provider. |
| A new route gives something of another tenant away. | `TestBorders` in `backend/server` asks each new route as everybody who may not, and fails when one below a virtual datacenter is not in its list. |

## Load balancers

The original has none. A balancer stands in the network of a tenant and on the internet, on a machine of the provider. `docs/load-balancers.md` closes these ways:

| Way | Closed |
|---|---|
| A tenant reaches the network of the provider, or that of another tenant, through a target. | A target is a guest of the same virtual datacenter or an address of that one network, checked when it is saved and each time the file is built. The firewall of the machine is the second wall. |
| Somebody who does not see a guest opens it to more people, by changing the port of a listener that has it as a target already. | `wished` in `backend/balancers/routes.go`: without `vm.view` on it, its listener can only stay as it is, lose the target or be closed. |
| A name, a path or a host adds a line to the file of HAProxy. | `backend/balancers/words.go`: a line is a constant with places for typed words. |
| A tenant serves TLS with the certificate of another one, or reads a key. | Certificates are looked up with the virtual datacenter. No answer, log, command or audit row has a key. |
| The machines show in a list, a console or an error of a tenant. | They are in a pool of the provider. `TestNothingShows` asks every route that reads. |
| Another machine has the number of one of ours by now, and gets a command or is deleted. | Its name, mark and identifier are compared before each command, and once more before it is deleted. |
| An address goes to somebody else while a machine still has it. | The machine loses its cards before it goes, and the addresses go back only when every machine is gone. |
| An old file of the configuration, or a copy of the server, changes the machines that serve. | Everything rests after an import until the provider has compared the rows with the machines. |
| A copy of the whole database that comes back, or is started beside the first one, changes guests to what it says. | The server notices a copy that was played back and rests as after an import. For a copy of the files there is `PROXCENTER_AT_REST`, see `docs/standby.md`. |
| After an import from before a guest got its public address, the job took that address from it, although the walls rest. | It clears up only behind a card that may send nothing any more, and never while the wall rests. |
| A change that forgets the listeners closes all ports, or a listener without networks is open to everybody. | What is left out of a change stays, and a listener without networks is refused. |
| The number and node of a machine come into the log of a tenant, through its network. | What the job of the walls did is in the log of whoever has the guest in a pool. |
| Somebody who may only look lets the machines run any number of commands. | Of many who ask how the targets are, one asks the machines, every ten seconds at most. |

## Phase 3

These routes are replaced by our own designs. The new designs must not repeat these gaps.

- Rolling updates and DRS rules accept a grant on any one cluster for work on another (`lib/rolling/relayRequest.ts:15`).
- Failover, failback and emergency actions share one general permission. They need their own (`app/api/v1/orchestrator/replication/plans/[id]/failover/route.ts:13`). Closed in `backend/recovery`: they also need `vm.migrate` on both clusters, and an emergency start needs the name of the plan.
- Updates to replication jobs, recovery plans and alert rules do not check a changed cluster against the tenant (`app/api/v1/orchestrator/replication/jobs/[id]/route.ts:61`). Closed for replication and recovery: a plan keeps its clusters, and each request checks both.
- Several tenant checks are skipped when the cluster is missing from the request, or pass when the lookup fails (`lib/orchestrator/executionScope.ts:41`). Closed for replication and recovery, which read the clusters from the plan.
- The migration check answers "safe" on any error (`app/api/v1/orchestrator/drs/check-migration/[vmid]/route.ts:95`).
- The recovery plan list shows two sample plans when the orchestrator fails (`app/api/v1/orchestrator/replication/plans/route.ts:12`). Closed in `backend/recovery`, which shows an error.
- Vulnerability scans need only `node.view` and write no audit record on the Node side (`app/api/v1/cve/[connectionId]/route.ts:66`).
- The Kubernetes provisioning status returned the cluster's admin credentials without an audit record. Closed: `backend/k8sruns` never answers with a credential, and a build stores only an account of its own for ProxCenter.
- Creating DRS recommendations and running an evaluation do the same work under different permissions, with no audit record (`app/api/v1/orchestrator/drs/evaluate/route.ts:10`).
- DRS recommendations, migrations and snapshots without a connection are shown to every tenant (`app/api/v1/orchestrator/drs/recommendations/route.ts:24`).
- Report ownership is checked only inside the orchestrator, so our version must check it (`app/api/v1/orchestrator/reports/[id]/route.ts:10`).
- Kubernetes provisioning status and logs left the tenant check to the orchestrator. Closed in `backend/k8sruns`: a run is looked up by its tenant, and then its own rights are checked.

## The portal for tenants

Its pages are our own, so no recording shows a difference. It has no rights of its own: each page asks the routes with the cookie of its visitor. `docs/portal.md` has the design.

| Danger | What stands in its way |
|---|---|
| Another site sends a form of the portal, or shows a page of it in a frame. | The server refuses writes from other sites, as for every route. Cookies are `SameSite=Lax`, and `frame-ancestors` is `'none'`. |
| The name, the notes or a tag of a machine bring a script into a page. | templ escapes all text, and a test finds every way around that. The policy of a page allows no script and no style inside of it, and none from another site. |
| A form acts in another tenant or virtual datacenter than its page said, because another tab has opened that one. | Each form names both. With another tenant nothing is sent. The virtual datacenter of the form is opened again, and a page that only reads itself again opens none for the other tabs. |
| A number belongs to another machine since the form was made. | Every form that destroys something, switches off at once or makes a disk larger has the identifier of the machine. A snapshot or a backup is named with its moment, and a disk with its volume. |
| After a lost answer, somebody presses again and gets a second machine, or replaces one twice and loses what was written since. | Forms that make something have a key, see `docs/safe-retries.md`. For a replacement there is no button to do it again: that starts at the backup, and takes the name. |
| Somebody takes a machine off a network, reads that it is done, and it is still connected. | A page says what has come of a change: done, still going on, or waiting for the next start. Until then the card stays in its table. |
| A page has a password or a secret that the browser keeps. | No page and no cookie has what was typed as a secret. A form that can be sent once more is sealed, for one person and 30 minutes. Recovery codes come once, and no page may be stored. |
| An address leads from the sign-in to another site. | Only addresses below `/portal` count. |
| A prepared link signs somebody in as somebody else, in the tenant of a customer who runs an identity provider. What they type then belongs to that customer. | Only a page of the portal starts a sign-in there, and never while somebody is signed in. Every other link shows a page that asks first. |
| A link chooses for a year where this browser signs in, and the portal then leads to the server of a customer by itself. | The browser remembers a tenant only after a sign-in through its provider has worked, and the page can forget it. |
| Somebody uses a tab that another person left open at the same computer. | Each form names the person it was made for, and does nothing for anybody else. |
| Errors name hosts of the provider. | They go into the log with a number, and the page has the number. |
| Somebody else opens the screen of a machine with the address in a page. | It works once, for half a minute, and only in the session that asked for it. |
| The lock after wrong passwords and the audit log see the server itself instead of the visitor. | The address of the visitor goes along with each request inside the program. |
