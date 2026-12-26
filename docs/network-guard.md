# A guard before network changes

Proxmox puts changes of its software defined network (SDN) aside until somebody applies them. Applying takes all of them at once, for the whole cluster, also those that somebody else has not finished. It also makes every node load its own network again. A change of a node's cards that was saved and not applied becomes real with that.

ProxCenter applies by itself after each change of a network of a virtual datacenter (vDC). So a tenant who makes a network can finish the half-done work of an administrator. The guard looks before every apply, and refuses when it finds something that is not ours. It is in `backend/netguard`, and after this only that package sends `PUT /cluster/sdn`.

ProxCloud has a guard for the same problem, and it was read as a reference. It calls every changed zone or network foreign, because it never changes one itself. ProxCenter changes peers, sizes and numbers of zones and networks, so it has to know its own changes. Nothing is copied.

## What a person sees

- **A tenant** gets: "Network changes are paused on this cluster, because somebody else is changing its network. Nothing was changed. Ask your provider." No names of nodes or networks. The portal passes it on, because it calls the same routes through `Kit.Ask`. So does the MCP endpoint, whose tools for networks only tokens of the provider can use today.
- **The provider** gets the same with the list of what waits: the kind, the name, what changes, and which vDC it belongs to, if any.
- **The page "Networks"** of a cluster shows the list when somebody presses "Apply", and applies exactly that list. If something was added or changed since, it applies nothing, shows the new list and asks again. Without anything on the list it asks once and applies.
- **The other pages of the app** show the list too when a change of a virtual datacenter is refused or waits for this reason, and lead to the page "Networks" of that cluster. After a change with `notApplied` they say that the cluster does not use it yet.
- **An alert** says "Network changes of tenants are paused on cluster lab" once a change was refused for this reason. It ends when nothing foreign waits any more.

Nobody's change is applied or taken back by itself. A person applies it on the page "Networks" or in Proxmox, or takes it back in Proxmox.

## What it looks at

| What | Read with | It waits when |
|---|---|---|
| Zones, networks, controllers | `/cluster/sdn/zones`, `vnets` and `controllers`, with `?pending=1` | the row has a `state` or `pending` |
| Subnets | `/cluster/sdn/vnets/{vnet}/subnets?pending=1`, for each network | the same |
| Fabrics and their nodes | `/cluster/sdn/fabrics/all?pending=1` | the same |
| Prefix lists and route maps | `/cluster/sdn/prefix-lists?pending=1&verbose=1`, `/cluster/sdn/route-maps/entries?pending=1` | the same |
| Cards of a node | `/nodes`, then `/nodes/{node}/network` | the answer has a text `changes` beside `data` |

- The first four rows are the seven parts of the configuration that Proxmox writes when it applies (`commit_config` in `pve-network`). Name servers and address managers are not among them. They count at once.
- `changes` is the difference between `/etc/network/interfaces` and `interfaces.new`. It needs the whole answer, so `Request.Envelope`.
- Without `verbose` Proxmox names the prefix lists that wait, and not what changes in them. Then somebody could change one again after a person has seen it, and the digest would stay the same.
- Proxmox writes the nodes of a zone in any order, so the guard sorts them.
- An older Proxmox answers that a network "does not exist" when it is asked for the subnets of one that waits to be deleted. Then the network alone is on the list. When a network goes away while the guard looks, it looks again.
- A node that is off is not asked, because no apply reaches it. Every other state is asked.
- Proxmox answers 501 for a path that its version does not have. Then nothing of that kind can wait. An empty list and no data mean the same. Any other error means that nobody knows.
- Subnets and nodes are asked eight at a time. A cluster with 300 networks and three nodes needs 311 reads for one look.
- The networks and the nodes are listed first, then come the subnets and the cards, and at the end the lists of all other kinds with that of the networks once more. So what somebody puts into a list while the guard asks the nodes is found. What changes in a subnet or in the cards of a node after it was asked, and before the apply, is not seen. That can be some seconds on a large cluster.

## Which changes are ours

Ours is what ProxCenter itself put aside for a vDC, an EVPN zone or a stretched network. All these writes go through one function already, `cluster.send` in `backend/vdcnet/sdn.go`. It hands them to `Guard.Send`, which writes a note before it sends:

- **Making and changing**: the kind, the name, and each field with the value that we wrote. A field that waits is ours only when it waits with that value, and an object is ours only when all its fields are. If the `nodes` of a zone of ours changed too, or its peers are others than we wrote, somebody else did that, and the zone is on the list. That holds for new objects as well.
- **Deleting**: the kind and the name. The subnets of a deleted network go with it. A network of a vDC that waits to be deleted is foreign when we did not delete it.
- **Making again** what we deleted, before an apply took that: Proxmox shows a change, in which the fields that we do not write any more go away. Those are ours too.
- **What Proxmox adds itself** is ours: the `mac` of a new EVPN zone. It adds nothing else to what ProxCenter makes. If a later version does, a new object is foreign until a person applies it once, so the list in `mine` must be made longer then.

Values are compared as texts. The order in a list of nodes or peers does not count, and a later value of ours takes the place of the one before. The first look alone would not do: an object can wait for days while a cluster is paused, and an apply whose answer got lost leaves the note behind.

A write below `/cluster/sdn` that the guard does not understand is refused as a mistake of the program. A switch of the firewall leaves no note, because it counts at once.

A note goes away when Proxmox refused the write, but not when `proxmox.MaybeDone` says that it may be done. It also goes away when an apply took it, or when a later look finds that the object waits no more. After an apply without an answer the notes stay, and the next look decides. A write that is still on its way keeps its note, and so does one without an answer until a look finds nothing of it. A note that goes away while a look runs still counts for that look, because the look may have read the change before.

Connections with the same address share their notes.

The notes are in memory, as the quota is. Only one server is in charge (`docs/standby.md`). After a restart, an object that waits as new still counts as ours when the database has it on this connection with the same zone and number, bridge or VRF. The zone of a vDC must be of the type `vxlan`, and a controller must be one that we made (`controller_created`). The object may have no field that ProxCenter does not write. The database does not have all values, so another value in the peers or the size of a zone is not found then. As long as the guard has its note of the object, the note decides and not the database. A change or a deletion that was not applied before the restart is on the list, and a person decides.

What somebody puts aside on the page "Networks" is not ours, although it went through ProxCenter. It waits for their "Apply", and a tenant must not finish it.

## When it looks

1. **Before the first write** of a change, also one outside the SDN such as to a pool, and after all checks that only read. A refusal here leaves nothing behind.
2. **Right before the apply**, inside the queue of the cluster.

| Change | First look | Apply today |
|---|---|---|
| Make, delete a network of a vDC | `create`, and `remove` after everything that refuses it, also `vdc.Free`, in `vnets.go` | logged when it fails |
| Shared and stretched networks, sync | `createShared`, `spread`, `createMember`, `removeMember`, `syncZone`, for all clusters before the first write | logged, or named for each zone |
| EVPN zone: make, extend, shrink, delete, sync | `carry` after all plans, `deleteZone` for all clusters, `removeZone`, `resyncZone` | named in `applyErrors`, or an error |
| New number of a network | `renumber` | an error |
| Make, change, delete a vDC | `create.go` before the pool, `moveZone`, `remove` as below | logged |
| Sync the zone of a vDC, prepare its interfaces | `syncAlone`, `port.provision` | an error, or logged |
| Firewall switch of a network | none, because Proxmox takes it at once and not with an apply | logged |

Taking back a change of our own is never refused by the first look.

**A stretched network** changes the zones of all its members when one comes or goes. So the first look also covers their clusters, and one that is paused refuses it. One that does not answer does not: its zone is named in `zoneSync` as before. The sync of a network finds out first which zones differ, and looks at the clusters of those.

**An EVPN zone** is deleted only when it is empty on every cluster and none is paused. Both are checked for all clusters before the first deletion.

**Deleting a vDC** has a fixed order in `remove`: first what the vDC still holds (`vdc.Free` in `backend/vdc/uses.go`, which is part of the groundwork), then the look, then `checkEmpty`, then the bindings. `checkEmpty` is a check that writes: it takes guests that are gone out of the pool. So it comes after the look, and a paused cluster is named before the guests that are left. A vDC without a zone and without networks is not looked at, because nothing is applied for it.

**Syncing** a zone names an object that waits already. The route compares it with what the database wants, as today, and then counts the values it compared as ours. When the sync does not come to its end, that is taken back. A zone that waits to be deleted is not brought to an end this way any more. The sync of an EVPN zone compared what runs, and not what waits. So it applied a change that parted the zone from the database, and took a new zone for one that differs. It compares what will run now, as the zone of a vDC does.

**Interfaces of a transport network** are written into the same `interfaces.new`. A node where a change waits already gets the action `error`, with the reason, and the others go on. After a node loads its network, the route waits for that task. Otherwise the look before the apply would find our own change there. From the write to the end of that task the change of the node counts as ours, so that nobody else is paused by it. A node whose task fails gets the action `error` with what Proxmox says. Its change then waits there, and pauses the cluster until a person loads it or takes it back.

## When it refuses

**Before the first write**: 409, `{"error": "…", "code": "NETWORK_PAUSED"}`. A signed-in user of the provider with `connection.manage` on the cluster also gets `connectionId`, `waiting`, `unread` and `digest`, as below. The identifier says which of several clusters is paused. Nothing was changed, so there is nothing to take back. For an EVPN zone or a shared network over several clusters, one paused cluster refuses it all.

**Between two of its virtual datacenters**: a shared network that gets several vDCs, or loses some, is changed on one after the other, and each looks again. When the guard refuses one after the first was changed, the answer is 409 with the code `NETWORK_PARTLY_CHANGED`, a text that says so, `vdcIds` with the vDCs that carry the network now, and `notApplied` when a change waits. Nothing is taken back, and the same request does the rest later. A new network that cannot be made everywhere is taken back everywhere, as before.

**Right before the apply**, because somebody put something aside in the seconds between: our change stays written down and put aside, and counts as ours. We do not undo it. A new network could be taken back exactly, but a deleted one could not, because its subnets are gone. The next apply that may run takes it, also one that the provider starts. This is what happens today when Proxmox refuses an apply. The answers:

- Routes that only log a failed apply answer as today, with `"notApplied": true` beside `data`. The field is left out otherwise.
- `applyErrors` of EVPN zones and the errors of a sync name the reason.
- Routes that already answer an error (new number, sync of a zone) give 409 with `NETWORK_CHANGE_WAITS` and say that the change is written down and waits.

**The firewall of a network that waits.** It keeps tenants apart, and only the provider may leave it off. Proxmox takes its switch only for a network that runs (`check_vnet_access` in `pve-firewall`), so not while the network waits, and the next apply may be that of anybody. So a new network is written down together with a row in `vnet_firewall_waits`. Right after each apply that it sends, also a confirmed one, the guard turns on the firewall of all networks of the cluster that have such a row, and deletes the row. Proxmox has the new configuration before it answers, and the nodes load it later. Once a minute a job does the same for networks that somebody applied in Proxmox, and for a switch that failed: it reads what runs, and only while there are such rows. A cluster before Proxmox VE 8.3 answers 501 and has no such firewall. Then a tenant gets an error for a network of its own, and for one over several vDCs it is logged, as before, and nothing waits any more. The provider can still turn the firewall of a waiting network off or on, which changes only the row.

**When it cannot tell**: 503, `{"error": "…", "code": "NETWORK_UNKNOWN"}`, and nothing was changed. The guard reads the networks of everybody, and an error of Proxmox names the path. So the text is the same for all, and only a user of the provider with `connection.manage` on the cluster gets `connectionId` and `reason`, with what Proxmox said. The audit log has the text without it, and the log of the server has all. Right before the apply it is as above: the change waits. A node that is on but does not answer pauses the changes, and is named to the provider in `unread`. An apply reaches it over SSH and may load its network all the same, and nobody knows what waits there. Proxmox shows a dead node as off after a short time. From then on it is not asked.

**A cluster that is slow to refuse.** No other network can be made while a look before a write runs (`alone` in `backend/vdcnet`), and a node that hangs makes it take as long as a request may. So a refusal that took more than a second is given again without a look, for ten times as long as it took. It ends at once when any look finds nothing foreign, such as that of the alert, and with an apply.

## Two requests at once

- A note is made before the write. So a look by a second request finds the change of the first one either not yet there, or as ours. No lock is needed between them.
- Applies of one cluster still run one at a time, and those that wait share one (`queue` in `backend/netguard`). The look is part of the shared run, so it covers the changes of all who wait, and all get the same answer. The page "Networks" does not stand in this queue: its apply has a list of its own, and answers with the task at once, as today.
- An apply can take a change of ours whose request is not finished. That is so today, and does no harm: the apply of that request follows.
- Between the look and the `PUT` there is a moment in which somebody can put something aside, and for subnets and cards it begins when they are asked. It then becomes real unseen. See the limits.

## Routes

**`GET /api/v1/connections/{id}/sdn/waiting`**: for whoever may apply. It changes nothing.

```json
{"data": {
  "waiting": [{"kind": "zone", "id": "lab", "in": null, "state": "changed", "owner": null,
               "fields": [{"name": "mtu", "from": null, "to": "1400"}]},
              {"kind": "node", "id": "pve2", "in": null, "state": "changed", "owner": null, "diff": "--- /etc/network/interfaces …"}],
  "ours": [], "unread": [], "digest": "5b1f…", "pausedSince": "2026-12-26T10:00:00.000Z"}}
```

`kind` is `zone`, `vnet`, `subnet`, `controller`, `fabric`, `fabricNode`, `prefixList`, `routeMap` or `node`. `in` is the network of a subnet or the fabric of a node. `owner` is what the lists of zones and networks show already. `digest` is the SHA-256 of `waiting` and `unread` in a fixed order, and "" when both are empty.

**`POST /api/v1/connections/{id}/sdn/apply`** stays as it is, and takes a body `{"digest": "…"}`.

- Nothing waits, or only what is ours: it applies, with or without a body, and answers as today.
- The digest is that of the list: it applies.
- No digest, or another one: 409, `{"error": "…", "code": "SDN_CONFIRM", "waiting": […], "unread": […], "digest": "…"}`. Nothing was sent.

This request put nothing aside itself. So everything is on the list, also what the same person changed a minute ago. Changes of ours are in `ours` and not in the digest, because tenants make them all the time and the list would never stand still.

A script that changes the network and applies it needs one more request: it reads the digest from the 409. The app asks `waiting` first. One from before this change shows the text of the 409, which names what waits, and cannot apply.

## Who

- Both routes need `connection.manage` on the cluster. A tenant of a vDC gets 403, as today. There is no new permission.
- API tokens keep `sdn-apply` and get the list from its 409. `waiting` has no entry in either list of `backend/apitoken`.
- The guard gives nobody a right. The provider cannot confirm a foreign list in a vDC route. That needs the page "Networks".

## Audit

An apply that somebody confirmed has `confirmed`, the names of what others had put aside, and `digest` in the details of its row. So has one that failed, because Proxmox may have done it. Without a list the row is as before. A refused change has the usual row of a failed request with status 409.

## What is stored

The table `vnet_firewall_waits`, with the networks that must get their firewall and do not have it yet. A row goes with its network. It is in `backend/configbackup/tables.go`, or a network from a backup would never get it.

In memory are the notes of what is ours, and since when a cluster is paused. The alert reads a paused cluster again each minute, with the check of the rules (`alerts.Also`), and only while it is paused. After a restart it begins with the clusters that have such an alert open, so none ends while something foreign still waits.

## The comparison harness

What is changed in Proxmox stays the same in all scenarios. The guard only adds reads. The recordings are not touched. This list was made from the recordings, and a run of each of these scenarios confirmed it.

- `onlyReads` would explain the reads, but it stops comparing all of them, also the wait for the task, and it does not know a second cluster. So a helper `looked(step)` adds a `Rewrite` for exactly the calls of the table above. It leaves out only what Go has beyond the calls of Node (`Rewrite.More`), so a read that Node made must still be there. Each step has its own, so a step that has none of these reads is an error.
- A path without an answer in the stand-in gives 501, as Proxmox does. So the scenarios need no new answers.
- The harness sorts the calls of a step. So it does not see that the look comes before `checkEmpty`, and step 10 of the build order tests that.

| Scenario | Steps with `looked` |
|---|---|
| `admin-vdc-create` | create; with everything; with a dedicated transport; where the pool is there already; where the change is not applied; where Proxmox refuses the pool; where Proxmox refuses the zone; where the nodes are not known; on a cluster without addresses; with a bridge twice |
| `admin-vdc-change` | move to a shared segment; change the MTU alone; change to what Proxmox refuses; change where it is not applied |
| `admin-vdc-delete` | with guests; with a guest that is gone; whose pool is gone; whose guests cannot be read; whose pool stays; where it is not applied; of an EVPN zone |
| `admin-vdc-tokens` | create |
| `admin-vdc-transport` | the four syncs that change something; sync what Proxmox refuses; provision; provision what differs |
| `evpn-collisions` | move a network; move into the range of the vDC; Proxmox refuses; the change is not applied |
| `evpn-members`, on `pve two` | add a cluster; remove a cluster; add a cluster that is refused; add a cluster that is not applied now; remove a zone that is gone |
| `evpn-tokens` | declare, add a cluster and remove a cluster on `pve two`; delete |
| `evpn-zone-changes` | sync a zone that waits; sync a zone that is gone; sync that Proxmox refuses; delete a zone Proxmox keeps; delete a zone |
| `evpn-zone-writes`, on both clusters | make a zone; a zone that cannot be applied on one cluster; undo on the first cluster; undo that fails |
| `sdn-tokens` | apply; apply on the connection of the token |
| `sdn-zones` | apply; apply that Proxmox refuses |
| `security-networks` | a VNI when every cluster answers; delete a network when every guest can be read |
| `tenant-network-members` | add a vDC whose zone is missing; add a vDC; sync; remove a vDC |
| `vdc-evpn-networks` | add a network; add a network with a subnet; carry on two vDCs; carry on one vDC; the guests of a vDC still use the network; both deletions of a shared network |
| `vdc-network-changes` | choose a VNI; skip the VNIs of others; both changes by the provider; delete a network |
| `vdc-network-tokens` | add a network; delete a network |
| `vdc-networks` | the cluster has no network firewall; the five networks that are added after it |

Three steps need more:

- `admin-vdc-create`, "create while Proxmox is down": Go looks first, so it does not ask for the pool, and the guard answers with 503. `Intended` for `status`, `body`, `database.audit_logs` and `proxmox`.
- `sdn-zones`, "apply while Proxmox is down": Go looks first and sends no apply. `Intended` for `proxmox`. The answer stays the same.
- `admin-vdc-transport`, "provision what differs": pve2 is on and does not answer, so Go does not apply. A second `Rewrite` leaves out that one `PUT` and the wait for its task, and `Intended` explains `body.notApplied`.

Six scenarios have foreign changes in their stage. In `sdn-zones` and `sdn-tokens` these are the zones `zvlan`, `znew` and `zgone`, the network `vnew` and two subnets of `vn1`. In `evpn-zone-writes`, `evpn-members`, `evpn-tokens` and `evpn-collisions` it is the zone `evy`. There the stage gets the same objects without a state, for the steps that apply. Node did not look at the state in these steps, and `evy` is in none of the four recordings. The scenarios that read the states keep them. What happens with a foreign change is tested in `backend/sdn` and `backend/vdcnet`.

## Not proven without a real cluster

- The rules come from the source of `pve-network`, `pve-manager` and `pve-common` (December 2026).
- An update of Proxmox may write a value in another form. Then an object can show as changed that nobody touched, and tenants wait until the provider applies once.
- Proxmox leaves out rows that the token of the connection may not see. So a token with too few rights hides changes from the guard. `SDN.Allocate` on `/sdn`, with propagation, shows them all.
- How long a look takes on a large cluster.

One case is left that the guard judges wrongly: a deletion has no value to compare. When the answer to an apply got lost, and somebody makes the deleted object again, applies that and deletes it by hand before the guard looks once, that deletion counts as ours.

## Left out on purpose

- **The lock of Proxmox.** Since `libpve-network-perl` 1.1.3 there is one (`POST /cluster/sdn/lock`), and only it can close the moment between the look and the apply. But every write of ours would then need its token, every recorded write would change, and a server that crashes would leave the network of the cluster locked for everybody. It is worth another look after the test on a real cluster.
- **Taking back what others put aside.** Proxmox can only take back everything at once, ours too.
- **A list for one network at a time.** Proxmox cannot apply a part.
- **The network of one node.** "Apply" on the page of a node, and a restart, also bring its `interfaces.new` to life. Neither takes over a change of the SDN.
- **An address that was given to a bridge by hand.** It is in no file, every apply removes it, and Proxmox shows it only for some zones.
- **One cluster that is connected twice** with different addresses. Changes through one connection are foreign to the other until they are applied.

## Build order

All steps are built. `remove` for a vDC and for a network asks `vdc.Free` before `Clear`: what holds something is refused for that also while the cluster is paused, and nothing is read from Proxmox. `TestPausedVDC` shows it for a vDC, and `TestInUseWhilePaused` in `backend/vdcnet` for each way a network can go.

Each step starts with the test that fails first. The guard is part of the groundwork in `docs/self-service.md`, because later features change networks too.

1. `TestStagedNetwork` in `harness/lab`: a stand-in that keeps the running configuration and what waits, as `pending_config` does, with `interfaces.new` for each node, 501 for unknown paths, and a way to put something aside as somebody else. Then `harness/lab/sdn.go`.
2. `TestLook` in `backend/netguard`: each kind is found with its state and fields, 501, `null` and `[]` are nothing, a node that is off is not asked, one that does not answer is in `unread`, and the digest does not depend on the order.
3. `TestOurs`: made, changed and deleted objects with and without foreign fields, a write that was refused, one whose answer got lost, a restart with and without the row in the database, and a note that is dropped after an apply. `TestOnlyOurValue` puts another value over ours without a look in between, and `TestMadeAgain` deletes an object and makes it with fewer fields.
4. `TestApply` in `backend/netguard`: refuses with a foreign change and sends nothing, applies with the right digest, and refuses with an old one.
5. `TestConfirm` in `backend/sdn`: the 409, the digest, the audit row, and 403 for a tenant and for a user without `connection.manage`. Then the route `waiting` and the body of `apply`, and the steps of `sdn-zones` and `sdn-tokens`.
6. `TestPausedAnswer` in `backend/api`: an error that words itself for its caller. A tenant sees no names, the provider sees the list.
7. `TestPaused` in `backend/vdcnet`: every change of the table above is refused before the first write, and the calls to the stand-in are only reads. Then the first looks, one file at a time, with their scenarios. `TestRefusalNamesNothing` goes through the routes: a tenant reads no name of a network of others, neither in the answer nor in its audit log, also when a read of the look fails. `TestPartlySpread` is about a shared network that got only some of its vDCs.
8. `TestForeignInBetween` in `backend/vdcnet`: `Changed` of the stand-in puts something aside after our write. Nothing is applied, our change stays, `notApplied` is there, and the next allowed apply takes it, with the firewall of its networks. `TestFirewallLater` has the ways an apply can come: another tenant, a person who confirms, a restart in between, and somebody in Proxmox.
9. `TestTwoAtOnce` in `backend/vdcnet`: two tenants at once are not foreign to each other. Run it with `-race`.
10. `TestPausedVDC` and `TestProvisionWaits` in `backend/vdcadmin`: make, change, delete, sync, and interfaces on a node with a foreign change. A deletion on a paused cluster sends only reads: a guest that is gone stays in the pool, and the bindings stay. One without a zone and networks is deleted although the cluster is paused.
11. `TestOnlyTheGuardApplies` in `backend/netguard`: reads the source of `backend` and fails when another package sends `PUT /cluster/sdn`, and when a file names any path below `/cluster/sdn` that is not in `netguard`, `sdn`, `vdcnet` or a short list of files that only read. `vdcnet` may send no request but with `cluster.send`. A path that is put together from smaller parts is not found.
12. `TestPausedAlert`: opens after a refusal and ends when nothing foreign waits.
13. `TestApplyNetworks` in `desktop/client` and the page "Networks" in `desktop/app`: the list, the confirmation, and a list that changed. `TestPausedNetworks` in both: the list of a refused change of a virtual datacenter, the way from there to the apply, a node that does not answer, and a change that waits. `TestPausesSayWhy` in `desktop/app` has the words for each reason, and `TestNextOneSeesNothing` that the dialog goes when somebody signs out or goes to another tenant, because a tenant may not read what it names.
14. `docs/routes.md`, `docs/security-fixes.md`, `docs/final-test.md` and the list of packages in `CLAUDE.md`.
