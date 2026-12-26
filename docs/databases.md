# PostgreSQL databases for tenants

A tenant orders a PostgreSQL database, gets an address, a user and a password, and never sees a server. The databases run on a Kubernetes cluster of the provider, with the operator CloudNativePG. This is our own design, in `backend/databases`. The notes of ProxCloud about what went wrong in its lab were read. No code is copied.

## What a person sees

**The tenant**, for one virtual datacenter (vDC):

- A list with the state, address and last backup of each database, and a form: name, version, size, storage, one or three instances, and who may connect.
- The connection: address, port, user `app`, database `app`, and the certificate to check the server with. The password shows only on request, and each time leaves a row in the audit log.
- Buttons to change the size, grow the storage, set a new password, take a backup, restore into a new database, and delete.

**The provider**, in the app: the platforms, which are the clusters that serve databases, with what is wrong with them. Which vDC may use one, and how much. All databases with their work and its log, and no password.

## A platform

A platform is a cluster of the provider that is there for databases only. It is refused while the cluster belongs to a tenant or has projects, because pods of others would stand beside the databases. A platform cluster gets no new projects either.

Making one first checks, and names all that is wrong at once. What is wrong is a **problem** and refuses it, what the provider should know is a **warning**. `GET A/{id}` runs the same check again:

- Kubernetes is 1.33 or newer. The operator is supported on 1.35 to 1.37 and tested on 1.33 and 1.34, so older than 1.35 or newer than 1.37 gives a warning.
- MetalLB is there: ours, or a foreign one of which the provider names a pool. A foreign one has to be 0.14.9 or newer: older ones ignore the annotations `metallb.io/…` and give an address of any pool. The image of its controller says the version, and when it does not, that is a warning. For ours, the provider gives a range that nothing else uses: no node, not MetalLB itself, and no other cluster of the provider.
- The storage class can grow its volumes and deletes them with their claim. On a storage that only one Proxmox node has, a database stands still while that node is off. The page says so.
- The bucket is one of `backend/k8stargets`, it answers, no Velero and no etcd use it, and its certificate can be checked, because the backup tool has no way around that. Plain HTTP gives a warning. Velero and etcd are refused a bucket that a platform has.
- Rules of ProxCenter for Kyverno that refuse, and do not only report, give a warning with their names, because they can keep a pod of a database out.
- Nobody else installed CloudNativePG. Three instances are offered only with three nodes that take pods. The page says whether they stand on three Proxmox nodes.

Then it installs a new add-on, `databases`, with `backend/k8sbricks`, as a run: certificates, operator, wait, backup plugin, wait, addresses. The page of the add-ons can do the same, and takes it away again.

- **Two charts** in the program, unchanged, under Apache-2.0, each with its SHA-256: `cloudnative-pg` 0.30.0 for the operator 1.31.0 of 10 December 2026, and `plugin-barman-cloud` 0.9.0 for the backup plugin 0.16.0. The plugin is needed because the operator loses its own way to back up into a bucket with 1.32, planned for March 2027.
- Both are in the namespace `cnpg-system`, because the operator looks for plugins only beside itself.
- **No cert-manager.** The plugin's chart wants it for two certificates. The run makes both itself, valid for ten years, and switches that part of the chart off. The operator trusts exactly the certificate that it finds in the Secret, and the plugin exactly that of the operator. Installing again keeps both, unless less than a year is left.
- **Settings:** two replicas of the operator **and of the plugin**, on two nodes where there are as many. Only the operator replaces a lost primary, and it does nothing at all for a database while the plugin does not answer. Certificates last ten years (`CERTIFICATE_DURATION`). With the default of 90 days, the one that a tenant saved would stop working every three months. A new version of the operator can restart every database once, as 1.31 does. The page says so before.
- PostgreSQL 17, 18 and 19 come as `standard` images on Debian 13, each with its digest in the program (now 17.12, 18.7 and 19.0), as ghcr.io gave it on 26 December 2026 (`images.go`). The provider chooses which are offered.
- Uninstalling is refused while the cluster has any database, also one that is not ours. The kinds of the operator stay in the cluster, because deleting them would delete every database.

**What can change later.** Everything but the cluster. While a platform has databases, or the backups of deleted ones, its bucket and its MetalLB pool stay. A kind of choice cannot be switched off while a database uses it, and the shared addresses cannot change while a database lets them in, or may still do so: its filters would have the old ones. A new range must hold every address that is in use. Another storage class is for new databases only. A change of the days one can go back reaches a database with its next work.

**Sizes** have a name, processors and memory, and belong to one platform. A database keeps the figures it was made with when its size is changed or removed. What they cost comes from the three prices of `docs/tenant-costs.md`, for processors, memory and storage, which the provider sets on the page “Costs”. So there is one price and not two. Three instances cost three times as much. The form of a tenant asks `showback.Prices` for the three meters. It returns nothing while the tenant does not see costs. A size shows no price when that for processors or for memory is missing, because half a price misleads.

**A grant** lets a vDC use a platform, with a limit for databases, processors, memory and storage. The last three count times the instances. The request locks the grant and counts the rows in PostgreSQL, so two requests cannot both take the last place. The limits of the vDC itself do not count databases, because nothing of them is in its pool. A lower limit takes nothing away: it only holds back what grows, so a database can still be made smaller above it. Taking a grant away deletes the namespace only when it has our label, the stored `uid`, and no database and no volume in it. Otherwise it stays and is named.

## How a machine reaches its database

Each database has one address from the range of the platform, which stays as long as the database. Nothing of it stands in the network of the tenant. Two filters let in only what is on its list: `loadBalancerSourceRanges` of the Service, and a network policy at the pod.

**A filter sees the address a packet arrives with.** That is the address of the machine only when nothing translates it on the way. So the provider says for each platform what is true for its network, and the tenant can only choose from that:

| Choice of the tenant | Lets in | Needs |
|---|---|---|
| Public addresses of the vDC (`docs/public-addresses.md`) | each address alone | the public network has a route to the range, and back |
| Networks of the vDC | their subnets | the provider routes them to the range **without** source NAT, and no other tenant has a subnet that overlaps |
| Machines behind the shared address | the NAT addresses that the provider typed in, such as those of the nodes | nothing more |

**The last one does not separate tenants.** Everybody behind the same NAT address passes the filter. ProxCloud measured this: with source NAT, the tenant's own subnet never matched, and only the address of the Proxmox node did. Then only the password and TLS protect a database. It is off until the provider turns it on, and the tenant reads this sentence before choosing it.

**A subnet must be its tenant's alone**, because tenants choose their subnets themselves, and a filter sees only addresses.

- A network can be chosen only while its subnet overlaps no subnet of another tenant in `vdc_subnets` and no NAT address of the platform. A NAT address inside a chosen network is refused as well.
- While a database lets in a network, no other tenant gets one that overlaps it, also not when the provider makes it. The answer is 409 with “This range cannot be used here”, and names nobody.
- **A public address is a range too**, of one address. A machine in a network with that address passes for its holder. So all of this holds for public addresses and networks alike, in both directions.
- **A tenant cannot hold many ranges**, or it could keep all others from making networks. A network that is let in has private addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and at most 4096 of them, which is a /20. All databases of a vDC together hold at most 16384. What was taken off a list counts until the filters are new, so who has reached the limit takes one off first and adds another one then. Both numbers are in the program (`allowed.go`).
- The row of a database keeps the ranges themselves (`ranges`), and the checks compare with those. So a range stays held when the row of its network is gone, such as after an import: the filters in the cluster do not hear of that.
- Ranges are read as Node took them (`vdcnet.Range`): `10.9.0.0/024` is one. New ones are stored in the usual form. A text that is no range at all names no address, and is passed over, so that a row of one tenant stops no work on the databases of others.
- Both checks run under the lock of `vdcnet.Alone`, so neither misses the other. It comes before the transaction that stores the choice, and never inside it (“What still holds something” in `docs/public-addresses.md`). An alert names overlaps that are there already, such as after an import. Until a person has settled it, the database goes on letting its own network in.

What else holds for all three:

- A choice is checked when it is made. Later work on the database writes it again without what is gone since, such as a network that an import dropped. That lets fewer in, and never more.

- ProxCenter cannot check routes. The page gives a line to try from a machine. A guest whose outbound traffic is blocked (`docs/guest-walls.md`) does not reach a database either.
- Public addresses are read from `public_ips`: the row with the id, the vDC, and no `given_back_at`. Its `address` gets through.
- With an empty list nobody gets in. Kubernetes takes an empty list as “everybody”, so the server never sends one. It sends `255.255.255.255/32`, an address that no machine can have.
- A network without a range cannot be chosen, because a filter could not name it.
- Other networks, such as an office, cannot be chosen. A database is not for the internet. Go through a machine of the vDC.
- A public address or a network that a database lets in cannot be given back or deleted before it is off that list. Otherwise its next holder would get through. `vdc.Uses` says so to the packages that ask. Off the list is not enough: the change can stop before the cluster has heard of it. So the row keeps what left the list (`leaving_…`) until a work has seen the new list in the Service, and that holds it too. As long as there is something, also the shared addresses, the answer has `"leaving": true` in `allowed`: they may still get through.

## What is made in the cluster

The request checks everything and stores the row and its run in one transaction. The run makes one namespace for each vDC, `pxc-db-` and random letters, and in it:

| Object | For |
|---|---|
| Labels of Pod Security `restricted`, a quota from the grant, default requests | nothing runs as root, and no vDC takes more than its share. Each work writes them again. The quota has room for the backup plugin beside each instance, and is never below what the vDC has already: a pod would not come back after its node was lost |
| Policy `closed` | no pod reaches or is reached by anything unless another policy says so |
| Secret `store` | the keys of the bucket |
| `db-…`: a `Cluster` of the operator | the database. No superuser, no login over the network without TLS (`hostnossl all all all reject`) |
| `db-…-login`, `db-…-lb` | user and password, and the address. The Service has no port on the nodes, because the filter would not hold there |
| `db-…` as policy | in: port 5432 from the list, the operator, the other instances. Out: names, the API server, the other instances, the bucket. For names, the API server and a bucket with a name it says only the port: a policy knows no names, the servers of a cluster change, and a primary that reaches neither the API server nor another instance is stopped |
| `db-…` as `ObjectStore` and `ScheduledBackup` | a folder of its own in the bucket, a backup each day at its own minute |

- Everything has the label `app.kubernetes.io/managed-by: proxcenter`, and all of a database has `proxcenter.io/database` with its identifier. Name and identifier are stored before anything is made. The `uid` that Kubernetes gives is stored right after.
- **Room** is looked for first. Each instance needs a node of its own that takes pods and has enough processors and memory free, also for the backup plugin. What the pods of a node ask for counts, not what they use. What cannot be known, such as the room on a storage, is not checked.
- **Three instances** stand on three nodes, on three Proxmox nodes where there are as many. That rests on the label `topology.kubernetes.io/zone`, which the add-on for the storage driver writes. Whether the nodes have it is settled when a database is made and stays in its row (`spread`), because a change restarts it. For the same reason one instance has these rules too. A write is confirmed when a second instance has it, as long as one is there. With one instance there is no rule that blocks emptying its node.
- **The address** is compared with the pool first when MetalLB is a foreign one. One from another pool stops the work before anybody reads it, because it may be on the internet, and the provider has to look. Then it is written into the Service, so that it stays also when the Service is made again. No two databases of a cluster have the same one, which an index makes sure of. MetalLB gives each once: when a new database gets the one of another, that one is lost, and its row gives the address up. Otherwise its tenant would send passwords to the database of somebody else.
- A quarter of the memory is `shared_buffers`. PostgreSQL would take 128 MB for every size.
- `max_connections` is 200 for every size, on purpose. PostgreSQL does not recover a backup with fewer connections than the source had.
- The log that is kept for an instance that fell behind has a limit, a quarter of the disk. Without it, one lost instance fills the disk of the primary.
- **What this does not stop:** all databases of a platform share its bucket and its keys, and whoever manages the cluster can read every Secret in it. A tenant never gets a kubeconfig, a shell or a superuser.

## Changing one

One work at a time, each a run of `backend/k8sruns` with steps. A second request gets 409.

| Change | What happens |
|---|---|
| Who may connect | at once. An open connection goes on until it closes |
| New password | the Secret changes, and the operator sets it within a minute. The old one works until then |
| Storage | grows while the database runs. It never gets smaller |
| Size, or a newer image of the same version | a restart. ProxCloud measured 20 to 30 seconds with one instance, and up to 14 with three |
| One to three instances, or back | nothing restarts. Back means that a failure is an outage again |

- A change is stored in the row first, and counts for the grant from then on. The run writes the whole object from the row, so a change that stopped comes along with the next one. The exception is a size or a number of instances for which there was no room: neither goes to the cluster before nodes were found (`has_room`). The next change gives it up, and goes on with the last ones that found room, which the row keeps (`fits_…`). So nobody waits for a node to take away access, or to grow a full disk. Those can be chosen again at any time, also when the platform does not offer them any more.
- The same once more is no work and gets 200, unless the last work stopped.
- A change is done when it can be seen: every instance runs with the size and the image, every claim has grown, the Service has the new list. The state that the operator gives can be the one from before.
- **A full disk** stops PostgreSQL, and the operator then grows nothing by itself. So growing also enlarges the claims directly in that state, after checking that each one belongs to this database: the owner must be its Cluster, with its `uid`.
- A newer image shows as “18.8 can be installed”. A person installs it. Nothing restarts by itself.
- The password is 32 random letters and digits. It is in the cluster only, and not in our database. A new one is written by the request itself and is no run, because the answer has it. When the cluster does not answer to that, nobody knows which one holds, and the answer says to look with `password/show`. There is none to show before the database was ready once, and after its deletion began.

## Backups, restore and deletion

- The provider sets for each platform how many days one can go back (7 at first). The log goes to the bucket all the time, so any moment in that window can be restored, up to about five minutes ago. Before the first backup is done, the page says “not protected yet”.
- **A restore always makes a new database**, with a new address and a new password. The old one stays as it is. It has the same major version, also when that is not offered any more, and at least as much storage. The tenant chooses a time, or the newest state. PostgreSQL fails when nothing was written after the chosen time. The run reads that in the log of the job that restores, since the operator does not say it, and tells the tenant to choose an earlier time or the newest state. Nothing deletes the database that did not come to life by itself. When the tenant deletes it, it leaves nothing.
- The new database writes into a folder of its own. For that of its source it has a second `ObjectStore`, `db-…-from`. It stays as long as the new database, because the plugin stops when one that the Cluster names is missing. It has no days for which backups are kept, so nothing is ever deleted there. When the backups of the source are removed later, the new database goes on.
- **The source of a restore** must be a database of the same vDC and the same platform. It can be `kept`. It is looked up together with the vDC of the path, before and once more inside the transaction that stores the new row. One of another vDC gets the same 404 as one that does not exist. Nothing else would stop it, because all databases of a platform share the bucket and its keys.
- A backup that somebody orders is no run: the request makes a `Backup` of the operator, one at a time, and it goes with the database. The list has `to` five minutes ago, because the log can be that old. A later time is taken all the same, and may fail as above. A restore needs one backup at least, or it gets 409 `NOT_PROTECTED`.
- **Deleting** needs the name typed. The run takes a last backup, looks again at name, label and `uid`, deletes the database, waits until its volumes are gone, and names any that stay in its log, for the provider. What is written after the last backup can be lost, so the page says to stop the application first. When the last backup fails, or the database does not run, the run stops. The tenant can go on without a backup, or keep the database: until its object goes, nothing about it has changed, and it is billed. That also holds when the cluster refuses to delete it: the run looks again, and takes back that a deletion began. When nobody can tell, the row stays, and going on or `settle` helps.
- A last backup can take hours, or never come while the plugin is away. The same request with `without=lastBackup` stops that wait and deletes the database. Once it is being deleted, it changes nothing.
- A database that was never ready goes without a last backup. When it has no backup either, nothing of it stays: its folder is cleared and its row goes. Nobody ever had its password. Its deletion also stops the work that still makes it, because a restore can wait for hours. No other work is stopped but the wait for a last backup.
- The backups of a deleted database stay for the time the provider set (14 days at first). It shows as `kept`, costs nothing, and can be restored to any time until its deletion began, or until the last backup when the log did not reach the bucket. The row keeps these times, because the object that knew them is gone. Its name and its address are free again, and it lets nobody in. **The same deletion sent again changes nothing**, and answers with the `kept` database. So a client that lost the answer cannot wipe the only copy.
- Removing the files for good is a route of its own. It wants the name and the stored `keptUntil`, which nobody knows before the database is `kept`. It is refused while a restore reads them. From the request on nobody can begin with these backups, also when the bucket stops half way: then the work goes on when somebody asks. The row goes last. It can be gone before the request has its answer. Then that is 202 all the same, with the database as `deleting`, and not a 404. After the time is over the provider's page lists what can go, with a button for this route. Nothing is deleted by itself.
- **The provider deletes on the platform too**, with the same rules. An import of a configuration that does not have a vDC takes it away, or even its tenant, and leaves the database. Then nobody else could delete it, and the platform and its cluster could never go.

## States

`creating`, `restoring`, `ready`, `changing`, `degraded` (serves, but an instance is missing), `down`, `full`, `failed` (the work stopped, with its step), `deleting`, `kept`, `unknown` (the cluster does not answer) and `lost` (the object is gone or has another `uid`, or another database got its address meanwhile). They are read from the cluster when somebody looks, for all databases of a cluster at once, and kept for 15 seconds. A look from before the end of a work does not count. `failed` is a work that stopped: the database may serve all the same, which `serving` says. Nothing works in the background but the alerts, which only read. They are looked for each minute, where the rules of `docs/alerts.md` are checked. These go to the provider and to the tenant of the database: it does not answer for ten minutes (also when it is lost), a disk over 85 percent, no backup for two days, and a log that has not reached the bucket for ten minutes. These go to the provider only: no room for one more database of the smallest size, a cluster that has not answered for ten minutes, and an overlap of ranges, with the names of both tenants. While a cluster does not answer, what was open about its databases stays open. So does an alert after a restart of the server, or when another one takes over: since when something is down is only in memory, so it counts anew, and until the ten minutes are over the alert is neither ended nor opened (`Finding.Unsure`). A platform without sizes, such as from a file that somebody edited, says nothing about room.

## Routes

`V` is `/api/v1/vdcs/{id}/databases` and `A` is `/api/v1/admin/database-platforms`. Answers are in `data`. The POST that make a platform or a database know the key of `docs/safe-retries.md`.

| Route | Who | |
|---|---|---|
| GET `V` | `database.view` | `{"offers": […], "databases": […]}` |
| POST `V` | `database.manage` | `{"platform", "name", "version": "18", "size", "storageGb": 20, "instances": 1, "allowed": {…}, "from": {"database", "at"}}`. 202 with the database |
| GET, PATCH `V/{database}` | view, manage | PATCH takes one of `allowed`, `size`, `storageGb`, `instances`, `image`. 202 |
| DELETE `V/{database}?name=&without=lastBackup` | manage | 202. For one that is `kept` already: 200 with it, and nothing changes. With `without`, one that still waits for its last backup goes without it |
| POST `V/{database}/password/show`, `/password/reset` | manage, only the tenant | `{"user", "password", "uri"}`, with `no-store` |
| GET, POST `V/{database}/backups` | view, manage | `{"from", "to", "backups": [{"at", "state", "problem"}]}`, the newest first. `state` is `running`, `done` or `failed`. The operator does not say how large one is. Only the provider reads the words of the cluster in `problem`. POST takes nothing and answers one of these with 202 |
| DELETE `V/{database}/backups?name=&keptUntil=` | manage | 202, and the files go for good. 409 when it is not `kept`, or `keptUntil` is not the stored one |
| POST `V/{database}/continue` | manage | goes on with work that stopped |
| GET, POST `A`, POST `A/check` | provider | the platforms. `check` takes the same body and only says what is wrong |
| GET, PUT, DELETE `A/{id}` | provider | DELETE is refused while a database is there or kept, and leaves the add-on |
| PUT, DELETE `A/{id}/grants/{vdcId}` | provider | `{"databases": 5, "vcpus": 16, "memoryMb": 65536, "storageGb": 500}`. DELETE is refused while the vDC has a database there, and takes its empty namespace away |
| GET `A/{id}/databases` | provider | all databases of the platform with `owner`, `state`, `keptUntil`, and `over` when their backups were kept long enough |
| GET `A/{id}/databases/{database}` | provider | as the tenant reads it, with `owner`, its names in the cluster, and in `run` its last work with all that the cluster said |
| DELETE `A/{id}/databases/{database}?name=&without=lastBackup`, DELETE `A/{id}/databases/{database}/backups?name=&keptUntil=` | provider | the same as under `V`, also when the vDC is gone |
| POST `A/{id}/databases/{database}/settle` | provider | `{"name", "as": "found", "newAddress": false}` or `"gone"`, see below |

```json
{"id": "…", "name": "shop", "platform": "…", "state": "ready", "problem": "", "version": "18.7", "newer": "", "size": {"name": "small", "vcpus": 1, "memoryMb": 2048}, "storageGb": 20, "instances": 1, "has": {"size": {"name": "small", "vcpus": 1, "memoryMb": 2048}, "instances": 1}, "serving": 1, "host": "10.20.0.15", "port": 5432, "user": "app", "database": "app", "ca": "-----BEGIN CERTIFICATE-----…", "allowed": {"addresses": [{"id": "…", "address": "203.0.113.10"}], "networks": [], "shared": false, "leaving": false}, "diskPercent": 41, "backups": {"from": "…", "last": "…", "problem": ""}, "restoredFrom": null, "deletedAt": null, "keptUntil": null, "createdAt": "…", "readyAt": "…",
 "work": {"kind": "create", "title": "Make the database", "status": "done", "canContinue": false, "steps": [{"title": "Wait until it answers", "status": "done"}]}}
```

A platform, as POST `A`, POST `A/check` and PUT `A/{id}` take it:

```json
{"name": "Main", "cluster": "…", "storageClass": "proxmox-fast", "addresses": {"range": "10.20.0.0/26", "cidr": "10.20.0.0/24", "gateway": "10.20.0.1"}, "target": "…",
 "versions": ["17", "18"], "instances": [1, 3], "sizes": [{"name": "small", "vcpus": 1, "memoryMb": 2048}], "days": 7, "keepDays": 14,
 "allow": {"addresses": true, "networks": false, "shared": ["10.0.0.11"]}}
```

For the MetalLB of others, `addresses` is `{"pool": "…"}`. The answer has the same with `id`, `clusterName`, `targetName`, `addOn` (the state of what is installed, with its run), `databases`, `kept` and `grants` with what is `used`. A refusal has `error`, a `code` such as `NOT_FIT`, and `check` with `problems` and `warnings`, each with a `code` and a `text`.

- `serving` is how many instances serve, and null while nobody can look. `readyAt` is when it answered for the first time, and null before that: then it has no password yet, and mostly nothing that a deletion would keep. `deletedAt` is when its deletion began in the cluster. From then on it takes neither a change nor a backup and shows no password, also when the deletion stopped. It goes back to null when the cluster surely refused. `kind` of `work` is one of `create`, `restore`, `allowed`, `size`, `storage`, `instances`, `image`, `delete`, `deleteNow` (without a last backup), `purge` (the backups go for good), and `settle` and `forget` of the provider.
- `diskPercent` is left out when nobody could measure it. The nodes say it (`stats/summary` of the kubelet), and the fullest disk counts. An offer has `platform`, `name`, `ready`, the versions, sizes, instances, `days`, `keepDays`, `limits`, what is `used`, and in `allow` which choices for `allowed` the platform has. `name` is what the provider called the platform, so it is no secret. `ready` is false while the cluster lacks the operator.
- The name of a database has up to 40 small letters, digits and hyphens, with a letter in front. It has 5 to 16384 GiB.
- A size in an offer has a `price` only when the tenant sees costs (`showback.Prices`): that of one instance in an hour. `storagePrice` is that of one GiB in an hour, and `currency` belongs to both. What has no price is left out. Only a caller with `costs.view` or `database.manage` for the vDC reads them: who sees the costs, and who orders.
- `size` and `instances` are what was asked for last, and count for the grant. `has` is what the database has: the same, unless there was no room. It is `null` before anything found room.
- **What an order does, in words.** An AI agent asks a person before it orders, changes or deletes something. An id says nothing to them, and a list of who may connect does not show who is missing. So the two GET take what is wanted in the query and say what that does, beside the rest. Each value is what the body has there, and a text stands as it is. It needs `database.manage`, refuses what the platform or the change itself rules out, and changes nothing. Room, limits, a name that is taken and ranges of others are checked by the order alone.
  - GET `V?platform=…&name=…&version=…&size=…&storageGb=…&instances=…&allowed={…}` has `letsIn`: `["the network web (10.1.0.0/24)"]`, or `["nobody"]`, and `order`: the name of the `platform`, and what it `costs` in a month of 730 hours. `allowed` can also stand alone.
  - GET `V/{database}?size=…`, with one thing as in a PATCH, has `change`. `takenOff` names who is on the list now and not on the new one. `left` says what becomes of an earlier change that stopped: a size without room is given up, and everything else is done with this one. `costs` is the price afterwards and before, or “as before”.
  - GET `V/{database}` always has `deletion`: whether a last backup is taken, how long the backups stay, and that nothing stays of one that was never ready.
  - `costs` is left out when a part has no price or the tenant sees no costs.
- `sslmode=verify-ca` with `ca` is what to use. Each database has an authority of its own, so this checks the server as well as `verify-full`, which not every driver can do with an address. The operator writes the name of the object and of the namespace into the certificate. Both are random letters and say nothing about the cluster.

## The pages of the portal

They are in `backend/portal/databases.go`, `databases_order.go` and `databases_change.go`. `docs/portal.md` has what holds for all pages.

- **All of them read `GET V`**, which has every database and the offers. So a page knows the price of a size, for how many days backups stay, and whether the provider has closed the platform meanwhile. Then what is there still shows, can be connected to and deleted, and nothing else is offered.
- **`failed` is not down.** The page says “The last work stopped” and beside it how many instances serve, or that nobody can see it. When a size found no room, it shows what the database has (`has`) and what somebody asked for. “Go on” is `POST …/continue`. For a deletion it leads to the page that asks for the name, because somebody else may have begun it.
- **A new one** asks for name, version, size, storage, instances and who may connect. All but the name has an answer: the newest version, the first size, 20 GiB, one instance, and nobody. Prices are for a month of 730 hours. With several platforms, the form begins with the first on which one can be made, and has a button for each other one.
- **Who may connect** is one list. A network without a subnet is no choice. The choice for shared addresses says that machines of other tenants get through too. The public addresses come from `GET public-ips`, without those that were given back. When they cannot be read, the page says so, and those on the list stay in the form, so it takes nobody off by itself.
- **A form for a change carries what it showed**: the list, the size, the storage or the number of instances. When somebody else was faster, nothing is sent, and the form comes again beside what is there now. A form that the page refuses for another reason, such as a typing mistake, keeps what the person saw, so it still finds that out. When the route answers 200 and not 202, nothing was changed, and the page says that. The PATCH has no such check, so in the moment between the look and the change the last one wins.
- **The size of now** stands in the form with the figures of the database. When the provider has given that name others since, the page says so, and shows no price for it, because the one of the offer is for the new figures. Whoever wants those chooses another size first, and then this one.
- **The password** is only in the answer to its button. Opening its address leads back to the database, so nobody gets a row in the audit log by following a link.
- **Going back** makes a new database with a name that is free, the size and the list of the old one, and at least its storage. The moment is typed in UTC, and the page says what time that is for the visitor now.
- **Deleting** says what goes and how long the backups stay. The choice to do it without a last backup is there only when one is not sure to be had: nothing serves or nobody can see it, a deletion stopped, or one waits for it right now. What the page does with a deletion that stopped depends on `deletedAt`. While that is null the database still stands, and people may have worked with it since. So the page sends the deletion anew: a new run, which takes a backup of its own unless somebody chose to go without. The old run could have none, or one from long ago. Once the deletion has begun, there can be no last backup, the page offers nothing else any more, and goes on with `continue`, because that run knows which disks it waits for. A database that was never ready gets no last backup either, and the page says so.
- When the order for a backup gets no answer, the page says that nobody knows whether one is being taken. The route gives the same answer as when nothing was sent.

## Who

- Two new permissions in the category `database`, checked with `vdc.May`, so a role for this vDC alone counts too. `database.view`: Tenant Admin, Tenant Operator, Tenant Viewer. `database.manage`: Tenant Admin only, because it shows the password. A vDC of another tenant gives 404, and so does one that the provider switched off.
- `{database}` is always looked up together with the `{id}` of the path: the vDC under `V`, the platform under `A`. So are the addresses and networks in `allowed`, together with the vDC. What belongs to another one gets the same 404 as what does not exist.
- The provider can do the same for any vDC, except for the password: 403, also for a super admin. That holds after a super admin has switched to the tenant, and for a token that one made there. It is a rule and no wall, see above: whoever gives rights can make an account that may. Platforms need `admin.settings.view` to look and `admin.settings.vdcs` to change, both at the provider, and `k8s.manage` over the whole tenant, because keys of the bucket go into the cluster.
- The names of the cluster, its nodes, namespaces, storage and bucket never reach a tenant. The tenant reads which step failed, in our words.
- Every change is in the audit log of the tenant. What the provider does for a tenant is in both logs, and in that of the tenant without the address and browser it came from. A run belongs to the tenant of the vDC (`New.Tenant` in `backend/k8sruns`, see `docs/load-balancers.md`), also when the provider starts it. `Kind.Row` writes its end into that log, in our words and without the cluster. The words of Kubernetes stay in the lines of the run and in the log of the server, for the provider. The runs show only here: the routes under `k8s/runs` do not find them.
- API tokens: the scopes `databases:read` and `databases:write`. Their entries are in `backend/apitoken/ours_databases.go`, for all routes under `V`. The scope that writes shows the password too, but not to a token of a super admin. AI agents get the five tools that `docs/mcp.md` lists, and none for the password, for work that stopped, or for backups. So a restore, a deletion without the last backup and the end of the backups are for a person.

## What is stored

| Table in `20261226090000_databases.sql` | Holds | In the backup of the configuration |
|---|---|---|
| `database_platforms` | cluster, storage class, pool, bucket, versions, instances, days, NAT addresses, whether networks and public addresses are routed | yes, when the cluster and the bucket are there. One that has databases stays whatever the file says |
| `database_sizes`, `database_grants` | the sizes, and vDC with limits | yes |
| `database_spaces` | vDC, platform, namespace, `uid` | no |
| `databases` | vDC, tenant, platform, cluster, name, name in the cluster, `uid`, image, size with its figures, storage and its class, instances, address, who may connect, source, the last work with its run and why it stopped in words for the tenant, the certificate of its authority, first ready, when its deletion began, kept until, how far one can go back then, when the removal of its backups began, whether there was room for its size, the last size and number of instances that had room, what left the list of who may connect, and the ranges that no other tenant may have | no |

The last two describe what is in a cluster now, like `k8s_machines`. An import of an older file would drop the rows of databases made since, and nobody would know their identifiers any more. For the same reason they have no foreign key to vDCs and platforms.

Three meters: `database-vcpu`, `database-ram` in GiB and `database-storage`, whose price is for a month. Each counts times the instances, from the first time the database was ready until its deletion begins. A size that found no room is not counted. They read our table and never a cluster.

## When something goes wrong

- **Every step looks first.** An object with our name and label is taken as made. One with the name and without the label stops the run, and is named. The writes set a whole object, made from the row of the database, so sending one again does no harm. Each carries the `uid` of what was there, so no other object is changed. A run waits for a cluster that is away for a minute, and stops then. When the server stops, the run shows as interrupted and waits for a person. When no node has room for the size, the run says so before it makes anything.
- **Deleting** sends the stored `uid` along, so Kubernetes itself refuses another object with the same name. The volumes go because they belong to exactly that object. A volume that does not is never touched.
- **`lost`:** etcd was set back, somebody deleted the object, or a restore of Velero made a new one. Nothing is changed or made again by itself, because an empty database in place of a lost one is the worst answer. The provider settles it with the name typed: take over the object with our label and its new `uid`, or say that it is gone. Then its backups are `kept`. “Gone” is refused while an object with our label is there, and both while the cluster does not answer. Taking over also writes all of it again from the row. The object is as old as the snapshot it came from, and may let in who may not any more. While the database was lost, MetalLB may have given its address to something else. When that is another database, this one gets a new address by itself. Otherwise the run stops and says so, and the provider sends `"newAddress": true`. The tenant finds the new one where the old one was.
- **A cluster that was set back without losing a database** shows nothing: the object has the `uid` it had, but old settings. So the provider can say “found” for a database that is not lost too, and does so for each one after a restore of etcd.
- **A node is lost.** With three instances another one takes over, usually within two minutes, at the same address. With one, the database waits for its node, or starts on another when the storage is shared.

## What other packages learn

| Where | What |
|---|---|
| `backend/k8s` | `WriteSecret` keeps labels that it is given. Without its label, the operator would miss a new password |
| `backend/k8stargets` | a target of the provider for a call of a tenant (`OfProvider`), deleting a folder (`ClearFolder`), the Secret with the keys and the place for `ObjectStore` (`DatabaseKeys`, `DatabasePlace`), and new keys in every namespace. A work that writes keys holds a lock on the target, so the old ones never come last. While databases use a target, only its keys can change, and `NotOfDatabases` keeps Velero and etcd out |
| `backend/k8sbricks`, `backend/k8sbuild` | `HandsOut` returns all ranges, so no new worker gets an address of a database. `DatabaseProblems` says what keeps the add-on out of a cluster. It cannot be uninstalled under a platform |
| `backend/k8sclusters`, `backend/k8sprojects`, `backend/k8scharts` | a platform cluster cannot be removed, also not one with a database that has lost its platform. It gets no projects, and `cnpg-system` and every `pxc-db-…` are protected |
| `backend/vdc/uses.go` | three rows for `vdc.Uses`: of a `vdc`, its databases, also `kept` ones. Of a `network` and of an `address`, the databases that let it in. Those who delete or give back ask it before anything changes in Proxmox |
| `backend/vdcnet` | a network that a database lets in is not deleted (`TestAddressInUse`), and no network of another tenant overlaps one that a database lets in: `create`, `createShared` and `createNetwork`. The same is true of the ranges of pools of public addresses, for every tenant |

**`OfProvider(c, db, id)`** checks no right, so the id comes from a row of ours and never from a request. Such a target may be anywhere the provider may go. Its name, its place and the codes of a failed call are not for the tenant.

**`ClearFolder(ctx, c, folder)`** deletes every file below `Inside(folder)`, eight at a time, and says how many are surely gone. It can be called again after any failure.

- `folder` is the part below the folder of the target. Its last name needs at least 10 characters and must be one that the server made with random letters. An empty or half name would stand for the files of others, so it is refused before the bucket is asked.
- Nothing is deleted when the bucket lists a file outside the folder, or one with `.` or `..` in its way.
- It ends well only when the bucket says with a list that the folder is empty. Anything else with status 200, such as a page to sign in, is `bad_response`.
- The bucket lists in the order of the names. A file that is not behind all that went before did not go or is new, and the code is `not_empty`. A new file whose name comes later, such as the next one of the log, is deleted like the others, and nobody says so. The database must be gone before.
- A folder without files is a success with 0 deleted, because a call may come again. A target that points to another bucket or folder by now looks the same. That is why only its keys can change while databases use it.
- A bucket that keeps old versions hides the files and keeps them until its own rules delete them. The provider's page says so, because nobody can see it from here.

## The comparison with Node

Nothing here sends anything to Proxmox, and no recorded route changes: making or deleting a network, and deleting a vDC or a cluster, only asks our database once more. `k8sviews-infra` has an explained difference at `body.versions` already, and the new field of `detection` is left out while no operator is there. A range in an unusual form, such as `10.9.0.0/024`, is stored as `10.9.0.0/24`, where Node stores what was typed. No recording has one. The groundwork has explained the permissions and the scopes already. The reason `cbOurs` in `admin-config-backup` names three more tables.

## Not proven

- That the objects have only fields the kinds know is proven against the definitions in the two charts (`TestKindsKnowTheObjects`). What the webhook of the operator checks beyond that was only read in its source.
- All of it was read in the source and documentation of CloudNativePG, its plugin, MetalLB and Kubernetes. It is built against a stand-in that plays the operator. No real cluster has run it.
- That the address moves with the primary in time, and that both filters see the address of the client. `externalTrafficPolicy: Local` should do both. Kubernetes leaves it open whether a policy sees an address before or after it is translated. Whether the network of a cluster that ProxCenter did not build applies policies at all, the check cannot see. k3s does.
- That a real S3 server takes the signed deletions of `ClearFolder`. The stand-in checks no signature, and the examples of AWS that `TestSign` compares with only read.
- That the pods with the sidecar of the plugin pass `restricted`, how long a restart takes with the storage driver of Proxmox, and a growth of a full disk. `docs/final-test.md` gets: make, connect from an allowed and from a foreign machine, fill the disk, restore to a time, kill the node of a primary, delete, and look for volumes that stay. `backend/databases` joins the list to review.

## Left out on purpose

- More databases and users in one, PgBouncer, read addresses, extensions that need a superuser, settings of PostgreSQL, and a new major version in place: make a new database and copy the data.
- MySQL and others. ProxCloud tried several, and advises against most of them. Also sizes that change by themselves, backups in the costs, and a bucket for each tenant: S3 has no common way to make users.
- Taking over databases after our own database was lost. The labels in the cluster have what this would need.

## Build order

First comes the groundwork of `docs/self-service.md`: the permissions with their roles, the scopes and the second list for tokens, `ourPermissions`, `backend/once`, `vdc.May`, `vdc.Uses`, and runs of `backend/k8sruns` that their own package shows. This feature only adds its entries, rows and kinds there. The meters with `showback.Prices` come in an earlier stage too (`docs/tenant-costs.md`). Public addresses are built at the same time: only the choice of one in step 5 and `TestAddressInUse` wait for them.

**State:** all steps are built. `TestAddressInUse` is in `backend/publicips`, for addresses, and in `backend/vdcnet`, for networks. Nobody gets a new network that overlaps a pool of public addresses, whoever lets it in (`TestNetworkInPublicPool`). One that was there before the pool stays, and its tenant keeps the holder of the address from choosing it.

Tests are in `backend/databases` on `apitest` and `k8stest`, unless a package is named.

1. **Shared parts.** `TestWriteSecretKeepsLabels` in `backend/k8s`, and `TestClearFolder` in `backend/k8stargets`: more than 1000 files, a prefix that is empty or too short, and a neighbor's folder that stays.
2. **Stand-in.** `TestStandIn` in `backend/k8s/k8stest`: a deletion with a wrong `uid` is refused, what belongs to a deleted object goes, the bucket deletes, and `k8stest.Postgres` plays the operator with volumes, addresses, backups, a full disk and a failover.
3. **Add-on.** Put both archives and their checksums in the program. `TestDatabasesAddOn` in `backend/k8sbricks`: install, again, foreign operator, no MetalLB, a stop between the two charts, uninstall while a database is there. `TestAllRanges`: a worker does not get an address of a database. Then `k8sviews-infra`, unchanged.
4. **Platform and grants.** `TestPlatformCheck`: each line of “A platform”. `TestPlatformGuards` in `backend/k8sclusters` and `backend/k8sprojects`. `TestRoundTrip` in `backend/configbackup`, also without the cluster. `TestLastPlace`: 20 requests at once for the last place, and each kind of limit.
5. **Objects.** `TestObjects` with stored examples of all that is sent. `TestNobodyIsNotEverybody`: an empty list. `TestAllowed`: an address and a network of another vDC, a network that is not routed, a shared address that is switched off. `TestSameSubnetOfAnotherTenant`, here and in `backend/vdcnet`: it is there before the choice, it is made afterwards in each of the three ways, both at once, a subnet that only overlaps, a NAT address, and the same tenant, who may. `TestRangesOfNetworks` and `TestMostHeld` for how much may be let in, `TestPublicAddressInNetworkOfAnother`, and `TestRangesOfOthersStopNothing`. `TestChoiceWaitsForNetworks` and `TestOrderWaits` hold what a choice rests on, through the routes.
6. **Make.** `TestCreate` for one and three instances. `TestCreateGoesOn`: a stop after each step. `TestForeignObjects`: a namespace and a database with our name and without the label. `TestNoRoom`.
7. **Who.** `TestWho`: each tenant role, a right on the pool of the vDC, a right on another connection, another tenant, the provider. Also a database of another vDC in each route under `V`, and one of another platform under `A`. `TestNothingLeaks`: names of cluster, node, namespace and bucket are in no answer or audit row of a tenant, also after a run that failed with words of Kubernetes, and `k8s/runs` has none of the runs. `TestRunsInTheLog`: the end of a run is in the log of the tenant, also when the provider started it. `TestPassword`: one audit row each, not in a log or a stored run, 403 for the provider.
8. **Changes.** `TestChange`: each line of the table, two at once, less storage. `TestFullDisk`: only claims of this database grow. `TestAccessWithoutRoom`: access is taken away after a size found no room. `TestLeavingShows` and `TestNetworkStaysUntilTheServiceIsNew`: what is off the list and still gets through. `TestWorkWaitsForNewKeys`.
9. **Restore.** `TestRestore`: the newest state, a time, one outside the window, one after the last change, too little storage, a kept source, one on another platform, and one of another vDC, which gets the 404 of one that does not exist and leaves no row.
10. **Delete.** `TestDelete`: another `uid`, a missing label, a volume of somebody else, a last backup that fails, one that goes without. `TestKept`: the first DELETE sent three times leaves the backups. Removing the backups is refused with another name, without `keptUntil`, with an old one, and while the database runs. `TestDeletionRefused`: the cluster says no, and the database goes on. `TestDeleteWithoutWaiting`, `TestDeleteWithoutVDC`, `TestReadyMeanwhile`, `TestRemovalWaitsForRestore` and `TestBackupsOfOneThatIsThere`. Then `TestSettle` and `TestAddressOfAnother`, `TestVDCWithDatabases`, `TestAddressInUse` in `backend/publicips` and `backend/vdcnet`, and `TestNewKeys` in `backend/k8stargets`.
11. **Around it.** `TestCount` for the meters, `TestSizePrices` (costs that are off, a price that is missing), `TestAlerts` with an overlap of ranges and a restart, the entries for tokens, which `TestOwnEntries` checks by itself, with `TestTokens`, and those in `TestOnceRoutes`. `TestChoiceInWords`, `TestOrderInWords`, `TestChangeInWords`, `TestDeletionInWords` and `TestWhoSeesPrices`, and `TestDatabaseTools` in `backend/mcp`. `TestDatabasesPage` in `backend/portal` is done. The page “Databases” of the app is `TestDatabasePlatforms` in `desktop/client` and `TestDatabasePlatformsPage` in `desktop/app`, on `servertest.StartServing`. It says what a cluster lacks and keeps the form until the cluster fits, follows the installation, and has who may use a platform, all databases with the log of their last work, deleting with the name typed, removing backups, and what to do about one that is lost. The tools and the pages of the portal call these routes with `Kit.Ask`. Then `docs/routes.md`, `docs/kubernetes-build.md`, `docs/final-test.md`, the table of charts and `CLAUDE.md`.
