# Load balancers for tenants

A tenant puts a public address in front of guests of its virtual datacenter (vDC). Behind it stand one or two small machines of the provider that run HAProxy. ProxCenter makes them, configures them through the guest agent and watches them. The tenant never sees them. This is our own design, in `backend/balancers`. It uses `docs/public-addresses.md` and `docs/guest-walls.md`.

## What a person sees

**The tenant**, for one vDC:

- A list with the name, the public address, the state and how many targets answer, and the work on each as steps. No node, number or name of a machine, and no console.
- A form: name, network, one machine or two, a size, and listeners. A listener has a port, a protocol, targets, a check, a way to share the load, the networks that may come in, and a limit of connections.
- Its certificates, with the names in them and their end.
- The two private addresses of the balancer. The firewall of a target must let them in, because a target sees them and not the client. The page says so.

**The provider**, in the app:

- For each cluster: whether balancers are offered, on which nodes and storage, how many a vDC may have, and the template the machines are made from, with its age and versions.
- All balancers with their machines, nodes, numbers, states and the full log of the work.
- After an import of a backup: rows and machines side by side, and a button to go on.

## Listeners

| Protocol | What happens |
|---|---|
| `tcp` | The bytes go through. With `proxyProtocol` the target learns the address of the client from a PROXY header of version 2. |
| `passthrough` | As `tcp`, for TLS that ends at the target. The check makes a TLS handshake and does not look at the certificate. |
| `http` | HAProxy reads the requests. It removes the client's own `X-Forwarded-For` and sets the right one, and `X-Forwarded-Proto`. `Forwarded`, `X-Real-IP` and each header whose name has something else than letters, digits and hyphens go, because a target may take them for these. With `redirect` it sends everybody to HTTPS and has no targets. It answers 307, which no browser remembers. |
| `https` | As `http`, and TLS of version 1.2 or later ends here, with up to 10 certificates. The name that the client asks for chooses. The first one answers when none fits. |

- `method` is `roundrobin`, `leastconn` or `source`. `source` keeps a client on its target. It is worked out from the client's address with a consistent hash and stored nowhere, so both machines agree, also after a reload. For that each target has a fixed number, which its listener never gives out again.
- A check is a connection, or a GET of a path that must answer 200 to 399. Every 2 to 60 seconds, down after 1 to 10 failures, up again after 1 to 10 answers.
- The networks that may come in must be named. `0.0.0.0/0` is everybody, and a request without any gets a 400, so nothing is open to everybody because a field was forgotten. HAProxy refuses a client from another network before it reads anything.
- What is left out gets the usual value: `roundrobin`, a connection as the check, every 5 seconds, down after 3 failures, up after 2 answers, a weight of 1 (up to 100), and 60 idle seconds (10 to 86,400). A target that is not wanted for the moment is taken out. Its open connections finish.
- Limits: 20 listeners, with 50 targets and 20 networks each. Sizes: small (1 core, 1 GiB, 5,000 connections), medium (2, 2 GiB, 15,000), large (4, 4 GiB, 40,000). The connections are estimates. Only IPv4.

## Targets

A balancer must never become a way into the network of the provider. So a target is one of two things:

- **A guest of the same vDC**, by its number. It must be in the pool of the vDC, have a card in the network of the balancer, and its address there must be known from `vdc_ipam_allocations`. What the guest says about itself does not count. A container has no row there yet, so its address is typed in. The MAC is stored with the target, so a new guest with the same number is not the target. The caller needs `vm.view` on the guest.
- **An address** in the subnet of that network. Not the gateway, not the first or last address, and not one of a balancer. Its row in `vdc_ipam_allocations` has no guest, and every address with such a row is refused. That is also one of a guest that is just being made.

A guest of another vDC, one without a card in the network, one that the caller does not see and one that does not exist get the same 400. Names are not accepted, so nothing looks one up. The network needs a subnet whose addresses ProxCenter manages, a `/29` or larger, with two free ones. It may not overlap the public network or a range that `k8s.Blocked` refuses.

The rules are checked when somebody saves, and again each time the configuration is built. Then a target that breaks one is left out. One whose guest cannot be read stays, because its node may only be off. That holds for saving too, when the guest was a target before: otherwise nobody could change anything while a node is off. In the same way a target that nobody touched stays as it is stored when it breaks a rule for everybody by now, for instance because its guest was deleted. The machines do not get it, and a page can take it away. With another port or weight it is checked as a new one.

**A target that only the caller does not see** is one for the machines all the same. So who has `balancer.manage` without `vm.view` on it cannot open it further: its listener can stay as it is as a whole, lose that target or be closed. Any other port, network, protocol, target or setting gets a 400 at the target. The other listeners can change. A guest that is not here now may come back, so the right counts for it as if it were in the pool of the vDC. When Proxmox shows a target to nobody, and does not say that its number is free, nobody can check it, and the same holds for everybody. When the list of guests cannot be read, nothing is built.

A target keeps its number while it is the same guest or the same address. Another guest or another address under an old identifier gets a new number. The firewall of Proxmox is the second wall: a machine can open connections only to that subnet, through its private card.

## What runs in Proxmox

One machine, or two on different nodes where that is possible. The page warns when both are on one node. They are in a pool of the provider, `pxc-balancers` unless it chooses another one. The pool of a vDC is refused. So no list of a tenant has them, and they count neither in its quota nor in its usage history. How many balancers a vDC may have is a limit of its own.

- **`net0`** is on the network of the tenant, with a private address and no gateway. A balancer always holds two private addresses, a and b, each with a fixed MAC, also with one machine. The second one is for the machine that will replace the first. Their rows in `vdc_ipam_allocations` have no number, and say “Load balancer” and its name. So the tenant's list of addresses does not show the machine, and deleting the machine by hand does not free its address. keepalived trusts the address of its peer. So `docs/guest-walls.md` keeps both addresses from every other guest with a wall, also from one that asks for DHCP. A guest without a wall can still pass for the peer.
- **`net1`** is the card that `publicips.Attach` plugs in with `Shared`. The machine is in no vDC, so `Attach` asks for its stored identity instead. The card has no address in Proxmox. Its filter allows the public address on both machines, because Proxmox drops ARP for others. The ports of the listeners are its openings.
- **keepalived** runs on every machine, also on a single one, with the other private address as its only peer. Both start as BACKUP with the same priority and `nopreempt`, so the public address stays until its machine fails. The messages go straight to the peer and never to a group, because a guest of the tenant may use VRRP too. The machine with the address also has the default route. The other one has none and needs none.
- **HAProxy** listens on the public address only, also where it is not there (`ip_nonlocal_bind`). When it does not run, keepalived gives the address away.
- **The firewall** is on before the first start, with DROP for both ways. Our rules have the mark `[pc-balancer]`: in, VRRP from the peer. Out, VRRP to the peer and TCP to the subnet. While the firewall of the cluster is off, balancers cannot be offered. Nothing here turns it on.
- **The filter of the cards** comes before the first start too. `walls.Allow(ctx, k, g, "net0", walls.For{Kind: "balancer", ID: id}, address)` holds `net0` to its private address, and `publicips.Attach` does the same for `net1`. Both sets carry the mark of walls, and they hold also when walls are switched off for the vDC. `walls.Protect` is not used, because it is for guests of a vDC.

## The template

The Ubuntu 24.04 image that `backend/k8sbuild` uses has neither HAProxy nor the guest agent. Installing them in each new machine would need internet there, and the second machine of a pair has no public address at all. So the provider installs them **once**, into a template. Every machine is a full clone of it and needs no internet.

**Prepare** is a run of `backend/k8sruns` that a person of the provider starts. A clone stays on the node of its template unless the storage is shared, so it makes one template for each node, or one for all:

1. **Check**: SSH to the node, a storage for snippets, the bridges, the pool, the firewall of the cluster, and the rights of the account (`install.md`). They include `SDN.Use` on the network of the template, the storages for images and snippets, and what a node needs to download the image, unless it is there. For the agent Proxmox VE 9 asks for `VM.GuestAgent.Unrestricted`. The pool is made when it is not there.
2. **Image**: the node downloads the same image, with the same fixed SHA-256.
3. **Machine**: with a stored identifier and a mark, on a network of the provider with internet. A snippet for cloud-init installs `qemu-guest-agent`, `haproxy`, `keepalived` and `socat` from Ubuntu. A proxy for apt can be set.
4. **Try**: HAProxy and keepalived read one configuration of every kind this program writes. The versions are stored.
5. **Seal**: SSH and the timers of apt are off for good, and no account has a password or a key. The traces of the first start and the card go, and it becomes a template. Then all templates of earlier runs are deleted, also what a failed one left. That needs number, name, mark and identifier. What does not match stays, is named in the log and shows as `old`, and the next run tries again.

The run is one of those that their own package shows (see below), because the page of the provider has it and not that of Kubernetes. It can go on after a failure, or be taken back: then the machines go that it did not finish.

**Without internet** the agent never answers. The run stops after 15 minutes and says that the machine did not reach the package server. The provider then sets a proxy, or names a template of its own with these four packages. Step 4 then happens in each machine made from it, before it serves. A template of the provider is never changed or deleted. Where there is one, it is used and not ours.

The timers are off so that no upgrade restarts HAProxy at a bad time. So **security updates come only with a new template**. The provider's page shows its age. When a new one is ready, the balancers show “A newer version is there”, and a person renews them.

**What the provider sets** for a cluster, with `PUT A/balancer-platforms/{connection}`:

```json
{"offered": true, "nodes": ["pve1", "pve2"], "storage": "disks", "images": "local", "snippets": "local", "pool": "pxc-balancers", "firstNumber": 9000, "most": 3,
 "network": {"bridge": "vmbr0", "vlan": 0, "address": "10.9.0.5/24", "gateway": "10.9.0.1", "dns": ["10.9.0.1"]}, "aptProxy": "http://proxy.example.com:3128", "ownTemplates": []}
```

- Every node named has the three storages, for disks, for images to import, and for snippets. The last one is a folder on the nodes.
- The pool is none of a vDC, and its name does not begin with `vdc-`, because `backend/vdcadmin` gives such names to the pools of later vDCs. It stays while a template or a machine of ours is in it.
- `network` is one of the provider with a way into the internet, for making the template. Without an `address` the machine asks for one. A network of a vDC is refused.
- `aptProxy` has no name and no password, because it stands in a file on the node.
- `ownTemplates` are templates that the provider made, with the guest agent switched on, a drive for cloud-init and an identifier (`smbios1`), and in no vDC. They are only written down.
- The list says for each cluster whether it is `ready`, and `why` not. A node is ready when a template is there, or one is on a shared storage.
- While balancers rest after an import, the settings cannot be changed either.

## Making one

The request checks everything, takes the public address (`publicips.Take`), and stores the rows and the run in one transaction. The address comes from the pool that the request names, or is one that the vDC holds already and no guest has. Two requests for the last place wait for each other at the row of the vDC. The run does the rest, and each step first looks at what is there:

1. **Addresses**: the two private ones, the lowest that are free. Left out is also what nobody gave out and somebody uses all the same: the address in the configuration of a container, and one that was typed in as a target. So are the addresses that the network names as its name servers.
2. **Machines**: a row for the machine is stored first, and its mark with the ids of the balancer and of that row becomes the first line of the notes (`backend/marked`). Then the clone, and its SMBIOS identifier, which Proxmox makes anew and which is stored before the first start. Then the firewall with our rules only, the size and `net0`, the filter of that card, and `net1`. A clone without an answer is found by its task and its mark. The template is read right before: another machine that has its number by now is not copied. What a template of the provider has besides, its cards and its firewall rules, does not stay in the clone.
3. **Start**: until the agent answers.
4. **Configuration**: the names of the cards inside are found by their MACs. Then keepalived, then HAProxy. It is done when all machines serve and one has the address.

**A node** is one of those the provider named that is on, has a template, and reaches both networks. The second machine goes to another node when there is one, otherwise to the same, and the answer says `sameHost`. Among several, the one with the fewest machines of balancers is taken. When there is none, the request is refused.

`publicips.Attach` leaves the cable of a new card out for 15 seconds, until the nodes have taken over the firewall. So each machine takes that long.

## How the configuration gets in

ProxCenter has no route into the network of a tenant, and needs none. Everything goes through the API of Proxmox to the guest agent.

- **The file is built from values, not from text.** The code that writes a line takes only numbers, addresses, networks, fixed words, identifiers the server made, and a path or host name that fits a narrow pattern. No function takes other text, so nothing can add a word or a line. The compiler sees to that: a line is a constant with places for typed words. The name of a balancer is not in the file. Rows from the database pass the same types again.
- `global` has `description pxc-…` with the SHA-256 of the rest of the file, and HAProxy tells it in `show info`. So the server knows what runs, and not only what lies on the disk.
- A certificate and its key are one file, named by its SHA-256, in the folder `/etc/haproxy/pxc` that only root can open. So new content changes the configuration too. A key is never in a command, a log or an answer.

**A certificate** is checked when it comes in (`certs.Read`), and written again, so nothing else gets into the file: the key fits, each one of the chain signed the one before, it has begun and not ended, it is for a server and has a name, and no signature or key is so weak that HAProxy of Ubuntu refuses it. RSA from 2,048 bits and ECDSA are taken. The field is called `privateKey`, because the audit log masks that name and not `key`. The row of a refused request has no body at all, since somebody may put the key into the wrong field. **New content** goes to every balancer that uses it, each as a run of its own. Where that cannot begin now, the job brings it.

**Before the first file** a script prepares the machine, also one made from a template of the provider. It makes the folder, lets HAProxy listen on an address that is elsewhere, lets a card answer only for its own addresses, switches IPv6 off, switches on the card that nobody gave an address, and switches SSH off, because port 22 belongs to the tenant. It can run again at any time.

A change goes to the machine without the public address first:

1. New ports become openings. When the ports stay the same, the firewall is left alone, and the log of the tenant gets no row about its address.
2. The files go into that folder. `filerestore.Agent` writes each one where only root can look, and gives it its rights before its name.
3. `haproxy -c` reads the new file. If it refuses, nothing has changed.
4. The state of the targets is saved, the file moves into its place in one step, and HAProxy reloads. Open connections finish on the old process, for 30 minutes at most.
5. `show info` is asked until it tells the new `description`, for ten seconds. If it does not, the old file goes back and is loaded again, and the other machine is not touched.
6. Openings and certificates that nobody needs go.

Steps 3 to 5 are one script in the machine, so a server that stops in between leaves no half change. A lock in the machine keeps a second script out while one works, such as one whose answer was lost.

**A machine that does not answer** does not hold the other one up. The change goes to the one that answers, the run ends as failed, and the job brings it to the other later. **A machine that refuses a file** stops the change: the other one keeps what it has, and nobody sends that file again but a person.

**One piece of work at a time.** A run holds the lock `balancer:<id>`, and whoever changes a machine also holds the row of the balancer (`holder`, `beat`, `lease.Hold`). The job does not begin while a run is there. A run waits for the job.

**What stands for a plan.** What the machines are to run is worked out anew each time, and compared by its values: listeners, targets with their addresses, size, and the SHA-256 of the certificates. So a newer version of ProxCenter that writes the same values in another way sends nothing by itself. A new name or a note changes no machine, and what GET shows can be sent back as it is.

**The machine is read before each command.** One with another mark, name or identifier gets none.

## States and the job

`building`, `serving`, `changing`, `degraded` (one of two machines serves, or both have the address), `waiting` (the last change is not in yet, and somebody saw that the one before serves), `down`, `unknown` (Proxmox or the machine does not answer, so nobody knows whether it serves), `failed` (the work stopped, with its step) and `deleting`.

While somebody works on a balancer, it shows `building`, `changing` or `deleting`. When its making stopped, it is `failed`. A change that stopped leaves what is really there: `waiting`, `degraded` when one of two machines has it, or `unknown` when nobody can look. Until it serves for the first time, it cannot be changed, only continued or deleted.

A job (lease `balancers`) sends each machine one command a minute that only reads: the SHA-256 of the files, what HAProxy says it runs, who has the address, the certificates on the disk, and the state of each target. It changes something in two cases only, and both finish what a person asked for:

- A saved change that a machine could not take is sent again.
- The address of a chosen guest changed, or the guest is gone. The configuration follows. What GET shows has the new address, and the version stays. Proxmox leaves out of its list of guests what the account may not see, so one that is missing there is gone only when Proxmox also says that no guest has its number. Otherwise it stays as it is, and it cannot be chosen anew. A target that was left out is `down` and says why. A listener without a target stays open and answers nobody.

Everything else is shown with a button: a machine that is off or gone, a file that somebody changed by hand, a newer template, two machines with the address. Nothing is started, renewed or deleted by itself. While a run works on a balancer, the job leaves it alone. While the platform is paused after an import, it only reads (see “What is stored”).

- **Changed by hand** is a file of HAProxy, keepalived or a certificate that is not the one that was sent, or another one that HAProxy runs. The tenant reads that one of its machines was changed, and the provider which file. Renew brings a new machine.
- **Start** is for the provider, who may know why a machine is off. The answer comes once Proxmox has started those that are off. When one of them cannot be started, the others are, and the answer is 409 `NOT_STARTED` with the reason. The tenant then has a row in its log for those that were started, without the reason.
- **Alerts**, of the type `balancers`: the provider hears of a machine that does not serve, and the tenant of a balancer that is down, both after three minutes, and of a certificate that ends within 14 days, when a balancer uses it. What a tenant reads names the virtual datacenter and no cluster. While nobody can look, an alert neither begins nor ends. That is so when the cluster does not answer. When it answers and says that the node of a machine is off, the machine is off too, and the alerts begin.

**Renew** replaces the machines, also for another size or number. A new machine gets the free private address and must serve before keepalived stops on the old one, which is then deleted. A single machine becomes a pair for that time. With two, the one without the public address goes first, and then its place is free. ProxCloud measured about 0.8 seconds for such a planned switch, and about 3 when a machine died. Open connections break.

- **Which machines are old** is stored when the renewal begins (`old`), and the size with each machine, because its file has a limit that depends on it. So the work goes on wherever it stopped, and a second renewal also replaces what the first one left half done.
- **An old machine goes** once another one serves without it. When the new one does not take the public address within a minute, keepalived starts on the old one again, and the work stops. A machine whose agent is silent cannot be asked to hand over, so it does that when it is switched off. The last one that serves, or that may still serve, never goes. One on a node that the cluster does not hear may still serve.
- **Until it is done** the balancer can be changed, on all machines that are there, and says that not all are replaced yet. Where the provider does not offer balancers any more, those that are there can still be renewed.

## Routes

`V` is `/api/v1/vdcs/{id}/balancers`, `C` is `/api/v1/vdcs/{id}/balancer-certificates` and `A` is `/api/v1/admin`. Certificates and limits are not below `balancers`, because Go's `ServeMux` refuses `certificates/{certificate}` beside `{balancer}/health`, and `limits/{vdc}` beside `{balancer}/start`. Answers are in `data`. An old `version` gets 409 `CHANGED`, a second work on the same balancer 409 `BUSY`, and one that never served 409 `NOT_MADE`. A 400 names its `field`, such as `listeners[0].targets[1]`. When the cluster does not answer, a tenant gets 503 `CLUSTER_AWAY` and nothing of its words. POST `V` and POST `C` take an `Idempotency-Key` (`docs/safe-retries.md`).

| Route | Who | |
|---|---|---|
| GET `V` | `balancer.view`, and `balancer.manage` with an order in the query | `{"balancers": […], "limit": 3, "sizes": […], "networks": […], "offered": true, "why": "", "price": {"unit": 7.3, "address": 1.46, "currency": "EUR"}}`. `price` is that of a month, for one unit of a size and for a public address. It is null without a price, and for who does not hold `costs.view` or whose tenant sees no costs |
| POST `V` | `balancer.manage` | `{"name", "networkId", "publicPool", "machines": 2, "size": "small", "listeners": […]}`, or `publicAddressId` instead of `publicPool`. 202 with the balancer |
| GET, PUT, DELETE `V/{balancer}` | view, manage | PUT takes `{"version", "name", "note", "listeners"}` and makes no new machine. What is left out stays as it is, so nobody closes a port by forgetting it. DELETE takes the name typed again, as `?name=`, and changes nothing when it is sent once more. Both 202 |
| GET `V/{balancer}/health` | `balancer.view` | the state and the targets, asked now, at most every ten seconds. Of many who ask at once, one asks the machines, and the others get what is stored |
| POST `V/{balancer}/renew`, `/continue` | `balancer.manage` | `{"size", "machines"}`, or nothing. 202. `/continue` lets work go on that stopped, also a deletion |
| GET, POST `C` | view, manage | `{"name", "certificate", "chain", "privateKey"}`. No answer ever has a key: `{"id", "name", "names": ["www.example.com"], "endsAt", "usedBy": ["web"]}` |
| PUT, DELETE `C/{certificate}` | `balancer.manage` | another name, or new content for all its listeners. 409 for a deletion while one uses it |
| GET `A/balancers`, `A/balancers/{balancer}` | provider, `admin.settings.view` | all with their machines in `guests`, and for one the `log` of its last work, `?after=` a line |
| POST `A/balancers/{balancer}/start`, PUT `A/balancer-limits/{vdc}` | provider, `admin.settings.vdcs` | starts its machines that are off. `{"most": 5}`, or null for that of the cluster |
| GET `A/balancer-platforms`, PUT `/{connection}` | the same two | nodes, storages, pool, first number, network for preparing, limit, on or off |
| GET `A/balancer-platforms/{connection}/compare`, POST `…/resume` | the same two | rows beside machines, with `seen`. `{"seen"}` ends the pause after an import. 409 when something has changed since |
| GET, POST `A/balancer-platforms/{connection}/prepare` | the same two, and `vm.create` there | the last run with its steps and its log, `?after=` a line. POST starts one: 202 |
| POST `A/balancer-platforms/{connection}/prepare/continue`, `/undo`, `/stop` | `admin.settings.vdcs`, and `vm.create` or `vm.delete` there | 202 |

```json
{"id": "…", "name": "web", "note": "", "version": 7, "state": "serving", "problem": "", "publicAddress": {"id": "…", "address": "203.0.113.20"}, "network": {"id": "…", "name": "front", "cidr": "10.0.0.0/24"}, "privateAddresses": ["10.0.0.5", "10.0.0.6"], "size": "small", "machines": 2, "serving": 2, "sameHost": false, "newer": false, "checkedAt": "…",
 "work": {"title": "Make the balancer", "status": "failed", "canContinue": true, "steps": [{"title": "Machines", "status": "done"}]},
 "listeners": [{"id": "…", "port": 443, "protocol": "https", "certificates": ["…"], "redirect": false, "sources": ["198.51.100.0/24"], "limit": 0, "idleSeconds": 60, "method": "roundrobin", "proxyProtocol": false,
   "check": {"type": "http", "path": "/health", "host": "", "every": 5, "fall": 3, "rise": 2}, "targets": [{"id": "…", "vmid": 105, "name": "web-1", "address": "10.0.0.11", "port": 8080, "weight": 1, "state": "down", "why": "answers 503"}]}]}
```

## The pages of the portal

They are in `backend/portal/balancers.go` with `balancers_ports.go` and `balancers_certificates.go`, below `/portal/balancers`.

- **A new one** asks for a name, the network, one machine or two, a size, the public address and one port with its targets. All else is as usual, and can be changed at the port later. The address is a new one from a pool, or one that the vDC has and nothing uses. There is none without a public address, because the route wants one. Nobody is chosen for “Who may come in”, so nothing is open to everybody because a field was forgotten.
- **The second page** has the `order` of the list in words, and the price of a month where the visitor sees costs: the load balancer costs from the moment it serves, a new address from now on. Only this page makes the balancer, with the key of the first one. From here one more port can be added.
- **A port has a form of its own**, with everything it can be. The page sends all ports as GET showed them, with this one changed, and the version that the form was made from. That one stays with the form after a refusal and on the way back from the second page, until the page has said that somebody changed the load balancer meanwhile. An old version is refused before a mistake in a field. The same goes for the name, and for the question before a port is closed. Its second page has only the lines of `before` and `after` that are not in both. A target that is the same machine or address as before keeps its identifier, so its clients stay with it. Closing a port asks once, on top of the page.
- **“HTTP that goes to HTTPS”** is a choice beside the protocols there, and not a switch: it is `http` with `redirect`, and takes no target.
- **The first certificate** answers when no name fits. The form says so, keeps the order of those that stay chosen, and puts new ones behind them.
- **A 0** is what was left out for the route, so it becomes the usual value. A person means something else with it, such as a target that gets nothing. So the form refuses a 0 for a weight, for the numbers of the check and for the idle seconds, and an empty field is the usual value.
- **What is wrong with a port** stands at its field. When it is another port than that of the form, it stands on top with its number.
- **The page of one** is read again every 15 seconds, and every 3 while work goes on. “Check now” asks the machines (`health`). Steps have longer names than in the log of the provider, see `balancerDeeds`. Work that stopped has a button to go on. Nothing can be changed while work goes on, or before it served for the first time.
- **A private key** is typed into one field. When one is in another field of the form, all of that field is thrown away before anything is asked or shown. After a refusal it has to be pasted again.

## The page of the app

“Load balancers” is in `desktop/app/balancers.go`, for the provider alone, with `desktop/client/balancers.go`. Who holds only `admin.settings.view` sees all of it, and every button that changes something is off.

- **The settings** offer what the cluster has: its nodes, the storages that take disks, images to import and snippets, and the networks that belong to no vDC. The form stays open until the server has taken them. It names the provider's own templates again each time, because PUT forgets those that are left out.
- **The template** is made after a question, which says that the ones before it are deleted. Its run shows with its steps and its log, and can be stopped, continued and undone. The route takes no `Idempotency-Key`: while a run goes on, a second one gets 409 `BUSY`.
- **Limits** name the vDC and its tenant, which is why `limits` in the list has `tenant`.
- **All balancers** show their machines with number and node, which one has the public address (`holds`), what somebody changed by hand (`changed`, and in `why` which file), and what a renewal has yet to replace (`old`). Machines that are off can be started, and all can be renewed, each after a question that names the tenant. Work that stopped goes on from the page of one. The last two are the routes of the tenant, which the provider may use for any vDC. Deleting one is left to its tenant.
- **After an import** the comparison is read when its tab opens. The button that lets balancers go on sends the `seen` of what is on the screen. On 409 `CHANGED` the page compares by itself once more, and the person has to look and press again. The question warns of a second ProxCenter that looks after the same cluster.

## Who

- Two permissions in the category `balancer`, checked with `vdc.May`, so a role for this vDC alone counts too. `balancer.view`: Tenant Admin, Tenant Operator and Tenant Viewer. `balancer.manage`: Tenant Admin only, because it opens a guest to the internet. A vDC of another tenant gives 404, and so does one that the provider switched off. The provider can do the same for any vDC.
- Every balancer, certificate, network, public address and grant of a pool is looked up together with the vDC of the path, both when it is saved and when the configuration is built. One of another vDC gets the answer of one that does not exist. Otherwise a tenant could serve TLS with the key of another one.
- Every change is in the audit log of the tenant. When the provider makes it, the row has no IP address and no browser, and the log of the provider has a row of its own. A certificate shows there with its names only. The end of a run is there too, in our words, with the step that failed (see the next section). Preparing a template is a run of the provider.
- API tokens: the scopes `balancers:read` and `balancers:write`. The second one has `vm.view` too, because a target can be a guest. Their entries are in `backend/apitoken/ours_balancers.go`, for the routes under `V` and `C`. A program that renews certificates needs that. MCP gets the tools that `docs/mcp.md` lists, and none for certificates, for renewing and for work that stopped. Making a balancer asks first there, as changing one does, because both can open a guest to the internet. The question has every listener with its networks and targets, in words.
- **Before somebody agrees**, the two GET routes say in words what an order or a change does. An order in the query of GET `V`, with the fields of the POST, brings `order`: `{"network", "publicAddress", "opens": ["port 443 (https) for everybody, to web-1 (105) at port 8080"], "costs"}`. `?listeners=` at GET `V/{balancer}` brings `change`: `{"before", "after"}`. Both need `balancer.manage` and change nothing. An order is stored and taken back in one transaction, so it is refused for whatever the order itself would be, such as the limit, a name that is taken, or the address of another balancer. A change is refused for its listeners, for a balancer that does not stand, and while balancers rest. Work that still goes on does not refuse it, because that can be over when the person agrees. `costs` is there when the tenant sees its costs and the provider has set a price. A guest that the caller does not see is only “machine 105”.

## Runs that their own package shows

`backend/k8sruns` shows the runs of a tenant under `k8s/runs`. It writes the end of each, with the raw words of Proxmox or Kubernetes, into the log of whoever started it. A tenant may read neither about these machines. So the groundwork adds this, also for `docs/databases.md`:

- `New.Tenant` says whose run it is. Here that is the tenant of the vDC, also when the provider starts the run. Without it, the run is the caller's. Only a kind with `Row` can have it, because every other run shows its raw words.
- `Kind.Row` is a `func(r *Run, status string, err error) audit.Entry`. `end` writes that row, in our words, into the log of the run's tenant. It sets the tenant and the status itself: `success` for `done` and `undone`, otherwise `failure`. The raw text stays in the lines of the run and in the log of the server, for the provider.
- Who started the run is in the row, as in every row: the e-mail address or the API token. When that is the provider and the run is a tenant's, the row has no IP address and no browser. They would tell the tenant about the provider's machines.
- When the server crashed, the next one ends the run as `interrupted` and asks `Row` too. `r` has only what is stored then. When `Row` itself breaks off, a plain row stands in, without a name and without the reason.
- A kind with `Row` shows its runs itself. `Find`, `list`, `halt` and `Resume` do not find them, also under the two older names for API tokens. A kind has either `Row` or `May`, because its package makes the checks of its own. The routes find only kinds with `May`. So a run of a kind that a later program does not know any more shows nowhere, and not with its raw words.
- Its package uses `Read(ctx, id, after)` with the steps and lines, `GoOn(c, id, undo)` and `Stop(ctx, id)`. They check no right, and find only runs of kinds with `Row`. The fields `Error` and `Lines` of what `Read` returns have the raw words, so a tenant gets neither.

## What is stored

| Table in `20261226070000_balancers.sql` | Holds |
|---|---|
| `balancer_platforms`, `balancer_limits` | the settings of a cluster with `paused`, and how many a vDC may have |
| `balancer_templates` | node, number, identifiers, versions, whether it is ours |
| `balancers` | vDC, network, public address, the two private ones, size, listeners as JSON, version, what stands for the plan of its machines, state, what was seen last, the last run, who works on it, when it first served |
| `balancer_machines` | balancer, a or b, node, number, name, SMBIOS identifier, template, size, state, whether a new one is to take its place, what it runs, what it refused, the SHA-256 of its files, the ports that are open. The row stays when an import takes its balancer away, so it still proves that the machine is ours |
| `balancer_certificates` | vDC, name, chain, encrypted key, names, end. Listeners refer to the pair of vDC and identifier |

All are in the backup of the configuration, and the key is in the list of `backend/upkeep`. The machines need no backup.

Balancers and certificates go with their vDC, and settings and templates with their cluster, because an import replaces those. Nobody can delete them while something is there, see “What still holds something”.

**After an import every platform is paused**, with the statement in `backend/atrest`. That holds also for a file from before balancers, because it replaces the vDCs and their addresses. A test copy of ProxCenter, or an old file, would otherwise send old listeners to machines that serve, or delete them, because it has the same marks. So it is also after a copy of the whole database came back (`docs/standby.md`). While it is paused, the job only reads, no run starts, and each change of a balancer, a certificate or a template answers 409 `BALANCERS_PAUSED`. The provider first sees a comparison: rows without a machine, machines in our pool or with our tag that carry our mark and have no row, private addresses that are no longer reserved, machines that run something else than is stored or cannot be read, and balancers whose configuration cannot be built, such as one whose public address the file did not have. Then it lets the platform go on. Until then the tenant reads in `why` that the provider has to look first. A machine without a row is only listed. Nobody else gets its public address, because the look of `docs/public-addresses.md` also reads the filter of `net1`.

`GET …/compare` changes nothing and works at any time: `{"paused", "seen", "findings": [{"kind", "text", "balancerId", "node", "vmid", "address"}]}`. `kind` is `noMachine`, `noRow`, `address`, `differs`, `unread` or `broken`, and `text` says it in words with what will happen. `seen` stands for all of that and for what each machine runs. **`POST …/resume`** compares once more and refuses with 409 `CHANGED` when that is another one. Then it reserves the private addresses again that are free, forgets rows of machines and templates that are gone when their balancer is too, and takes from the machines that run something else what is known of them. So the job gives those what is stored. It deletes no machine.

A meter `balancer` (`docs/tenant-costs.md`) counts units per hour: one for a small machine, two for a medium and four for a large one, from the first time it served until its deletion begins. `sizes` in the list has them as `units`. It counts the size and the number of machines that the tenant ordered last, also while a renewal still works on them: a single balancer costs no more while it has two machines for that. The public address has its own meter.

## When something goes wrong

- **No answer from Proxmox** to a change: `proxmox.MaybeDone` decides whether to look for its result. It is never sent again blindly.
- **The server stops**: the run shows as interrupted and waits for a person, who continues it or deletes the balancer. The job sends a change again.
- **Deleting** a machine needs its number, name, mark and SMBIOS identifier, all as stored, read once more right before. What does not match is left and named, and the balancer stays as `failed`. A machine that has none of them, and not the address of our network card either, is another one that got the number after ours was deleted: it is left and named too, and the work goes on. A machine that cannot be deleted does not keep the other one of a pair.
- **In this order:** it is switched off, `publicips.Detach` takes the public card out, then the private one goes, `walls.Revoke` takes the wall away, and last the machine goes. So its addresses are certainly free at once, and it cannot use them any more should its deletion fail. Of a machine that somebody deleted by hand, `Detach` believes that only after ten minutes. The work waits for that, for a quarter of an hour.
- **Addresses go back**, the public one with `publicips.Release`, only when every machine is gone. Otherwise two machines could have one address. A public address that was chosen here rests then, and still counts for the limit of the vDC. One that the vDC had before is `held` again. What else relies on an address that goes back, such as a database that lets it in, is asked before the first machine goes. An address that an import has taken away is left alone.
- **A node is off.** A pair goes on with one machine, and its place is filled only once the old one is proven gone. A single balancer is down, and Renew makes another machine elsewhere. When the node comes back, the old machine finds the new one as its peer and does not take the address. Deleting it is the last step, and a person continues that.
- **Two have the public address**, because they do not hear each other: it is shown, and ends when they do. **The agent does not answer**: what runs goes on, and the change waits.
- **What still holds something.** A vDC and a network cannot be deleted while a balancer is there. `vdc.Uses` in `backend/vdc/uses.go` gets a row for each, and is asked before anything changes in Proxmox. A connection cannot be deleted while it has a balancer or a template. That goes into the list `uses` in `backend/connections/remove.go`.

## The comparison with Node

Nothing here changes what a recorded route sends to Proxmox, and without a balancer the job asks no cluster. The groundwork has explained the permissions and the scopes already. What is left are the new tables in the reason `cbOurs` of `admin-config-backup`.

## Not proven without a real cluster

- How long a switch takes, whether the routers of the provider believe the new MAC at once, and how many connections each size can hold, also during a reload.
- keepalived 2.2 of Ubuntu 24.04 on virtual machines. ProxCloud ran 2.3. `TestRealPair` runs it with our file in two networks of one computer: a machine alone took the address, a dead one was replaced after 3.3 seconds and a stopped one after 0.6, and it stayed where it was when the other one came back.
- How the network of Ubuntu behaves beside keepalived: that it leaves the public card alone, and that the card is on after a restart.
- That VRRP passes by its name in both directions with DROP, in both firewalls of Proxmox.
- Renewing and deleting: only against the stand-in, where one machine takes the address the moment the other one stops. The script that stops keepalived runs with a small stand-in for systemd, and `TestRealPair` stops the real one with a signal.

`docs/final-test.md` gets these. `backend/balancers` joins its list to review: it deletes machines, runs commands as root and handles keys.

## Left out on purpose

- UDP. HAProxy does not balance it. ProxCloud added a second program and kernel rules for it, and many of its lab findings are about those.
- Rules by host name or path, cookies, TLS to the target. A listener can get them later, because its protocol and its targets are separate fields.
- Certificates that renew themselves. `backend/certs` serves one certificate, that of ProxCenter. An order for a tenant needs its DNS zone first.
- IPv6, several public addresses, targets in other networks, measured traffic, and a machine that starts again by itself.

No code of ProxCloud is copied. Its comments and drills taught this: systemd calls a reload done that HAProxy gave up. The first start of a package and the timers of apt collide with a change. Everybody can write to a file the agent makes. Port 22 belongs to the tenant.

## Build order

First comes the groundwork of `docs/self-service.md`: the permissions with their roles, the scopes and the second list for tokens, `ourPermissions`, `backend/once`, `vdc.May`, `vdc.Uses`, and runs that their own package shows. `TestOwnKinds` in `backend/k8sruns` is about the last: no route finds such a run, neither for an administrator of the tenant nor for a token under the older names, and its end is one row in the log of its tenant, without the raw words. This feature only adds its entries, rows and kinds there. Then come `backend/walls`, `backend/publicips` and the meters. Tests are in `backend/balancers`, on `apitest` and `harness/lab`, unless a package is named.

**State:** all steps are built, against the stand-in. The files and scripts also with the real HAProxy and keepalived of Ubuntu 24.04 in a sandbox. The pages in the portal are built too, with their tests in `backend/portal` (`TestBalancersPage` and those beside it, such as `TestBalancerMeanwhile` for two people at the same load balancer). So is the page of the app, with `TestBalancerPlatforms` in `desktop/client`, and `TestBalancerPlatformsPage`, `TestBalancersInTrouble` (a machine that cannot start, work that stopped, and each finding of a comparison) and `TestBalancersOnlySeen` in `desktop/app`. DNS records can follow a balancer (`TestRecordFollowsBalancer`), and the portal offers that by its name (`TestFollowBalancer`). Nothing has met a real cluster.

1. **The file.** `TestConfig` with stored examples of each protocol. `FuzzConfig`: whatever is in a text field, the lines and words stay the same. `TestRealPrograms` gives the examples to `haproxy -c` and `keepalived -t`, and is skipped where they are not installed.
2. **Targets.** `TestTargets`: a guest of a neighbor, a number nobody has, a used number with another MAC, no card, the gateway, the edges, a balancer's own address, outside, special ranges, an overlap with the public network.
3. **Agent.** `TestAgent` in `harness/lab`: `exec`, `file-write`, and a guest that plays HAProxy, its reload and its refusal. `TestAgentPut` in `backend/filerestore`: what is behind `overAgent` gets an exported `Agent` with `Run` and `Put`. `TestRealMachine` runs our scripts with the real HAProxy in a sandbox, and `TestStandInMachine` does the same steps with the stand-in, so the two cannot drift apart.
4. **Settings.** `TestPlatform`: who may, the pool of a vDC, a firewall that is off. `TestKnowsEveryColumn` in `backend/upkeep` and `TestRoundTrip` in `backend/configbackup` get the tables.
5. **Template.** `TestPrepare`: a second one replaces the first, no internet, a template of the provider that stays. `TestPrepareLostAnswers`: one machine, whatever answer is lost. `TestRealTemplate`: our scripts in a sandbox, and nobody can sign in afterwards. `TestSnippetCommands` in `backend/nodessh` gets one more name.
6. **Make.** `TestCreate`: one and two machines, an address from a pool and one that the vDC holds, and what the firewall lets in and out. `TestCreateRefuses`. `TestCardsAreHeld`: each card sends only from its own address, also when walls are off for the vDC, and a held guest with DHCP cannot pass for the peer. `TestCreateLostAnswer` with `Trouble.Lost` at each change, and `TestCreateGoesOn`. `TestCreateFromOwnTemplate`: nothing of a template of the provider comes along. `TestLastPlace`: two requests, one place.
7. **Who.** `TestProviderSees`. `TestWho`: each tenant role, a right on the pool of the vDC, a right on one guest, another tenant, the provider. Who does not see a target cannot open its listener further, and who sees it can. Also a balancer, a certificate, a network, a public address and a pool of another vDC, in the path and in the body. `TestNothingShows` in `backend/server`: it asks every route that reads, on the whole server, and no answer names a machine, its number or its pool to the tenant. No console and no other route reaches one by its number, and what the vDC uses stays the same. `TestRunsInTheLog`: the end of a run is in the log of the tenant, also when the provider started it, without a word of Proxmox, and `k8s/runs` has none of the runs.
8. **Change.** `TestChange`: the machine without the address comes first, and no port is closed on which HAProxy listens. `TestChangeTogether`, `TestRefusedConfig` (the old file is back, the other machine untouched), `TestWaits` (a silent agent and a node that is off, then the job), `TestChangeAfterCrash`, `TestHealth`, and `TestForeignMachine`: another machine with the number gets no command. The job is there from this step on, for looking and for what is not in yet.
9. **Certificates.** `TestCertificates`: a wrong key, a broken chain, an ended one, and new content while it serves. `TestForeignCertificate`: one of another vDC in the path, in a body, and in a stored listener. `TestNoKeyLeaks`: answers, logs, commands and every table of the database, also after the key was put into a wrong field.
10. **Job.** `TestFollowsTargets`, `TestOnlyShows` (a machine that is off, a changed file, two holders, and nothing sent), `TestAlerts`, `TestStart`.
11. **Renew.** `TestRenew`: one, two, another size, and at each moment one machine has the address. `TestRenewRefuses`, `TestRenewLostAnswer`, `TestRenewGoesBack` (the new machine does not take the address) and `TestOldNodeComesBack`. `TestSharedWithoutALook` in `backend/publicips`: a machine takes over while nobody can look at the cluster.
12. **Delete.** `TestDelete`, and `TestDeleteForeign`: a foreign machine with the number, with the name, with the mark but another identifier, and one that cannot be read. Nothing of the machine stays in the tables of walls and public addresses. `TestDeleteUnfinished` and `TestDeleteLostAnswer`. `TestInUseByBalancer` in `backend/vdcnet` and `backend/vdcadmin`, and `TestUsedByBalancers` in `backend/connections`: refused, and nothing was sent to Proxmox.
13. **Import.** `TestBalancersRest` in `backend/configbackup`: every platform is paused, also after a file without balancers. `TestPaused`: the job only reads, each change gets 409, the comparison names a machine without a row, and an old `seen` does not end the pause. `TestCompareNothing`: templates, and a machine that cannot be read.
14. **Cost and tokens.** `TestMeter`, `TestBalancersWithAToken`, `TestAhead` (what an order and a change do, in words), the entries for tokens, which `TestOwnEntries` checks by itself, and those in `TestOnceRoutes`. Then `TestBalancerTools` and the rows in `backend/mcp`, `docs/routes.md`, `docs/final-test.md`, `CLAUDE.md` and the harness. The pages in the portal and the app come after that. `servertest.StartBalancing` is a server with a cluster on which the app can do all of this.
