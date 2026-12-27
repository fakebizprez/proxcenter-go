# Public addresses for virtual datacenters

A tenant takes a public address, puts it on one of its guests, takes it off again, puts it on another one, and gives it back. The provider says which addresses there are and how many each virtual datacenter (vDC) may have. The guest gets a second network card on the provider's public network, with exactly that address. Nothing is translated and nothing is installed on nodes. This is our own design, in `backend/publicips`. ProxCloud has a simpler form of it, and its notes about what went wrong on Proxmox VE 9.2 were read. No code is copied.

## What a person sees

**The provider** makes a pool: a cluster, a bridge or VNet with an optional VLAN, a network such as `203.0.113.0/24` with its gateway, the first and the last address for tenants, reserved addresses, and DNS servers. Then it lets vDCs use the pool, each with a limit. It sees who has which address, and who had it at any time before. A report of abuse asks for that.

In the app this is the page “Public addresses”, see “The page of the app”.

**The tenant** sees how many addresses it may have and those it has. It never sees how many the provider has left, only whether there is one.

- **Take.** It gets the address it asked for. Without a wish it gets one of its own that rests, or else the lowest free one. The address is its own from then on and costs from then on, also while no guest uses it.
- **Put on a guest.** The page first says what will happen, see “The way out”. Then the address is `attaching`, and `attached` within a minute.
- **Open ports.** Nothing comes in until the tenant opens it: a protocol, ports, and from where.
- **Take off** and **give back** are two steps. An address on a guest cannot be given back. Deleting the guest keeps the address, and the answer of the deletion says that it still costs (`publicAddress` and `notice`).

## Pools

- **The network belongs to the pool alone.** It is refused while any vDC of the cluster shares the bridge, whatever the VLAN. On a bridge that knows VLANs, Proxmox gives a card without a tag every VLAN from 2 to 4094. A tenant on that bridge could then reach the public one from inside its guest. Such a site makes a bridge of its own for the public VLAN.
- **No tenant may reach it with a network of its own.** A tenant chooses the VLANs of its networks itself, from the VLAN pools of its vDC (`vdc_vlan_pools`). So these are refused: a VLAN in a VLAN pool of any vDC on this bridge, whether or not a network uses it, a VLAN that a network of a vDC has there, and a pool without a VLAN on a bridge where a vDC has a VLAN pool. A VNet counts as the bridge and the VLAN behind it, on both sides: one that a vDC shares is refused when it is the same network, or when one of the two has no VLAN on that bridge.
- **The other way round**, `backend/vdcadmin` refuses to share the bridge of a pool with a vDC, a VLAN pool of a vDC that contains the VLAN of a public pool on that bridge, and any VLAN pool on the bridge of a public pool without a VLAN. Both sides check inside `vdcnet.Alone`, so neither slips past the other. They use the same three questions in `held.Network`: `Has` for a card, `Under` for a name that a vDC may use, and `Meets` for VLANs. `backend/vdcnet` makes no network whose range overlaps that of a pool, on no cluster: the filters in front of a database see only addresses (`docs/databases.md`).
- **A VNet** may be in a zone of the type simple, VLAN or QinQ. One in a simple zone stands on no bridge, and is a bridge of its own. In a QinQ zone the VLAN of the zone counts, because the others are inside it. A VNet has its VLAN already, so a pool names none beside it. What waits to be applied counts as not there.
- Also refused: a network of a vDC, and a VNet of an EVPN or VXLAN zone, or of a type that nobody here knows. EVPN answers ARP for its guests itself, and may not find an address that moved. Without a VLAN, the bridge may not be one where a node has its own address. The guests would stand beside the nodes.
- **An address exists once.** The ranges of two pools may not overlap, also on different clusters.
- A network has a prefix from /16 to /30. Up to 256 of its addresses can be reserved, each by itself, and up to three DNS servers named. An address rests between 0 hours and a year.
- Never given out: the gateway, the first and last address of the network, the reserved ones, those of nodes, and those the look found at a guest that did not get them from here.
- **The look** reads the configurations of all guests with a card on this network, and for each such card also its set `ipfilter-netN`. Every single address of the pool in either counts as found. The machines of a balancer have no address in Proxmox, so only the set shows theirs. A guest whose configuration or set cannot be read makes the look fail, and so does a node that is off or does not answer. A guest that runs is read twice, as it is now and as it will start. One that was deleted or moved in between is no failure. The look also checks again that the network is the pool's alone. It runs when a pool is saved, every hour, after a failure every five minutes, and before an attachment when the last one is older than ten minutes. A change of the range or the network makes the last look worthless. No address is taken from a pool whose last good look is older than a day, and the pool says so with `paused`. What an older look found stays stored until the next good one. What somebody typed into a system by hand is not seen.
- The page names the nodes that do not have the network. A guest that lands there does not start. Bridge or VNet, VLAN, network and gateway stay fixed while an address is taken, and the cluster always. A range cannot leave out a taken address. A limit below what is used takes nothing away, and a vDC that has addresses of a pool keeps its grant. IPv4 only.

## The life of an address

| State | Means | Next |
|---|---|---|
| `held` | the tenant has it, no guest has a card | attach, give back |
| `attaching`, `detaching` | work goes on, waits, or was cut off | go on, or the other way |
| `attached` | the card is there | detach |
| `resting` | given back, nobody else gets it yet, and it still counts for the limit | free after 24 hours |

- **Taking** asks no cluster. One transaction locks the pool and the grant, counts, and inserts. A unique index on the address is the last guard. The ledger of `backend/quota` is not needed: it lives in memory because Proxmox shows a new guest late, and here the row is the truth.
- **What counts for the limit** is every address of the vDC, also those that rest and those of its balancers. So a full limit stays full until the rest is over, or the vDC takes the same address back. The refusal says when that is. Otherwise one vDC could take and give back until the whole pool rests, for free.
- **Giving back** is refused while the address has a card, or while something else relies on it (“What still holds something”). Then it rests, because DNS records and neighbors still point to the old holder. The same vDC can take it back at once. The provider sets the hours for each pool, also to 0. A DELETE sent again answers the same and starts no new rest.
- **The address keeps its MAC** while it is taken, on whichever guest it is, so routers need not learn a new one. Whoever takes it back from its rest gets the same MAC with it. The next holder gets another.

## Putting it on a guest

A guest has one public address at most. Two on two cards would answer through the wrong one. The steps:

1. **Check.** The guest is in the vDC and is no template, has no lock and is not paused. It has an identity (`marked.Identity`), because without one nobody could prove later whose card it is. Its node has the network. No look has found the address elsewhere. The firewall of the cluster is on: a tenant cannot turn that on, so the answer says that the provider must. All of this is asked before the answer and once more right before the first change, together with what the person has seen, because the look in between can take long. That the guest is still the one that was asked for is checked then too, for everybody: another guest that got its number meanwhile is not touched at all.
2. **Write down** the guest with its number and identity, the first card number that is free in both configurations, and the MAC. From here on nobody else can have the address. The answer is 202, and the server goes on by itself. Each piece of work has a name of its own in the row (`lease.Hold`), so neither a request, nor the job, nor another server ever works on the same card at the same time. A second request gets 409 `PUBLIC_IP_BUSY` until it is done.
3. **The wall.** `walls.Allow` gives the card this one address and switches the firewall of the guest on if it was off (`docs/guest-walls.md`). What the guest sends there from another address is dropped, also ARP.
4. **The rules**, for this card only (`iface=net1`), with a comment that starts with `[pc-public]` and is compared as Proxmox keeps it (`guest-walls.md`): first a DROP for all that comes in, then above it what the tenant opened. A DROP that is there already, below a rule of somebody that lets something in, does not count: a new one goes on top.
5. **The card**, with the digest of the configuration. Its MAC is always sent, or Proxmox makes up a new one. What is taken from the guest for it is stored first. `walls.Begin` and `End` go around each write, so the wall of the guest follows a changed name server and the new identity of a container.
6. **Read again.** The card with our MAC must be there. Then the identity is stored again, and also with each later change of a card through ProxCenter. That of a container is the list of its MACs, so from now on it includes ours.

| Kind | What is sent for the card |
|---|---|
| Machine | one write: `net1=virtio=<mac>,bridge=vmbr1,tag=200,firewall=1,link_down=1`, `ipconfig1=ip=203.0.113.10/24,gw=203.0.113.1`, and `ipconfig0` without its `gw=` |
| Container | two writes: `net0` without its `gw=`, then `net1=name=eth1,hwaddr=<mac>,bridge=vmbr1,tag=200,ip=203.0.113.10/24,gw=203.0.113.1,firewall=1,link_down=1`. The other order would delete the new way out |

The card comes with its cable out, and 15 seconds later one more write puts it in, because the nodes take over firewall changes only every ten seconds. This is so for a guest that is off too: somebody may start it at once. The DNS servers of the pool are written only when the guest has none, and go again with the card while they are still those.

**Taking it off.** `walls.Revoke` takes the address out of the filter first, which stops the card at once, even if it stays. Then the card goes, and the private card gets its gateway back. When the card is in neither configuration of the guest, that of the next start and the one it runs with, our rules go, `walls.Revoke` clears up, and the address is `held`. A machine that cannot unplug a card keeps it until it was off. The address waits as `detaching`, and the page says so. A card in the place of ours with another MAC is not touched, and neither is a guest that has neither our MAC nor the stored identity. A guest that left the vDC is for the provider: a tenant gets 409 `PUBLIC_IP_GUEST_LEFT`.

## The way out

A system has one usual way out. With a gateway on both cards, answers from the public address leave through the private network and are lost. ProxCloud has seen this. So the tenant chooses:

- **`public`**, the usual choice: the public card gets the gateway, and the private card gives its up. The guest reaches the internet with its public address, and in the private network only its own subnet. Other subnets and a VPN behind the private gateway need routes that the tenant adds in the guest.
- **`own`**: no gateway is written. The page shows the lines for Linux to paste, with a routing table of its own for what comes from this address. Nothing works from outside until somebody did that.

What the page says before, as codes in `effects`:

| Code | Said to the tenant |
|---|---|
| `NOW` | A running container uses the address at once. |
| `RESTART` | The machine uses it after a restart from here. A reboot from inside is not enough, because cloud-init reads a disc that Proxmox makes at the start. |
| `NEW_HOST_KEYS` | cloud-init will take the machine for a new one, because Proxmox makes its identifier from these settings. It makes new SSH host keys, and sets user, password and keys again. |
| `BY_HAND` | The machine has no cloud-init drive. Type in the address, prefix, gateway, DNS servers and MAC shown here. The codes about the private card are left out then, because the machine does not read its settings. |
| `PRIVATE_WAY_GOES` | The private card gives up its gateway. After taking the address off, a running machine has no way out until its next restart. |
| `PRIVATE_DHCP` | The private card gets a way out by DHCP. That cannot be taken away from here, so choose the way out in the guest. |
| `FIREWALL_GOES_ON` | The firewall of the guest is switched on, with the list of what else wakes up. |

A guest that is off gets neither `NOW` nor `RESTART`. The codes are for a change that is still to be made: putting the address on the same guest again has none when all is there.

The private card gets its gateway back when it has the same address in the same network as then, has none, and no other card has one that we did not take. Otherwise `problems` names the card and the gateway, until the address is put on a guest again. What is given back is what was taken last: when the guest went back to a snapshot with another gateway, and gets the address again, that one is written down in place of the old one.

Whether a machine has cloud-init inside, or whether it did its work, is not known. The page says “should work after the restart”, never “works”.

## What comes in

Up to 20 openings for each address: `tcp`, `udp` or `icmp`, ports, and an IPv4 network or everybody. TCP and UDP need ports, so nobody opens all of them by leaving a field empty. A change adds before it deletes, and is written at the guest before the answer, so that nobody takes a port for closed that is not. When that fails, the wish is stored, the answer is 502 `PUBLIC_IP_RULES`, and the address says so until it worked. The openings follow the address to the next guest. Our rules go on top. Rules that were there before, such as “allow SSH” for the private network, do not open the public card. A rule that somebody puts above ours later counts first. If it is not limited to another card, the address shows it as `alsoOpen`. A change of the openings leaves it there, and putting the address on the guest again puts our rules on top. Zones (`docs/zones.md`) keep working on the other cards. For the public one, our rules decide.

## No other way in

The network of a pool is never among those a tenant may name (`guests.AllowedNetworks`), so creating, deploying and changing a card refuse it as today. These places need more. Each first asks the database whether the cluster has a pool, and does nothing new when it has none.

They ask the package `backend/publicips/held`, which imports none of them. `held.On(ctx, db, connection, kind, vmid)` returns the public card that is written down for a guest, with its address and owner, or nil. A number is given again after a guest was deleted, so `Card.Of(config)` says whether it is still the guest that got the card, and `held.At` does both for a guest that can be read. `held.Stray(ctx, db, connection, kind, vmid, config)` names the cards of a configuration that are on the network of a pool and are not the guest's own: that of a guest, or one from a clone, a backup or a snapshot. A card is the guest's own when our row has its kind, its number, its name and its MAC. The MAC belongs to the address while somebody has it, so an old copy does not pass. A card without a VLAN on the bridge of a pool counts too, because it gets every VLAN.

The provider can have guests of its own on this network, such as a router with a reserved address. `held.Foreign` is `held.Stray` for a guest in a resource pool or in none. In a vDC every card counts. Outside of every vDC, whose guests only the provider reaches, one counts only when its hardware address was given out here once, or when somebody has its address now. So a router starts, goes back to a snapshot and comes back from its backup with its card, and a guest that a tenant had before does not.

`held.Carried` is `held.Foreign` for a guest that comes from another cluster. There every card counts whose hardware address was given out here once, on whatever network it is. `held.Lacks` returns the public card of a guest when a node does not have its network.

A refusal has the code `PUBLIC_ADDRESS` and names the card and its address. The address of another tenant is never named: `Card.Called` says “a public address” then.

| Route | With a pool |
|---|---|
| POST `vdcs/{id}/vnets` with type `vlan` | `pickVLAN` counts the VLANs of public pools as taken, also for the provider. |
| PUT `config` | The public card and its `ipconfig` cannot be changed, deleted or reverted, and no change may bring a second gateway. This is checked on what is really sent, after the private addresses were worked out. What IPAM works out for another card of a guest with `way=public` comes without its gateway, or nobody could change that card any more. `smbios1` of such a guest cannot be deleted or reverted, because it is the identity. After a change of its cards the server looks at the guest again, and stores the new identity of a container. |
| `clone` | Proxmox copies the card with its address, its filter and its rules. When the task has ended, all of them are taken out of the copy, and its private card gets its gateway back: the one in our row of the source, or else that of its managed network. If neither is known, an alert says so, but not for a machine without a cloud-init drive, which reads no settings, and not for a card that asks for its address. The order in `provisioning` is: `public-card`, `ipam`, `walls`, `qos`, `ha`. `ha` is left out with an error when the public card or the wall failed, because it starts the copy. |
| `restore` | The configuration in the backup is read before, and a backup that cannot be read is refused with 503. If it has a public card that this very guest does not have now, Proxmox gets the request without `start`, and `live` is refused. With `unique` every card gets a new MAC, so none is its own then. After the task, also for a container and after warnings: the card, its filter and its rules go and the private card gets its gateway back as above, then the firewall of the cards, limits, addresses, `walls.Protect`, and last the start. The start is left out, with a line in the log and an alert, when the card could not be taken out or the wall failed. A guest that is restored over itself and has its address keeps the card. It does not start before its rules are those that its tenant wants today, because the backup may bring openings that were closed since. |
| Rollback | Today a snapshot with a foreign network is refused. Now it passes when its public card is the one the guest has at this moment: the same name, the same MAC, on the network of a pool, and with its firewall on. Otherwise the refusal names the address. The provider is held to it too. Every other card is held to the networks of the vDC as before, also one that only has the name of the public card. From the check until the task has ended, the address is claimed, see “Between the check and the end”. |
| `nic-firewall` | It writes the lines of all cards again. On a cluster with a pool it names the digest of what it read, and reads again when that has changed. `PUT config` always names the digest when it changes a card. |
| `start`, `reboot`, `resume` | A guest of a vDC with a public card that has no row here is not started. `resume` counts, because it starts a machine that sleeps on its disk. |
| `template` | Refused while the guest has an address. |
| `move-vdc`, `remote-migrate`, `handover` | Blocked with `PUBLIC_ADDRESS`: take it off first, because a pool belongs to one cluster. The address stays with the vDC it was taken for. The checks before them say so too. |
| `migrate` within the cluster | The card goes along. `storage-check` before it says `blocked` with the reason `public-network` for a target that lacked the network at the last look, and `migrate` refuses it. Balancing, emptying a node and updating a cluster never choose such a node, for a guest and for a machine of a balancer, and an update asks again right before each move. High availability chooses by itself and knows nothing of this. |
| Recovery on another cluster (`docs/site-recovery.md`) | The copy brings the card, its `ipconfig`, its filter and its rules. All of them go before the copy can start, whether the target has a pool or not, and the private card gets back what our row of the source says. When there is no such row any more, the gateway comes from the managed network, or an alert says that it is missing. `held.Carried` finds the card by its hardware address on every network. It looks once more right before the start, and the copy stays off when a card is there. The address stays at the old guest, where its tenant can take it off. |
| Walls and firewall of the guest | The filter of the public card stays on, also for the provider. Our rules cannot be changed or deleted there, by one request or by a draft (409 `MANAGED_RULE`), and nobody writes our mark (400). A change of another rule is bound to the list that was looked at, or it could hit ours. Rules with our mark at a guest without an address, such as a copy on another cluster, can be deleted. `backend/walls` lets a card on a network it does not know send everything. On the network of a pool, a card without an address from here gets a list for nobody instead (`255.255.255.255`, because an empty one does not stop ARP on every node). |
| Deletion of a vDC, a pool or a connection | Refused while addresses are taken, with their names. A pool that nobody has an address of goes with its connection. An address that rests goes on resting without its pool, also for a new one with the same range. |

### Between the check and the end

A rollback and a restore can take hours, and what was checked before must still be true at their end. So the server claims the card of the guest (`held.Card.Keep`) before it checks: the claim is a holder in the row like any other piece of work, and ends with the task. Until then nobody takes the address off, and a request for that gets `PUBLIC_IP_BUSY`. While the card is on its way, or somebody works on it, a rollback or a restore is refused with 409 `PUBLIC_ADDRESS`. When the answer of Proxmox was lost, or the end of the task cannot be seen, the claim stays until the guest is not locked any more. After a restore like that the guest is not started, and people hear why.

After the task the server reads the guest in any case and asks `held.Foreign`, whatever it expected before. A public card that is not the guest's own goes, before the first start of a restored guest. When it cannot go, or the guest runs already after a rollback, the card gets a list for nobody first, so it can send nothing, and people hear of it. A clone is looked at in the same way, because its source can get an address until Proxmox copies it. The package with the rollback cannot import `publicips`, so it calls `held.Returned`.

## What still holds something

Addresses, balancers, DNS zones and databases all have to say that a thing is still in use. They say it in one place, `backend/vdc/uses.go`: queries like those of `uses` in `backend/connections/remove.go`, so it imports none of these packages. It is groundwork, and starts without any query. `func Uses(ctx context.Context, db authz.Querier, of, id string) (map[string][]string, error)` answers with names by kind, and `of` is `vdc`, `network` or `address`. A lookup that fails is an error, never a “no”. `Free` takes the same and refuses with 409 `IN_USE`, with the names in the text and by kind in `uses`.

- **A feature adds a query with `vdc.Holds(of, kind, sql)`**, in an `init` of a file of its own in `backend/vdc`, such as `uses_balancers.go`. No shared file changes, and a test of `backend/vdcadmin` knows every kind. `$1` is the id of the row in `vdcs`, `vdc_vnets` or `public_ips`, and the query returns one name for each thing.
- What is stored for a vDC, a network or an address is stored in a transaction that locks the row of that thing, as a foreign key does, or `SELECT … FOR KEY SHARE`. The deletion locks the row before it asks for the last time. So it waits for what is being stored, and finds it. That of a network asks before it reads all guests and again after that, and keeps the lock until the network is gone from Proxmox and from the database.
- **The order is always the same:** first `vdcnet.Alone`, when it is needed, then the transaction, and in it the vDC before its networks and addresses. `Alone` is never called inside a transaction. A deletion and a feature could then wait for each other for ever, and no network could be changed until the server restarts: PostgreSQL ends only waits that it sees, and `Alone` begins with a mutex in the program.
- **Who needs a network needs its vDC**, because the network goes with it. So `Uses` of a vDC also asks for each of its networks. A feature still adds its own line for the vDC when it can be there without a network.
- This feature adds one line for a vDC: the addresses that are taken, also those of balancers. Resting ones hold nothing. The same line for a connection goes into `uses` of `backend/connections`.
- `remove` in `backend/vdcadmin` asks before anything else, because `checkEmpty` can already change the resource pool, and once more in the transaction that deletes the vDC. In `backend/vdcnet`, `remove` asks before it deletes a network, and so do `removeMember` and `spread`, which take a shared or stretched one away from a vDC.
- `backend/publicips` asks before it gives an address back, in the same transaction. `Release` does too. So an address that a database lets in stays until it is off that list.

## Proof before cleaning up

A job (lease `public-addresses`) reads every five minutes. It changes only our own rows and never the configuration of a guest. There are two things it does at a guest. When a person has asked to take an address off, and the card is in neither configuration any more, it deletes our rules and calls `walls.Revoke`. Otherwise both would stop the next card with that name, and nobody would come back for them. And it clears up the wall of a card that may send nothing any more and has no row, see “Settling”. A wall that still lets an address through is never touched because a row is missing: an import takes rows away. While the wall of a guest rests after an import, the job does neither. An address loses its card only when one of these is proven:

- **The guest is there and has no such card**, and nothing else of the address either: no rule of ours, and nothing that walls know of it. Its identity is the stored one, it has no lock, and both configurations were read. When the card is missing and something is left, such as after a rollback, a person decides: put it on again, or take it off, which clears up. Nobody asked for that, so the job changes nothing at the guest.
- **The number is free.** `/cluster/nextid?vmid=` says so, the cluster is quorate, all nodes are online, and it was the same ten minutes before (`missing_since`). When somebody has the number in between, or nobody can say, the ten minutes start anew. Proxmox VE 9 has the datacenter option `next-id`, which can keep new guests to a range and give no number twice. A number that is refused for that reason (“was used before”, “below the lower boundary”, “not below the upper boundary”) has no guest either: Proxmox looks for one first, and answers “already in use”. `marked.Ask` reads these answers, for walls, balancers and new machines too.
- **The number belongs to another guest now.** A number exists once in a cluster, whatever the kind. So a container with the number of a machine is another guest, and one of the same kind is when its identity was read, is not empty, and `known.Same` says that it differs. Both configurations were read, and neither has a card with our MAC or on the network of the pool, and nobody works on the new guest.

Who has the number then is not held back by the old row: its tenant hears nothing of the address, and putting one on this guest first clears the old row up in the same way as the job. While that is not proven, it is refused without a word about the other guest, and the provider gets an alert. A plan changes nothing and does not say so yet.

A guest with our MAC is never another guest: a container changes its identity when its private card is replaced. An empty identity, a list without the guest, a 403, a 595, a lock, or an answer about the number that nobody knows prove nothing. Then the address stays where it is, and the page says why. The deletion of a guest frees nothing by itself. It only lets the job look sooner, half a minute later, so that the ten minutes begin.

**Settling** is for the provider, where nobody can prove anything, such as after a node was lost for good. It types the address. The server looks once more, and refuses while the guest surely has the card. The audit log keeps what the cluster said. Should the guest come back after all, its card can send nothing (`walls.Abandon`), and once that is out of it, the job clears up the wall. The provider can also settle an address of a balancer. The balancer keeps it, and its next machines get it when it is renewed.

The job reads the cards that are attached too. It writes only when something is not as it is stored, and then looks a second time, so that nobody gets `PUBLIC_IP_BUSY` because of a round with nothing to do. For the wall it goes by what the job of the walls saw last, and asks no cluster.

**Alerts**, with the source `public-addresses`. Nothing is put right by itself. On the page of the address, and for the provider on that of the pool, stands what a person can do:

| Alert | Who hears it |
|---|---|
| the card is missing, such as after a rollback | the tenant |
| our last rule or an opening is not at the guest any more | the tenant |
| nothing holds the card to its address: its wall is gone or was changed by hand, or the firewall of the card is off | the tenant |
| the guest left the vDC | the provider |
| another guest may have the number, or a guest has lost all that it was known by, and nobody can prove whose it is | the provider |
| one of the first three at a machine of a balancer | the provider |
| a public card without a row, at a guest of a vDC or one that came from here | the provider. The hourly look finds it, and the pool shows it in `strays` |
| a guest or a node uses an address that somebody has | the provider. The hourly look finds it too |
| a copy or a restored guest still has the public card of another one, has no way out any more, or was not started | the tenant of its vDC, or else the provider. It ends when that is right, when the guest is gone, or after 30 days (`public_ip_notes`) |

## When something goes wrong

- Every step looks first, changes one thing, and reads again, with the loop that `docs/guest-walls.md` moves to `backend/firewall`. So attaching again goes on where it stopped. After a failed write the server asks `proxmox.MaybeDone`. If it may have been done, it reads and does not send again. If it was not done, the address waits for a person, because Proxmox may still do it. If it surely was not, what was prepared goes, the address is `held`, `problems` says at which guest and why, and so does a row in the audit log. When the card is there already, it stays, and a person decides.
- A guest can say no and still have the change waiting for its next start, as Proxmox does when it cannot unplug a card. So after a refusal the server looks at both configurations before it believes it.
- When the server stops, the job looks at every card on which nobody works any more. All there: `attached`. Nothing there: `held`. Something in between: the page shows it, and a person goes on or takes it off. Whoever works on a card shows a sign of life in the row. It counts for two minutes, and until then a request gets `PUBLIC_IP_BUSY`. A private gateway comes back only when its line is still the one we wrote. Otherwise it is named.
- Errors for a tenant name no node, and nothing is said about a guest that left the vDC but that it did.

## For balancers

`backend/balancers` calls Go functions, because its machines belong to no person. They check no permission: the calling route has done that. Each writes its audit row in the same transaction as its rows, with `audit.RecordTx`. That finds the log of the server in the context, where requests and background work have it. The row is in the log of the tenant, also without a request behind it. It names the owner and never the machine.

```go
type Owner struct{ Kind, ID string }             // {"balancer", id}
type Address struct{ ID, VDC, Pool string; IP netip.Addr }
type Opening struct{ Proto, Ports, From, Note string } // as in the routes
type Card struct{ Name, MAC string; Address netip.Prefix; Gateway netip.Addr; DNS []netip.Addr }
type Wish struct{ VDC, ID, Pool, IP, By string } // ID is one the tenant holds already
type Machine struct{ Connection, Kind string; VMID int; Identity string }
type Plug struct{ Way string; Open []Opening; Shared bool }
func Take(ctx context.Context, tx pgx.Tx, w Wish, by Owner) (Address, error)
func Attach(ctx context.Context, k *api.Kit, id string, by Owner, to Machine, p Plug) (card Card, err error)
func Detach(ctx context.Context, k *api.Kit, id string, by Owner, from Machine) error
func Release(ctx context.Context, tx pgx.Tx, id string, by Owner) error
func Needed(ctx context.Context, db authz.Querier, id string, by Owner) error // IN_USE, as Release would say
func SiteOf(ctx context.Context, db authz.Querier, id string) (Site, error) // the address, its network and gateway, and the nodes without it
func Named(kind, sql string) // from an init: the query for the name of an owner, for the tenant's list
```

- `Take` of an address that this owner has already gives it once more. With `ID` it must be `held`, without a card. After `Release` the address is over for its owner too: `Take` and `Attach` answer `PUBLIC_IP_RESTS`, also when `Release` came while `Attach` was looking at the machine. As a last guard, nobody gets an address that still has a row in `public_ip_cards`. `Way` is `public` when it is empty, and does not matter with `Shared`.
- `Attach` does all steps from above and returns when they are done. Only the check differs, because balancers are in a pool of the provider. It does not ask whether the machine is in the vDC. It asks that the machine carries the identity its owner stored, as `marked.Identity` gives it, and is on the connection of the pool, and that the address belongs to this owner. Nobody is asked what may wake up, so it refuses when something would. Called again, it goes on, or changes only the openings. When the machine surely could not get the card, nothing of it is left. `Card` has its name and MAC, the address with its prefix, the gateway and the DNS servers.
- **`Shared`** is for a pair where the address wanders. The card gets no address in Proxmox, and the filter of both machines allows it. Two machines of one owner at most, each with its own MAC. Their software sees to it that only one uses the address, and that answers leave by this card.
- A second machine with `Shared` gets the address also when the last good look is older than a day. Its owner has had the address the whole time, and a node that is off keeps everybody from looking: just then a balancer has to go to another node.
- `Needed` refuses while something else relies on an address that `Release` would give back, so that an owner can ask before its machines go.
- `Detach` also takes a machine that is gone, if that is proven as above. `ErrNotYet` says that it is not proven yet, or that the machine must be off first: call it again later, after ten minutes for one that is gone. For a machine without a card of this address it does nothing. `Release` is refused while a machine has a card, and does nothing the second time. An address that the tenant had before is `held` again, and one that `Take` chose rests.
- The tenant's list shows such an address with the name of the balancer, and without the machine. It counts for the limit, and cannot be moved or given back there, and neither can its openings be changed. Those that the tenant had set wait until the address is its own again. The job never frees the card of an owner or goes on with one, and only makes the alerts. That about a guest that left the vDC is not made for such a card, and `held.Stray`, which finds public cards without a row, does not count it. Its openings are not compared, because only the owner knows them.
- `Attach` waits for the nodes to take over the firewall, `Taking`, and for lost answers, `Settling`. Tests make both shorter, also those of who uses this package.

## Routes

| Method and path | Request | Answer |
|---|---|---|
| GET, POST `/api/v1/admin/public-ip-pools` | name, connectionId, network, vlan, cidr, gateway, first, last, reserved, dns, restHours | the pools with `used`, `free`, `missingOn`, `problem`, `lookedAt`, `paused` and `updatedAt` |
| GET, PUT, DELETE `…/{id}` | the same, and a PUT also `updatedAt` as it was read | the pool with its grants, and with `found` and `strays` of the last look |
| PUT, DELETE `…/{id}/grants/{vdcId}` | `{"most": 4}` | the grant |
| GET `…/{id}/addresses?ip=&at=` | | who has the addresses of the pool now. With `at` (RFC 3339) who had them at that time. With `ip` alone every holder there was, the last one first, also from before this pool. At most 1000, and `more` says that there are others. `cards` has the guests that have a card for the address, as they were seen last, with `state` and `problems`. Only the provider gets to know the machines of a balancer |
| POST `…/{id}/look`, POST `…/{id}/addresses/{ipId}/settle` | the second one: `{"address": "203.0.113.10"}`, typed once more | what was found, and the address |
| GET, POST `/api/v1/vdcs/{id}/public-ips` | `{"pool": "…", "address": "", "note": ""}` | `{"pools": [{"id", "name", "free", "most", "used"}], "addresses": […], "notes": [{"type", "vmid", "name", "about", "message"}]}`, or the new one |
| GET, PUT, DELETE `…/{ipId}` | `{"note": "", "open": [{"proto", "ports", "from", "note"}]}`. A part that is missing stays as it is | the address |
| GET `…/{ipId}/plan?type=&vmid=&way=` | | `{"address", "guest", "effects": ["RESTART", …], "wakes": […], "seen": "…"}`. It changes nothing: `walls.Look` says what `walls.Allow` would do |
| POST `…/{ipId}/attach` | `{"type": "qemu", "vmid": 101, "way": "public", "open": […], "seen": "…"}` | 202 and the address |
| POST `…/{ipId}/detach` | | 202 and the address |

An address is `{"id", "address", "pool", "poolName", "note", "state", "guest": "web-01", "on": {"type", "node", "vmid", "card"}, "holder", "way", "open", "alsoOpen", "effects", "byHand", "problems", "takenAt", "restsUntil"}` under `data`. `guest`, `on`, `holder`, `way` and `byHand` can be null. `byHand` is `{"address", "prefix", "gateway", "dns", "mac", "lines"}`, for a machine without cloud-init and for a way out of its own. `RESTART` and `NEW_HOST_KEYS` leave `effects` once the machine was started after the card came. A list asks the cluster once for all guests, and a single address also reads the rules of its guest for `alsoOpen`. When the cluster does not answer, both show what was seen last and say so in `problems`. One that rests is in the list too, with the end of its rest, so that the tenant can take it back. `used` is what counts for the limit. `seen` covers the digest of `walls.Look` and the effects. Without it, or when something has changed since, an attachment answers 409 `LOOK_FIRST` with the plan, as walls do. The POSTs that make a pool or take an address know the key of `docs/safe-retries.md`.

`notes` is what the tenant should know about copies and restored guests (`public_ip_notes`), for who may see the addresses of this vDC. `about` is `card`, `way` or `start`. The same texts are alerts, but those need a right on the whole tenant and come a minute later. A value that is wrong is a 400 with the `field`, such as `open.0.ports` for the first opening. A restore whose backup cannot be read is a 503 `BACKUP_UNREADABLE`, and nothing was done. Whether the provider has opened public addresses for a vDC, or some are left there, stands in `offers` of `GET vdcs` as `public-ips`, so that the portal knows it without a request more.

A refusal has a `code` beside its text. Those of the tenant's routes say nothing about others, and not why an address is not to be had:

| Code | When |
|---|---|
| `PUBLIC_IP_LIMIT` | the vDC has all it may have. `until` says when a rest makes room, if one does |
| `PUBLIC_IP_NONE_LEFT` | the pool has none for this vDC |
| `PUBLIC_IP_NOT_FREE` | the address that was named is taken, rests, is reserved, found elsewhere or not in the pool |
| `PUBLIC_IP_PAUSED` (503) | the last good look is older than a day |
| `PUBLIC_IP_ON_GUEST`, `PUBLIC_IP_OWNED`, `IN_USE` | it cannot be given back or put on another guest: a guest has it, something of ours such as a balancer has it, or something relies on it |
| `PUBLIC_IP_RESTS` | it was given back, and has to be taken again first |
| `PUBLIC_IP_BUSY` | other work on it goes on right now, or began while the request was checked |
| `PUBLIC_IP_GUEST`, `PUBLIC_IP_NODE`, `PUBLIC_IP_ELSEWHERE`, `CLUSTER_FIREWALL_OFF`, `LIST_IN_THE_WAY` | the guest cannot have an address now, or has one already, its node lacks the network, somebody else uses the address, nothing would protect the guest, or somebody made an address list for it by hand |
| `LOOK_FIRST` | the caller has not seen what else happens, or it is different now. `data` is the plan |
| `PUBLIC_IP_GUEST_LEFT` | the guest is not in the vDC any more, so only the provider can take the address off or change what comes in |
| `PUBLIC_IP_RULES` (502) | the openings are stored, and the firewall of the guest does not have them all |
| `CHANGED` | somebody else changed the pool since it was read. Otherwise an address that was reserved meanwhile would go to a tenant |
| `PUBLIC_IP_NETWORK`, `PUBLIC_IP_OVERLAP`, `PUBLIC_IP_UNREAD` (503) | a pool cannot be there: its network, its range, or a cluster that does not say enough |

## The pages of the portal

`backend/portal/publicips.go` has the area `/portal/public-ips`, and `publicips_steps.go` what people do there. It is in the menu when `offers` of the vDC has `public-ips`.

- **One step at a time.** An address is taken, put on a machine and opened on pages of their own. So nobody opens anything by putting an address somewhere, and nothing is open when it arrives unless somebody has opened it before. After taking one from the page of a machine, the question about that machine comes next.
- **The question before.** The page asks `plan` and says each code of `effects` in a sentence, what wakes up in the firewall, and who reaches what: “The whole internet reaches TCP 443 of web-01.” What is open is a part of that. When it has changed since, or `seen` is another one, the question comes again as it is now.
- **What is open** has a line for each opening. An empty source is the whole internet, and the page says so. Opening a port for signing in or for a database to everybody, or a hundred ports and more, is a question first. The list of these ports is `delicate` in `publicips.go`. ProxCenter only asks: a jump host is a good reason.
- **Nothing is promised that nobody knows.** “Everything else is refused” and “Nobody reaches web-01” stand there only while no rule of others lets in more, the rule that refuses the rest is there, and the cluster answers. After a change of what is open the page goes by the answer of the route.
- **Taking an address off** says when the machine can lose its way out: somebody took the gateway off its private card inside it, or had it leave by the public card. Nobody but them can set that back, so it stands in the question and in the line after it.
- **The reverse name** comes from the DNS server. The page waits two seconds for it, and does not ask for it while it only keeps itself fresh.
- **What somebody still has to do** stands on the page of the address: restart the machine from here, type in what `byHand` says, or paste the lines for a way out of its own. It never says that an address works, because nobody can see that from here.
- **Giving back** asks for the address typed once more, and says that DNS records would lead to its next holder. Those that follow the address, and its reverse name, are taken out as soon as the DNS server takes it, but not those that somebody changed by hand (`docs/tenant-dns.md`). An address that rests stands in the list with a button to take it back.
- **A machine** has a part with its address and what is open. Its public card has no buttons among the networks. Before it is deleted, copied, replaced or goes back to a snapshot, the question says what becomes of the address. The first page of the portal has a part only while something is wrong.
- **What Proxmox said** about a step that failed is not on a page, because it can name hosts. There is a number instead, under which the log has it. The words of Proxmox that the portal knows are told as everywhere.
- **An address of a load balancer** names it, and nothing can be changed there but the note.

## The page of the app

The provider's page “Public addresses” calls the routes above and nothing else. Whoever has `admin.settings.view` without `admin.settings.vdcs` sees all of it, and its buttons for changes are off.

- **The pools**, each with its network, its range, what is taken and free, and why nobody can take an address, or soon will not. The form of a pool stays open until the server takes it, because a network can be refused for many reasons. It makes a pool with the key of `docs/safe-retries.md`. When somebody else changed the pool while the form was open, nothing is saved. While nobody can take an address, the list shows a dash for what is free.
- **Who has which**, and since when. “Settle” asks for the address typed. It shows where the address was seen last and what does not fit, and says what settling is for. For an address of a balancer it names each machine, and says that the balancer keeps the address and has to be renewed. It is off for an address that is on no guest.
- **Who had one:** everybody who had an address, only who had it at one moment, or who had those of the pool then.
- **Who may take some**, with the limit of each vDC. Only vDCs on the cluster of the pool can be chosen.
- **Used without ProxCenter:** the addresses that the last good look found in use without having been taken, and the strays. Nothing can be changed there. Without a good look, it says that nobody knows yet, and shows nothing that an older one found.

Elsewhere the app says that a guest with an address cannot move to another vDC, that a copy gets no address, also one that site recovery makes, and after the deletion of a guest the `notice` of the server. The other refusals with `PUBLIC_ADDRESS` show in the words of the server, which name the card or the address. The app has no dialog that restores a guest.

## Who

- Two permissions in the category `sdn`: `publicip.view` and `publicip.manage`. Tenant Admin has both, Tenant Operator and Tenant Viewer the first. Attaching and detaching also need `vm.config.nic` on the guest, which `vm.config` includes. They do not need `vm.walls`.
- They are checked with `func May(c *api.Call, permission, id string) (Place, error)` in `backend/vdc`, as those of balancers, DNS zones and databases are. It does what `may` in `backend/vdcnet` does, but asks with `authz.Resource{Kind: authz.KindConnection, ID: connection, Pool: pool}`. So a role for this vDC alone counts, which invitations and single sign-on store as a right on its pool. A vDC that does not exist is a 404, also for the provider. The recorded routes of `vdcnet` keep `may`.
- **A vDC that the provider switched off** is a 404 for everybody of its tenant, for looking too, with a session and with a token. This holds for every feature that asks `May`. Nothing stops by itself: what the vDC has goes on, counts and costs. Only the provider can change it or take it away until the vDC is on again, and `Place.Off` tells it.
- An address and a pool are looked up together with the vDC of the path. One of another vDC gets the answer of one that does not exist. `plan` needs the same as attaching: `publicip.manage`, `vm.config.nic` on the guest, and the guest in the pool of this vDC. Any other number gets the answer of a guest that does not exist, before anything about it is read. Its `wakes` would show firewall rules of somebody else.
- The provider can do the same for any vDC. Pools need `admin.settings.view` to look and `admin.settings.vdcs` to change, as vDCs do. A new look at the cluster counts as a change.
- A tenant needs no right on the firewall for this. The openings are its rules. Who has `vm.firewall` (`docs/portal.md`) can write other rules of the guest, but never touch ours or write our mark.
- API tokens: own entries as in `docs/mcp.md`, with the scopes `publicips:read` and `publicips:write`. Attaching and detaching by token also need `vms:write`. Their entries have `otherPermissions: ["vm.config.nic"]`, so the maker of the token is checked for that on each call too. AI agents have `list_public_ips`, `reserve_public_ip`, `assign_public_ip`, `take_off_public_ip` and `release_public_ip`. The last three ask first. `assign_public_ip` looks with `plan`, so its question names what else happens, and it sends the `seen` of that answer. It also changes the ports of an address that is on the guest already.

Every change of an address is in the audit log of its tenant. When the provider makes it, the row says who it was, but has no IP address and no browser, and the log of the provider has a row of its own (`Log.RecordFor` in `backend/audit`). What the cluster said when an address was settled is only in the log of the provider.

When the cluster does not answer, or answers with an error, a tenant gets 503 `CLUSTER_AWAY` and nothing of its words (`Call.Quiet` in `backend/api`), because they can name a node. The provider reads them as they are.

## What is stored

`20261226060000_public_ips.sql`, all times in UTC. All of it goes into the backup of the configuration, `public_ips` only where `busy`. After an import of an old backup the look is old, so nothing is given out before a new one. That one also finds the addresses of balancers that the file does not know. An address that a tenant took after the file was made stays beside those of the file, with its card and with what walls let through, unless its vDC, its pool or the address itself is somebody else's in the file. So a guest keeps sending, and the tenant can still take it off. The rows of an address of a balancer go, because without its balancer nobody could give it back, and its machine is left as it is (`TestImportFromBefore`).

| Table | Holds |
|---|---|
| `public_ip_pools`, `public_ip_grants` | the pool with its last look and problem, and pool, vDC, limit |
| `public_ips` | one row for each time an address was taken: pool, vDC, tenant and their names, owner, MAC, openings, why the last card never came or what it left, taken and given back when and by whom, end of the rest, and `busy`. Unique on the address where `busy`. Rows that are over stay as history, as long as the usage history |
| `public_ip_cards` | address, connection, number, kind, identity, card, MAC, state, way, what was taken from the guest, last seen, missing since, holder and beat, and besides that the node where the guest was last, what its tenant still has to know, what else is open, what does not fit (`alerts`), and since when the card is there. `way` is also `shared`. Unique on the address unless it has an owner |
| `public_ip_notes` | what people should know about a copy or a restored guest, with its tenant. It is not in the backup of the configuration |

**Costs.** A meter as in `docs/tenant-costs.md`: `public-ip`, `Address-Hours`, `Networking`. `Count` returns every address that is taken and not given back, on a guest or not, also while the vDC is switched off. Resting ones are free. Addresses of balancers count for the vDC too.

## The comparison with Node

Without a pool no recorded route sends anything new to Proxmox, and no answer or row changes. So the scenarios `guest-*`, `deployments`, `vdc-move*`, `vdc-network*`, `remote-migrate*`, `firewall-*`, `admin-vdc-*` and `connections-*` stay as they are, without a new `Step.Intended`. The groundwork already explains the permissions, with `ourPermissions` of `docs/tenant-costs.md`, and the scopes in `api-tokens`, see `docs/mcp.md`. The reason `cbOurs` in `admin-config-backup` names the new tables.

## Not proven

Read in the source of Proxmox, and still to be seen on a real cluster: that the zones and VNets it lists with `running=1` are those the nodes have, that a card can be plugged with its cable out and then in, also in a container, that the nodes have taken over the firewall after 15 seconds, that a change which is refused because the card cannot be unplugged waits for the next start, that a container takes the new way out while it runs, what cloud-init does with the second card in common images, that a restore and a clone bring the rules as described, and how fast routers find an address on another guest. `docs/final-test.md` gets a line for each.

## Left out on purpose

- IPv6, moving an address between vDCs, and a second public address on one guest. Address translation on a gateway, which would leave guests as they are, needs a router we do not have.
- An address for the copies that `docs/replication.md` and `docs/site-recovery.md` make on another cluster. They get the networks of the plan there, and the public card stays behind, see “No other way in”.
- Changing routes inside a running machine, because nothing signs in to it. Changes made in Proxmox itself cannot be stopped, only found.

## Build order

**State:** all steps are built, with the meter, what tokens and AI agents can do, the page of the app and the pages of the portal, against the stand-in only. DNS records that follow an address, and reverse names, are built too, see `docs/tenant-dns.md`. Nothing has met a real cluster.

First comes the groundwork of `docs/self-service.md`: the permissions with their roles, the scopes, the second lists of `backend/apitoken`, `ourPermissions`, `backend/once`, `vdc.May` and `vdc.Uses`. This feature finds them there and only adds its entries. Two tests in `backend/vdc` belong to the groundwork. `TestMay`: a right on the tenant, the connection, the pool of the vDC, the pool of another one, and one guest, another tenant, the provider, a vDC that does not exist, and a token for another connection. `TestUses`: nothing, a name for each `of`, and a lookup that fails. Then come the walls of `docs/guest-walls.md` with their stand-in, and the meters of `docs/tenant-costs.md`. The tests are in `backend/publicips` on `apitest` and `harness/lab`, unless a package is named.

1. **Stand-in.** `TestPublicStage` in `harness/lab`: new MACs in a clone, rules in a backup, the configuration a guest runs with, snapshots, resource pools, VNets, no quorum.
2. **Pools.** `TestPoolRefusals`: each line of “Pools”. `TestTwoChangeAPool`: who saves last has to have seen what the other one did. Then `TestVLANPoolOverPublicVLAN` in `backend/vdcnet` and `backend/vdcadmin`, `TestSharedBridgeOfPool` in `backend/vdcadmin`, `TestUsedByPools` in `backend/connections`, and `TestRoundTrip` in `backend/configbackup`.
3. **The look, taking and giving back.** `TestLookFindsForeign`, also with a guest and a set that cannot be read, and with a balancer machine that has no row. `TestTakeOne`: 50 at once for the last address, two servers, a full limit, a rest, and a vDC with a limit of 1 that takes and gives back 300 times and never has more than one address busy. `TestWhoTakes`: each tenant role, a right only on the pool of the vDC, another tenant, an address of another vDC, the provider. Then `TestWhoHadIt`, and `TestVDCWithAddresses` in `backend/vdcadmin`: refused before anything changes in Proxmox.
4. **Checks for other packages**, in the small package `backend/publicips/held`, which imports none of them. `TestStray`.
5. **Attach.** `TestAttachMachine`, `TestAttachContainer` with the order of the writes and the identity after them, both with a guest that has no identity, and `TestClosedFirst`: after every single write nothing comes in by the card, and nothing leaves with another address.
6. **The way out and openings.** `TestPlan`: each code, a caller without `vm.config.nic`, and a guest of another tenant, one outside the vDC and one that does not exist, which all get the same answer. `TestGatewayComesBack`. `TestOpen`: from outside, from elsewhere, beside an old rule, and beside a zone.
7. **Trouble.** `TestLostAnswer` at each write, `TestStoppedServer` after each step, and `TestDetachWaits` for a machine that cannot unplug. Then `TestOwner`, with a balancer machine outside the pool of the vDC, `TestOwnerAfterRelease`, and `TestShared`: balancers can start after this step.
8. **No other way in.** One test for each line of that table, in its own package, for a tenant and the provider: `TestConfigKeepsPublicCard` with `smbios1`, `TestCloneLosesAddress`, where `ha` stays out when the card could not be taken out, `TestCloneWhilePutOn`, `TestRestoreLosesAddress` with a guest that had `way=public`, `TestRestoreKeepsAddress`, `TestRollbackWithAddress`, and in `backend/publicips` `TestRollbackKeepsAddress`, `TestRollbackIsLookedAt` and `TestCardsSwitchedWhileTakenOff`, with a detachment between the check and the task, `TestMoveWithAddress`, `TestPoolCardIsNotOpen` in `backend/walls`, and so on. Then the harness, unchanged.
9. **Proof.** `TestSettle` and `TestSettleOfBalancer`. `TestJobFreesOnlyWhatIsProven`: every line of that section, a new guest with the old number, a container whose `net0` was deleted and added again, and a machine that lost its `smbios1`. `TestNumberOfAnotherGuest` and `TestNumberThatIsNotSettled`: the same as the tenant of the new guest sees it.
10. **Meter, tokens, app and portal.** `TestCount`, the entries for tokens, where `TestOwnEntries` in `backend/apitoken` also tries a maker who lost `vm.config`, the entries in `TestOnceRoutes`, and the rows in `backend/mcp`. `TestPublicPools` and `TestDeletionTellsOfAddress` in `desktop/client`, `TestPublicAddressesPage`, `TestPublicAddressesLook`, `TestPublicPoolOpenTwice`, `TestPublicPoolUnknown`, `TestPublicAddressOfBalancer` and `TestPublicAddressStaysBehind` in `desktop/app`, and the page of `backend/portal` for tenants. Then `docs/routes.md`, `docs/security-fixes.md`, `docs/final-test.md` and `CLAUDE.md`.
