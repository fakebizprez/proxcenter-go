# Guest walls

Two protections of one guest, both with the firewall of Proxmox VE 9. Nothing is installed on nodes. This is our own design. ProxCloud solved some of it before, and its notes about mistakes were read, but no code is copied.

- **Only its own addresses.** A network card can send only from the addresses that belong to it. So a guest cannot pass for another one, or for the gateway.
- **Block outbound traffic.** A switch. The guest answers who calls it, but opens no connection itself, except to name servers and to what a person allows.

Both are in the package `backend/walls`. Zones (`docs/zones.md`) filter what comes in and stay as they are.

## What a person sees

A guest has a page “Walls”, in the portal and in the app. It lists each card with the addresses it may use and where each comes from, the switch for outbound traffic, and what is wrong, if anything. A virtual datacenter (vDC) has a list of its guests: held, wide, not held, waiting, paused, or changed by hand. A guest that is not held has a button. It first shows every change and what else takes effect.

## Which addresses a card may use

ProxCenter manages the addresses of a network when its subnet has `ipam_enabled`, as in `ipam.ByBridge`. Walls look the subnet up with a query of their own that ignores `vdcs.enabled`, because the guests of a disabled vDC still run. The first line that fits counts:

| Card | It may use |
|---|---|
| Any network, and a feature gave the card an address (a public address, a balancer) | exactly what it was given, also when this protection is off for the guest or the vDC. Nothing at all once that is taken back, until the card is gone |
| Managed network, address known | that address: the one given out, or else the one in its configuration, if it is in the network and nobody else has it |
| Managed network, address not known, such as `ip=dhcp` | the whole network without its gateway and without every address that another guest or a balancer has, also an extra one, and `0.0.0.0` to ask for a lease. The page says “wide” and not “held” |
| Other network, or a managed one while the protection is off | everything, as before. On the network of a public pool nothing, see `docs/public-addresses.md` |

- **Given out** is an address whose row in `vdc_ipam_allocations` has the cluster, the number and the hardware address of the card. The hardware address alone proves nothing, because a tenant can choose it, also that of a balancer.
- An address in the configuration does not count when it is the gateway, the first or the last one of the network, outside of it, or of somebody else. The page then says so, and why.
- The last line is needed: the filter is an option of the whole guest, and a card without a list of its own then loses all IPv4.
- **A wide list follows** when an address is given out. The address is taken out of all wide lists of the network before its new holder gets it. If that fails, it is not given out. The answer is then 503 `ADDRESS_NOT_FREE` and names no guest. A guest on a node that is off sends nothing, so its list may follow later. Until an address is really out of a list in Proxmox, the row says that it may still be in there. So a second try does not give it out either.
  - Only this one address goes, and the job does the rest. Before the job gives a card an address that somebody stored, it takes it from the others too, because the server may have stopped in between.
  - Nothing is written to a guest that has no list of ours any more, because another guest has its number, or somebody took its wall away or made a list by hand. It is like any guest without a wall: it may use the address too, and holds up nobody.
  - Only one address of a network is given out at a time, and up to eight guests lose it at once. Other networks do not wait. When one of these guests is just being changed, the request waits up to 20 seconds and then answers 503.
  - Measured with the stand-in, with 50 such guests in a /20 and 10 ms for each call: the first address in the middle of a free range takes 41 calls for each guest and 5 seconds, because the range has to be split. The one after it takes 8 calls for each and 1 second. A round of the job with nothing to do takes 10 calls for each guest, four guests at a time.
- **Extra addresses** for something shared, such as a virtual IP of two guests. Only inside the managed network of the card, and not the gateway or an address that another guest or a balancer has. Two guests share one only when a person allowed it to both, and that person must hold `vm.walls` on each guest that has it. Otherwise the right on one guest would be enough to pass for a shared address. Who sends the list of a guest again may leave in it what the guest has already. One that later goes to somebody else counts no more, and the page says so. At most 32 for a card. Nobody else gets them any more: `ipam.Pool.used`, and `nextFree` in `backend/vdcnet/addresses.go`, which suggests a free address, read them too. `extra` in a request is the whole list for the guest. One that is missing in it stops at once, also while the guest runs, and not only after its next start: a person takes it away on purpose, and looks first when the guest says that it uses it. Extra addresses need the first protection, and go with it.
- **IPv6.** Managed networks have IPv4 only. A card there also gets the link-local address made from its MAC, a fixed `ip6=` from its configuration, and extra addresses. Both must be single addresses that nobody else needs, and no link-local ones, because such a one may be that of a router. Other IPv6 stops, also the random link-local addresses that some systems choose.
- **An address in a configuration belongs to the first guest that is held with it.** It is stored with the reason `container`, because containers have no row in IPAM today. A machine that was made in Proxmox has none either, and gets one of these too. So neither IPAM nor walls give it to somebody else.
- **Containers.** Proxmox may always add the address in their configuration by itself, so a list cannot take it away. Creating or changing a container with the gateway or the address of another guest is therefore refused with 409, where walls go on by themselves.

## When it goes on by itself

For each new guest with a card on a managed network of a vDC: created, cloned, deployed, restored, or put on such a network later, by the tenant or by the provider. The provider can switch this off for a vDC. That changes nothing for guests that have a wall.

| Made by | The wall comes |
|---|---|
| Deployment | before the first start. If it fails, the machine is not started and the deployment says why |
| Creation | when the task has ended |
| Clone | after the copy has its own addresses, as the step `walls` in `provisioning` |
| A change that brings a guest to its first such network, or a move | right after it |
| Restore | after the addresses are stored, also for containers. Where the server does the start itself, for a guest that had a wall before and in `docs/public-addresses.md`, that comes last, and not at all when the wall failed |

The steps of a clone have a fixed order: the public card out of the copy (`docs/public-addresses.md`), `ipam`, `walls`, `qos`, `ha`. `ha` starts the guest. So it is left out with an error when the public card or the wall failed.

- A new guest that starts in the same request (`start=1`), or at once by hand, runs a few seconds without it. One that comes from a backup with `live` runs without it until the restore has ended, because Proxmox locks its configuration so long.
- A clone and a backup bring the firewall of the source with them, with its addresses. So a copy of a held guest is always looked at, also where walls are switched off. It loses the addresses of the source, and its extra ones. Blocked outbound traffic stays blocked. When the source had lists only because of a public card, the copy loses all of them once that card is out, and what was switched on for them.
- Nobody knows what firewall a backup brings before it is restored. So each restored guest is looked at as soon as any guest here has a wall, or walls are on for a network of the cluster. Before that nothing is asked.
- A copy of a guest whose cards are not all filtered gets its own lists, because they count at once. The firewall of the other card is left to a person.
- Machines of Kubernetes clusters that ProxCenter builds get no wall by themselves. Their pods and services answer from addresses that nobody gave out. Neither do machines that a migration brings from another platform, which nobody has looked at yet. Both are listed like guests that exist already.
- **Nothing wakes up by itself.** If the firewall of the new guest is off, but has rules that are switched on, a policy, or `dhcp` or `ndp` set to 0, the wall does not go on. The guest is in the list with the reason. So a tenant who may change the firewall can keep a guest of its own out of the wall with such a rule, and the provider sees it in that list.
- **A restore over a guest with a wall** takes nothing of it away, whatever firewall the backup brings. Its lists and rules come back, and what wakes nothing goes on again. If something would wake up, both switches stay as they are, the row waits with the reason, and a person puts the wall up. Such a guest does not run without its wall: Proxmox gets the request without `start`, the server starts it when the wall is there, and not at all when that failed. `live` is refused with 409. The row is marked before Proxmox is asked (`expects`), so that the job does the rest after a warning, a lost answer or a stop of the server. Then nobody starts the guest.
- **Guests that exist already** are only listed. A person puts the wall up.
- **A guest that comes later is a new one.** A change made here may put a card on a network whose vDC holds new guests, and the guest had none on such a network before. A move to another vDC may do the same. Such a guest is held like a new one, by the tenant or by the provider. Otherwise a tenant would only have to make it in two steps. The row is written before the configuration, so the job finishes it after a stop or a lost answer, and forgets it after 15 minutes when the card never came. The wall comes right after the change. If something would wake up, the guest is only listed. One whose outbound traffic was blocked stays blocked. A guest that has another card on such a network already is one that exists. When the provider took a wall away and the guest then leaves its networks and comes back, it is held again.

## Switching the firewall on must not cut off or open a guest

The filter works only with the firewall on in the cluster, in the options of the guest and on the card. With it, the policy for what comes in counts, and without a setting that refuses everything.

- The firewall of the guest was **off**: one change sets `enable=1`, `ipfilter=1` and `policy_in=ACCEPT`. What comes in stays open, as it was.
- It was **on**: only `ipfilter=1` is written. No policy is touched.
- `macfilter` is on unless somebody set it to 0. Then it is set to 1.
- A card without `firewall=1` gets it, but only one that is held. One that may send everything needs no filter, and stays as it is. If the guest refuses what comes in or has rules, they now count for that card too. The list of changes says so, and it is never done by itself.
- What was switched on, and the value before, is written into the database first.

Later somebody may switch the firewall of that guest on, and expect that the rest is refused. So `PUT /api/v1/firewall/vms/…` with `enable=1` and no policy takes our `policy_in=ACCEPT` away again, or puts back the policy that slept before. A draft that is published does the same. From then on the firewall and the policy are theirs: they stay as they are when the wall goes. So does a policy that somebody sets.

## Kept right

- **A change of a card or an address** through ProxCenter: first the new addresses are added, then the configuration is written, then the old ones go. The new identity of the guest is stored together with the new lists. If the adding fails, the configuration is not changed.
- Two things are added only after the card has left its network: “everything” for a network that is not managed, and an address that belongs to somebody else in the network the card is still on. Otherwise a change that Proxmox refuses would open the guest for a moment.
- The firewall of a card stays as it is with such a change, also for the provider, and a new card starts with it. Otherwise a new line for the card would shed the wall.
- An old address stays until the guest is off or was started after the change, because a running guest still uses it. It goes at once when another guest gets it.
- **A move** to another vDC or cluster takes the wall along. Its lists are worked out anew there, and extra addresses stay only when their network is there too. When the source is kept, both have a wall.
- **A deletion** notes the time in the row, and the job removes it once the number is free. If the deletion fails, the wall stays. Its addresses are free from the request on.
- **A job** (lease `walls`, every five minutes) does the same for what changed elsewhere: in Proxmox, by a rollback, or in the settings of a network. It adds and takes away only entries, lists and rules with our mark, and only for guests with a wall. Options and cards that somebody switched off by hand stay so. The list shows it, and a person puts it right.
- **The job widens nothing** because a network is no longer found. A card that has a list keeps it while its vDC is disabled or its subnet is not managed for the moment, and the page says so.
- **A number taken over.** A machine whose identity (`marked.Identity`) is another one than stored is another guest. Its old row goes, and it counts as a guest that exists already. An empty identity proves nothing. For a container a different one alone proves nothing either, because it is only the MACs of its cards. There the row goes only when ProxCenter deleted the guest, or when the number was seen free in between: `/cluster/nextid?vmid=` says so, because a list without a guest proves nothing. That also counts for a number that the cluster gives to no guest any more (`public-addresses.md`). A row whose number is free goes when the job sees that a second time. Otherwise the wall stays and is brought up to date, and the page says that the cards changed elsewhere. If nothing with our mark is left at the guest, the job only shows it.
- **Nobody sheds a wall that way.** `PUT config` refuses to delete or revert `smbios1` of a guest with a wall (409), because that is the identity of a machine.
- **Lists that nobody knows.** A guest may have the lists of a wall without a row here: a copy that replication or a recovery made, or one from after the last backup of the database. Its page says `changed` and why, and shows whether its outbound traffic is blocked. Nobody follows it, also not when its address changes. A person switches the wall on to take the lists over, or off to take them away. The list of the vDC does not show this, because it does not ask Proxmox about each guest.
- **After an import of the configuration** all rows of `guest_walls` get the state `paused`, with the statement in `backend/atrest`. The addresses in the file may be old, and the server may be a test copy. So this also happens when the file brings only `vdc_ipam_allocations`. A guest that the file does not know keeps its rows, because its lists are still in Proxmox. One that the file knows gets the rows of the file, but keeps the public addresses that it may use. Otherwise it would lose one that came after the file as soon as walls go on. The job then reads and lists the differences, and changes nothing until the provider has seen the list of a vDC and lets it go on. What a person does to one guest still runs, and no other job changes anything at a guest whose wall rests (`walls.Resting`). The same happens when a copy of the whole database comes back, see `docs/standby.md`. The machines of a balancer go on together with it, and so does every other guest whose wall has to do with a network of the vDC. Guests that the job has not looked at since the import, such as those on a node that is off, rest on, and are let go later. When an address is given out meanwhile, a guest that may use all that is free loses this one address, and nothing else changes at it.

## Block outbound traffic

`policy_out=DROP`, and these rules on top, all ACCEPT:

- UDP and TCP port 53 to the name servers of the guest: those a person typed in, at most 8, or else those of its configuration, of its network, or of its node, which Proxmox gives to a guest that sets none. Addresses that a guest cannot reach over its network, such as `127.0.0.1`, do not count. If none can be found, the switch is refused with 409 `NO_NAME_SERVERS` until a person types them in or says that there are none.
- What a person allowed: a network or an address, with protocol and ports in the form of zones. At most 30. “Everything” is written as two halves, such as `0.0.0.0/1,128.0.0.0/1`.

How it behaves:

- The rules come first, then the policy, so half a change never cuts a guest off from its name servers. Off goes the other way round: first the policy that was there before, then our rules. An ACCEPT that is left behind opens nothing then.
- Every card gets its firewall, also one that may send from every address. Otherwise its connections would go on. A guest that is only blocked gets no lists and no filter for addresses.
- Name servers are followed, by a change made here at once and otherwise by the job. A guest that runs still asks its old one, so that stays until the next start, as an old address does. When none can be found any more, it keeps those it had, and the page says so.
- Rules that people wrote stay, and are asked after ours. One that somebody adds later comes on top, as always in Proxmox, and is not moved. What they allow still goes out, and the page counts them as `others`, with the security groups of the guest, which may allow something too.
- Name servers and allowed destinations belong to the switch, and go with it. Whoever blocks the traffic again types them in again, so a look names them (`changes`). Without the switch they are a 400.
- Connections that exist go on until they end. DHCP and neighbor discovery go on.
- The switch is refused with 409 `CLUSTER_FIREWALL_OFF` while the firewall of the cluster is off, because nothing would be blocked.
- **Copies.** A copy takes over what is stored of its source. For a restored guest nobody may know that, so it is read from its firewall: the policy, and the comments of our rules, which say what each is for. A guest without name servers and without anything allowed has no such rule. Its traffic stays blocked after a restore, but the page does not know that it was us.

## What it makes in Proxmox

| Object | Name | Holds |
|---|---|---|
| IP set of the guest | `ipfilter-net0` and so on, a name Proxmox fixes | the addresses of the card |
| Rules of the guest | | name servers and what is allowed |
| Options of the guest | `enable`, `ipfilter`, `macfilter`, `policy_in`, `policy_out` | |

The comments start with `[pc-wall]`. Those of rules go on with `name server`, `name server, typed in` or `allowed: ` and the note. An IP set with such a name but without our mark was made by a person. That guest is left out as a whole, and the page says which set is in the way.

Proxmox does not give back each comment as it was sent. It keeps a rule as a line of bytes and takes the blanks from its end, and for Perl the byte `A0` is one. So “déjà” comes back as “déj” and U+FFFD, and the same happens to “Š” or “Р”. `firewall.SameComment` compares comments as Proxmox leaves them, here, for public addresses and for zones. If a version of Proxmox does something else to a comment, a rule that does the same is taken away before another one is added. So rules never pile up, and one of them is always there. A restored guest shows such a note as Proxmox has it.

A new set is filled under the name `pcw-net0` and then renamed. An empty set under the real name would cut the card off until the nodes read the next change. For the same reason a set changes entry by entry and is never made anew. To take it away, it is renamed first.

Proxmox takes no entry with a prefix of 0. “Everything” is `0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`, `fe80::/11` and `fea0::/11`. The last two are needed because Proxmox adds an exception for `fe80::/10`. A network without its gateway and the taken addresses is written as the smaller networks that are left. To take one more address out, the smaller networks go in first, and then the larger one goes.

## What it relies on

Read in December 2026 in the source of `pve-firewall` 6.0.9 and `proxmox-firewall` 1.2.7, the older and the newer firewall of Proxmox. A node uses one of them. They differ, and both must work. So must the older one before its version 6.0.8 of November 2026, read at 6.0.6, because most nodes still have that:

- With a set but without the option, the older one filters and the newer one does not. So both are always there.
- The newer one asks the filter before it lets DHCP through, so a guest that asks for a lease needs `0.0.0.0`.
- The older one adds the link-local address, and the address of a container, to a set by itself. The newer one does so only when there is no set. So we write them ourselves.
- ARP is filtered with the same set, by the address that the sender tells. So a virtual IP answers only after it was allowed. The newer one also has a rule against questions for an address that is not in the set, but it lets all ARP in before it gets there.
- **Before 6.0.8 the older one filtered no ARP at all while a set had no IPv4 address.** So a set is never left empty to stop a card: a guest could then still pass for the gateway in ARP. “Nothing” is written as `255.255.255.255`, which no system takes as a sender.
- We write no exceptions (`nomatch`) into a set. The three read them differently, and two of them ignore them for ARP.
- Packets of connections that exist pass first. So a wall cuts nothing that is open, and refuses the next connection.
- An unset `policy_in` refuses, and an unset `policy_out` lets through.
- A policy that refuses still lets out a few errors of ICMP that connections need, in both.

**What it does not stop.** The newer firewall lets ICMP errors through before any filter, and packets that fit a known connection. A guest can still forge those. ProxCloud measured it in its lab. Closing it needs a program on each node, and is left out.

## Zones and the firewall pages

- Zones keep their group and last rule at the end. Our rules are on top and only about what goes out, so neither moves the other.
- When a guest leaves a zone, zones switch off the firewall that they had switched on. For a guest with a wall they set `policy_in=ACCEPT` instead, and leave its cards filtered. It is then as open as before. This is the only exception to the rule of `docs/zones.md` that zones never touch `policy_in`. What zones had switched on belongs to the wall from then on (`walls.Inherit`), which gives it back when it goes.
- For a guest with a wall, the pages and routes of the firewall refuse to switch off its firewall, that of a card, or `ipfilter` and `macfilter`, and to change `policy_out` while outbound traffic is blocked. The answer is 409 `WALLED` and says where to do it. `firewall.Walled` looks into the database for that. A draft can neither change a rule with our mark nor write one. Who changes one by its position in another way finds it put right by the job.
- A tenant with `vm.firewall` can neither touch a rule with a mark of ours nor write a comment that starts with `[pc-` (`docs/portal.md`). So it cannot make a rule that the job takes for its own.
- When one of the two protections goes and the other stays, only what the other does not need is given back. The filter of a restored guest goes with its lists, although nobody knows what was there before: without lists it would leave the guest no address.
- Taking a wall away gives the options and the cards the values they had before, unless somebody changed them since. The row says so first, so that the job finishes what was cut off. The filter goes off first and the lists go after it, because a card without a list has no address at all. The firewall goes off only if we had switched it on, and the guest has no rule that is not ours. Otherwise it stays on with `policy_in=ACCEPT`, and the page says so.

## Routes

| Route | Who |
|---|---|
| `GET /api/v1/connections/{id}/guests/{type}/{node}/{vmid}/walls` | `vm.view` on the guest |
| `PUT` of the same | `vm.walls` on the guest |
| `GET /api/v1/vdcs/{id}/walls` | who sees the vDC, with the guests they see. It asks Proxmox once, and goes by what the job saw last |
| `GET` and `PUT /api/v1/admin/vdcs/{id}/walls` | provider, `admin.settings.vdcs`: the same list, the switch `automatic`, and `resume` with the `seen` of the list, after an import |

The list is `{"id", "automatic", "guests": [{"vmid", "type", "name", "node", "status", "state", "spoofing", "addressState", "blocked", "outboundState", "problems", "changes", "unseen", "mayChange"}], "seen"}`. `changes` is what would be done if walls did not rest, and only the provider gets `seen`. `unseen` says that a wall rests and that the server has not looked at its guest since the import, so nobody knows its changes yet. It rests on when the others go on. `PUT` takes `{"automatic": true}`, `{"resume": true, "seen": "…"}` or both. Without the right `seen`, `resume` answers 409 `LOOK_FIRST` with the list, and 409 `NOT_LOOKED_YET` as long as the job has seen none of the guests. It changes nothing in Proxmox itself: the job does that within five minutes.

`PUT` takes `{"spoofing": {"on", "extra": [{"card", "address", "note"}]}, "outbound": {"blocked", "dns", "allowed": [{"to", "proto", "ports", "note"}]}, "seen", "look"}`. A part that is missing stays as it is. `dns: null` follows the guest, and `[]` means none.

Both answer the `name` of the guest, how it is, `changes` in words, `wakes` for what else takes effect, and `seen`, a digest of all of it. `changes`, `wakes` and `seen` of a `GET` are those of switching the first protection on, and with `?outbound=blocked` or `?outbound=open` those of blocking or opening what goes out, with the name servers of the guest. That is what a page shows before anybody presses a button. It refuses what the `PUT` would refuse, such as `NO_NAME_SERVERS`. If something wakes up, or an address stops that the running guest says it uses, `PUT` changes nothing and answers 409 `LOOK_FIRST` with the same fields. Sent again with that `seen`, it runs. If anything has changed since, it answers 409 again. So one click is a `GET` and a `PUT`. Several guests are several calls.

`changes` also names what no list of Proxmox shows, because it is stored here only: the typed name servers, the allowed destinations and the extra addresses that are lost with a switch or another list, each with its note. When outbound traffic gets blocked, it names the rules of people that go on to let something out.

`"look": true` beside an order only asks what it would do: the same answer with 200, and nothing is changed. It is for a page that shows every change of any order before a person agrees, also those that wake nothing up. It needs the rights of the order, refuses what the order would be refused for, and leaves no row in the audit log, apart from the one that the guard of an API token always writes. The `seen` of a look goes with the order.

A program looks with a `GET` that has any order in its query, such as `?outbound.blocked=true`, with a dot in each name. Each value is what the body of a `PUT` has there. It answers and refuses the same as a look, and needs `vm.walls` too. It is there for AI agents (`docs/mcp.md`): each `PUT` of a token leaves a row that says something was changed. The short form above, `?outbound=blocked`, is for pages. It shows only what one button does, so `vm.view` is enough for it.

- An address that stops is one of `wakes`. Link-local addresses of IPv6 are left out there, because nearly every system makes up its own.
- More refusals with 409 and a code: `LIST_IN_THE_WAY` for a set that a person made, `NOT_MANAGED` for a guest without a card on a managed network, and `ADDRESS_TAKEN` for an extra address that somebody else has. It names nobody. The gateway, an address of another network and a field that nobody knows are a 400.
- A refusal of one value names it in `details.fieldErrors`, such as `outbound.allowed.2.to`, `outbound.dns` or `spoofing.extra.0.address`, so that a form shows it there.
- `clusterFirewall` is `on` or `off`, and empty when the node of the guest does not answer. While it is off, nothing is filtered at any guest, whatever `state` says.
- `state` is `held`, `wide`, `open`, `waiting`, `paused` or `changed` by hand, and `problems` says in words what is wrong. `held`, `wide` and `open` are about the first protection. `outbound` says how the second one is, with the `servers` that the guest may ask now. Somebody can break one protection in Proxmox while the other one still holds. So `spoofing.state` and `outbound.state` say it for each: `open` when it is off, `held` or `wide` and `blocked` when it holds, and otherwise `waiting`, `paused` or `changed`. In the list of a vDC they are `addressState` and `outboundState`. A page goes by these, and calls nothing held or blocked that is not.
- Each card has `how`, which is what it should be held to, and `inEffect`, which is whether the nodes hold it to exactly that now. `listed` says whether there is a list for it in Proxmox at all, also one that a person made.
- `mayChange` and `mayOpen` say whether the caller may switch the first protection on and off.
- The list of a vDC asks `vdc.Own` and not `vdc.May`, because a right on one guest is enough to see that guest in it. A role for the pool of the vDC counts too.
- One new permission, `vm.walls` in the category `vm`, for Tenant Admin and VM Admin. Tenant Operator and Tenant Viewer see walls with `vm.view`, so there is no right only for looking.
- A tenant of vDCs can switch the first protection on, but not off (403), because it protects the others. The provider can switch it off for one guest, such as a router. A card with a public address stays held.
- API tokens: the scope `walls:write`, and reading with the scopes that read a guest. The entries are in `backend/apitoken/ours_walls.go`, as `docs/mcp.md` says. The lists have no token.
- Audit: category `firewall`, `walls.update` for the route, `walls.protect` for a new guest, `walls.follow` when the job changed something, `walls.automatic` for the switch of a vDC, `walls.resume` after an import.
- Whose log it is: what a person does is in that person's log, as for every route of a guest. What the job did is in the log of the tenant whose vDC has the guest in its pool, whatever networks the guest is on. For any other guest, such as the machine of a balancer, it is in the log of the provider.
- `GET /api/v1/vdcs/{id}/walls` gives a vDC of somebody else the answer of one that does not exist (404). When the cluster does not answer, a tenant gets 503 `CLUSTER_AWAY` and nothing of its words, also for one guest, as long as nothing was changed.
- The account of the connection needs `VM.Config.Network` in Proxmox.

## What is stored

Migration `20261226010000_walls.sql`. No column goes into an old table, because recorded rows would change.

| Table | Holds |
|---|---|
| `guest_walls` | connection, number, kind, name, identity, the two switches, name servers, what is allowed, what was switched on with the value before, what else takes effect as a person has seen it, the lists and name servers as last written, state, problem, what the job saw last, since when all of it is there, since when the number may be free, times |
| `guest_wall_addresses` | connection, number, card, address, subnet, who needs it (`person`, `container` for its own, `public-address`, `balancer`, and the id), note. After `Revoke` the row stays without an address until the card is gone, so that the card stays stopped |
| `vdc_walls` | vDC, `automatic`. No row means on, so no vDC is forgotten |

All three are in the section `tenants` of `backend/configbackup/tables.go`. After an import walls are paused, see “Kept right”. The addresses of a network go with its subnet. A wall holds nothing back, so it adds no kind to `vdc.Uses`.

## For other features

```go
type Guest struct { Conn proxmox.Connection; Kind, Node string; VMID int }
type For struct { Kind, ID string; Agreed bool } // who needs an address, and whether a person saw what wakes up

func Protect(ctx context.Context, k *api.Kit, g Guest) (held bool, err error)
func Look(ctx context.Context, k *api.Kit, g Guest, card string, who For, addresses ...netip.Prefix) (changes, wakes []string, seen string, err error)
func Allow(ctx context.Context, k *api.Kit, g Guest, card string, who For, addresses ...netip.Prefix) error
func Revoke(ctx context.Context, k *api.Kit, g Guest, who For) error
```

Whoever makes, changes or moves a guest uses these. A `*New` and a `*Change` of nil belong to a guest without a wall, and do nothing:

```go
func Expect(ctx context.Context, k *api.Kit, g Guest, config map[string]any, from *Guest) (*New, error) // right before Proxmox is asked
func (n *New) Failed(ctx context.Context, err error) // forgets the guest, unless it may be there
func (n *New) Keeps() bool                           // there was a wall already, so the guest must not run before Protect
func (n *New) Protect(ctx context.Context) error     // the guest is there
func (n *New) After(r *http.Request, task string)    // the same after the answer, when a task has ended
func Arrive(ctx context.Context, k *api.Kit, g Guest, from string, bridges map[string]string) (*New, error) // it was moved here. bridges are those of its cards, by their old name
func Begin(ctx context.Context, k *api.Kit, g Guest, next map[string]any) (*Change, error) // before a configuration is written, also one that brings a guest to a network with walls
func (c *Change) End(ctx context.Context, unknown bool, failed error)                      // always, after what was reserved is taken back
func Has(ctx context.Context, k *api.Kit, g Guest) (bool, error)
func Inherit(ctx context.Context, k *api.Kit, g Guest, options bool, cards []string) (held bool, err error) // for zones, when a guest leaves one
func CheckBox(ctx context.Context, k *api.Kit, g Guest, now, next map[string]any) error // 409 for a container with a foreign address
func Refresh(ctx context.Context, k *api.Kit, g Guest) error                             // now, and not with the next round of the job
func Room(k *api.Kit, conn proxmox.Connection) func(...) error                           // for ipam.Pool: takes a new address out of all wide lists
```

`guests.MoveWall` and the deletion are in `backend/guests`, because walls build on that package.

- `Protect` gives a new guest its wall, or brings the one it has up to date. `held` is false when the guest was only put in the list. A guest that had a wall before and cannot have it now without waking something up is an error: do not start it. A machine in no vDC, such as that of a balancer, does not get its wall from here: `Allow` holds each of its cards.
- `Look` says what `Allow` would do, and changes nothing. `seen` is the digest that a later call is compared with: the caller looks again right before `Allow`.
- `Allow` stores the addresses in the place of those the same `who` had at the card, and adds them to what the card may use, as the table above says. It also works for a guest whose protection is off: its other cards then keep everything. It switches the firewall on as described above. If that wakes something up, it does nothing and returns `*Wakes` with the list, unless `who.Agreed`. It refuses the gateway, and an address another guest has, unless that is for the same `who`. An address whose row in `vdc_ipam_allocations` has no guest number is refused too, unless `who.Kind` is `balancer`. It takes the address out of the wide lists first. When it fails before the guest was changed in Proxmox, such as at this, what the same `who` had before is stored again, and the row is as it was.
- Call `Allow` before the card is plugged in or the address is used. Call `Revoke` first when it goes: it leaves only `255.255.255.255` in the set of a public card, which stops it at once. After the card is gone and the rules of the caller are deleted, the second call takes away the set, and the firewall if nobody else needs it. Both can be called again at any time, and `Revoke` finishes then what a failure had stopped. `Given` says whether there is still something to take back.

## When something goes wrong

- Every step reads, changes one thing with the digest of Proxmox, and reads again. That is the loop of `backend/zones/steps.go`, moved to `firewall.Change` for both. It asks `proxmox.MaybeDone` after a failure, looks, and never sends the same change twice. One that got no answer is not sent again even when something else had to be done in between, because Proxmox may still do it.
- Nothing is undone after a failure. The order is chosen so that half a wall opens nothing and cuts nothing off. The row says what is missing, and the job goes on with it. A row whose guest never came goes after a day.
- The row of a new guest is written with the plain pool, not with `Call.Tx`, right before Proxmox is asked. So the job finds it after a stop of the server, and it does not count as a change for `docs/safe-retries.md`. When Proxmox surely refused (`!proxmox.MaybeDone`), it is deleted together with the reserved addresses (`giveBack`). A row that the number has already is not touched until the new guest is made: it may belong to somebody else. When that guest was deleted, or a backup is restored over it, the row is only marked (`expects`): then the job looks at whoever has the number like at a new guest. A refusal puts the mark back.
- A guest on a node that is off waits. A guest without hotplug for its network gets the filter at its next start. Both show as “waiting”, not as held.

## The comparison with Node

- The scenarios of `harness/provision_*` make guests in vDCs. The only networks there with managed addresses are in `pvAcme`. This preparation gets a row in `vdc_walls` with `automatic = false`, as it already switches off the usage history. Then no recorded call, row or answer changes, and no step needs `Step.Intended`. Without that row, dozens of steps would need one, and each would hide real calls.
- `vm.walls` and the scope change `rbac-reads`, `rbac-effective`, `TestSeed` and `api-tokens`. The groundwork explains that for all new features, with `ourPermissions` (`docs/tenant-costs.md`) and the second lists (`docs/mcp.md`). `admin-config-backup` names the new tables in its explanation.
- `firewall-*`, `guest-*` and `vdc-move*` must stay equal without any new explanation. That is the proof that nothing happens where no wall is.

## Not proven without a real cluster

- That both firewalls do what was read, above all the renamed set, ARP, the six entries for “everything”, and a network that stands for a moment beside a smaller one inside it.
- That a changed `firewall=1` on a running guest interrupts its network only for a moment.
- What the installers of common systems do when they first ask for a lease that nobody answers.
- `docs/final-test.md` gets a line for each.

## Left out on purpose

- Networks whose addresses ProxCenter does not manage, and IPv6 of managed ones.
- Addresses behind a guest, such as a router. The provider switches the wall off for it.
- Host names as allowed destinations: Proxmox filters by address. A log of what was refused, and rules for what comes in: zones and the firewall pages have those.
- Copies that replication or a recovery makes on another cluster. They bring the wall of their backup, and nobody knows it there, see “Lists that nobody knows”. The check of a recovery plan names the guests that it cuts off on another network, see `docs/site-recovery.md`.

## Build order

**State:** all steps are built, against the stand-in only. The pages of the portal are built too, see `docs/portal.md`, and those of the app, see step 12.

Each step starts with the test that fails first. The groundwork of `docs/self-service.md` comes before: `vm.walls` with its roles, the scope `walls:write`, the second lists of `backend/apitoken`, `ourPermissions` and `backend/once`. Walls find all of that there and only add their entries for tokens.

1. **The stand-in.** `TestSpoof` in `harness/lab`: IP sets of a guest with rename and digest, `delete` in options, creation of an empty machine, uptime. `Cluster.Leaves(packet)` works out what goes out for both firewalls and for the older one before 6.0.8, with ARP, DHCP and link-local. Every later test asks all three: `lab.All` for what must still leave, and `lab.None` for what must not. The firewall of a guest is in `wall.go`, what the nodes make of it in `packets.go`.
2. **The loop.** `TestChangeNeverRepeats` in `backend/firewall`, with the code moved from zones. The tests of zones stay as they are.
3. **What a card may use.** `TestAddressesOfCard` in `backend/walls`: each line of the table above, a network without its gateway, a guest with DHCP beside a guest with an address and beside a balancer, a card of a balancer while the protection is off, a disabled vDC, a container with an address of another guest, IPv6.
4. **Tables and reading.** `TestWhoSeesWalls`: each tenant role, a right on one guest, a role for the pool of the vDC, another tenant, a token. Then `TestRoundTrip` in `backend/configbackup`: the three tables, and `paused` after an import, also from a file without them or from one that does not know a guest.
5. **Switch on and off.** `TestNothingCutOff`: guests with the firewall off, on and open, on and closed, with sleeping rules, with a card that is not filtered, with a set of a person, in a zone. After each single change `Verdict` and `Leaves` must allow what went through before. Then `TestLookFirst`, `TestLook` for every order, `TestLookNamesWhatIsLost`, `TestLookInTheAddress`, and `TestTenantCannotSwitchOff`. `TestEachProtection`: after each thing that somebody can switch off, only what still holds is said to hold.
6. **New guests.** `TestNewGuestsAreHeld` in `backend/provision` and `backend/templates`: created, cloned from a held guest, restored, deployed, containers, an answer that is lost, a server that stops, a number that is taken. `TestCardComesLater`, `TestWallAtTheTarget` in `backend/moves`, and `TestRestoredOver` a guest that has a wall. Then `TestCloneOrder`: a wall that fails leaves `ha` out. `TestCreateOnce` (`docs/safe-retries.md`) also runs on a network with walls: a refusal leaves no row and a free key. Then the row in `pvAcme`, and all of `provision_*`, `guest-*` and `firewall-*` unchanged.
7. **Kept right.** `TestFollowsTheCard`: a new address, another network, a card that comes and goes, a restart, a refused change, and an address given out beside a wide guest. Then `TestJobTouchesOnlyOurs`, also with a vDC that is disabled, `TestNumberTakenOver`, also with a container whose cards changed elsewhere, `TestCannotShedWall` (a container whose only card is replaced, a machine without `smbios1`), `TestImportWritesNothing`, `TestListsNobodyKnows` and `TestMoveTakesTheWall`. What giving out an address costs others is in `TestManyWideGuests` and `TestRoomLeavesOthersAlone`.
8. **Extra addresses.** `TestExtraAddress`: the gateway, another network, one that is given out, one of a balancer, and both IPAM and `ipam/next-free` skip it and the address of a container. `TestWhoMayShare` one. Then `TestAllowAndRevoke`: a card that is not there yet, a guest whose protection is off, an address without a guest number, something that wakes up, a `Look` that changes nothing, and nothing passes between the two calls of `Revoke`.
9. **Outbound.** `TestBlockOutbound`: name servers from each place, rules of people that stay, off again with everything as before. `TestHalfABlock`: a failure after each step, in both directions. `TestFollowsNameServers`, and `TestBlockedStaysBlocked` in `backend/provision` for copies and restored guests. Then `TestOutboundNeedsTheCluster`.
10. **Neighbors.** `TestLeaveZoneKeepsWall` in `backend/zones`, and `TestWalledOptions` and `TestPolicyBecomesTheirs` in `backend/firewall`: 409 for what the wall needs, and `enable=1` that takes our policy away.
11. **The vDC.** `TestAutomaticOff`, `TestListOfVDC`, `TestResume`, also with an old `seen`, and `TestPausedMakesRoom`. Then the token entries, `docs/routes.md`, `docs/final-test.md`, `docs/security-fixes.md` and `CLAUDE.md`. `docs/zones.md` gets the exception: only when a guest with a wall leaves a zone that had switched its firewall on, zones set `policy_in` to ACCEPT, see `docs/guest-walls.md`. The portal comes after that: `TestWallsPage` in `backend/portal`.
12. **The app.** A guest has the tab “Walls”, and a virtual datacenter has “Its walls”, with the switch for new guests and the go-ahead after an import. Each order is a look first (`"look": true`), and the question shows all that changes and what else wakes up. What was seen goes with the order, and when it would do something else by now, the new list shows and nothing is done. A guest that the server has not looked at since the import shows as one that rests on, and not as one where nothing changes. `TestWalls` in `desktop/client`, `TestWallsPage` and `TestWallsOfVDC` in `desktop/app`, on the stand-in cluster `servertest.NewWalled`.
