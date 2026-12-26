# Review and final test

Everything was built and tested against stand-in servers. This is what a person has to review first, and what only real servers can prove.

## Review before the first real cluster

Read these files in this order. The first ones can do the most harm.

| What it does | Where |
| --- | --- |
| Deletes machines and disks after a failed migration, and turns off source machines | `backend/migrations/engine`, above all the undo steps and `sshfs_boot` |
| Copies guests to another cluster, replaces and deletes old copies | `backend/replication/copies.go`, `backend/marked` |
| Shuts guests down and starts their copies, also in an emergency | `backend/recovery` |
| Restores backups into temporary machines and deletes them | `backend/drills` |
| Installs updates over SSH and restarts nodes and Backup Servers | `backend/updates` |
| Destroys monitors, disks, pools and filesystems of Ceph | `backend/ceph` |
| Builds and destroys Kubernetes clusters, and restores their database | `backend/k8sbuild`, `backend/k8sclusters/remove.go`, `backend/k8sbricks/run.go` |
| Makes and deletes the databases of tenants with their disks and backups, decides who gets through to them, and shows their passwords | `backend/databases`, above all `delete.go`, `allowed.go`, `objects.go`, `password.go` and `settle.go`, and `backend/k8stargets/clear.go`, see `docs/databases.md` |
| Changes the firewall of many guests | `backend/zones/steps.go`, `rules.go`, `plan.go`, `addresses.go` |
| Decides whether the network of a whole cluster may be applied, and what of it is ours | `backend/netguard`, above all `look.go` and `ours.go`, see `docs/network-guard.md` |
| Decides which networks may carry public addresses, and who gets which address | `backend/publicips/apart.go`, `wiring.go` and `take.go`, `backend/publicips/held`, see `docs/public-addresses.md` |
| Puts a public address on a guest: its firewall, its cards, and when a card counts as gone | `backend/publicips/engine.go` for the order of the steps, `rules.go`, `wires.go` and `proof.go`, `attach.go` for the rights, `owner.go` for machines of balancers |
| Takes a public card out of a clone and an old backup before it starts, and lets the provider say that an address is free | `backend/publicips/copies.go` and `settle.go`, `backend/provision/publicips.go`, `backend/guests/publicips.go` |
| Decides which addresses a guest may use, and changes its firewall by itself | `backend/walls`: `addresses.go` and `room.go` for who gets what, `apply.go` for the order of changes, `job.go` for what happens without a person, `routes.go`, `update.go` and `vdc.go` for the rights. `backend/firewall/walled.go` for what the firewall pages may not switch off |
| Makes and deletes the machines of load balancers, runs commands in them as root, and decides what a tenant may reach through them | `backend/balancers`: `scripts.go`, `prepare.go`, `make.go` with the rules of their firewall, `change.go`, `renew.go`, `remove.go` and `delete.go` for what is deleted and when an address goes back, `compare.go` for what happens after an import, `targets.go`, `words.go`, and `certificates.go` for the keys, see `docs/load-balancers.md` |
| Lets tenants change firewall rules of their own guests, and must not let them touch ours | `backend/firewall/tenant.go`, see “What tenants cannot do today” in `docs/portal.md` |
| Deletes tenants and virtual datacenters | `backend/tenants`, `backend/vdc` |
| Decides who may do what | `backend/authz`, `backend/rbac`, `backend/seed/catalogue.json` |
| Decides what an API token opens beyond Node | `backend/apitoken/ours_*.go` |
| Shows tenants what their virtual datacenters cost, and must show nothing of the provider or of others | `backend/showback/costs.go`, see `docs/tenant-costs.md` |
| Encrypts passwords and secret notes | `backend/secret`, `backend/keyring`, `desktop/client/sealed` |
| Signs users in | `backend/signin`, `backend/session` |
| Lets people into a tenant with a link, and sets a new password with one | `backend/invites`, `backend/signin/own.go`, `change.go` and `wayin.go`, `backend/rbac/give.go` |
| Writes files into running guests | `backend/filerestore` |
| Takes over the database of an existing ProxCenter | `backend/migrate` |
| Sends reports by e-mail with the rights of their owner | `backend/reports`, `Kit.Acting` in `backend/api` |
| Lets a second server take over, and tells the app its address | `backend/standby`, see `docs/standby.md` |
| Decides whether a request that is sent again may run, and keeps its answer for a day | `backend/once`, `backend/api/once.go`, see `docs/safe-retries.md` |
| Sends requests to routes from inside the program, with the cookie or the token of the caller | `backend/api/ask.go` |
| Signs people in to the portal, and sends what they typed to the routes, also once more and sealed | `backend/portal/signin.go`, `ask.go`, `visit.go`, `again.go`, see `docs/portal.md` |
| Lets AI agents use the API, and decides which changes ask first | `backend/mcp`, above all `gate.go`, `confirm.go` and the rows in `tools_*.go`, see `docs/mcp.md` |
| Deletes machines and disks from the portal, replaces a machine with a backup, and goes back to a snapshot | `backend/portal/remove.go`, `copies.go`, `disks.go`, `snapshots.go` |
| Keeps the secret of a link from a letter in the browser, and out of every page and address | `backend/portal/link.go`, `invite.go`, `forgotten.go`, and `follow` in `static/portal.js` |
| Gives and takes away roles from the portal, switches accounts off, sets their passwords and takes people out of a tenant | `backend/portal/people.go` |
| Decides which tenant gets which DNS name, and deletes zones from the name servers of the provider | `backend/tenantdns`, above all `names.go`, `proof.go`, `zones.go` and `remove.go`, see `docs/tenant-dns.md` |
| Puts public addresses on machines from the portal, says what is open to the internet, and gives addresses back | `backend/portal/publicips.go`, `publicips_steps.go` |
| Settles a new machine of a tenant, with its password and keys sealed in the page | `backend/portal/newmachine_settle.go`, `newmachine.go` |
| Shows the secret of a new API token once, and deletes tokens, service accounts, networks, backup jobs and backups for a tenant | `backend/portal/accesskeys.go`, `networks.go`, `backups.go` |
| Deletes domains for a tenant, and writes and deletes sets of DNS records whole | `backend/portal/dns.go`, `records.go` |
| Changes and deletes DNS records by itself when a public address goes, and lets tenants write into the reverse zones of the provider | `backend/tenantdns/follow.go`, `reverse.go` |

The rules of the comparison itself changed too: the log of `harness/` shows each change, and every `Intended` in a scenario gives a reason to check.

## Try on machines that nobody needs

Start with a cluster that holds only test guests.

1. **Connection:** add the cluster and the Backup Server, and compare the lists with Proxmox. Look at the Kubernetes, Ceph and storage pages for empty or odd values.
2. **Guests:** make, start, copy, move, snapshot, back up, restore and delete a machine and a container. Send a creation and a copy with the header `Idempotency-Key`, break the connection to Proxmox in the middle, and send the same again. There must be one guest, and the answer must not say that nothing was done when it is there. Try it also with a proxy in front of Proxmox: which status it sends then decides this. Then make machines in the portal as a tenant: from an image, a blueprint and a disc, with a key and with a password. Sign in with the command that the last page names, and look whether the user is right for each vendor.
3. **Screens:** open the screen of a machine, a shell on a node and one in a container, and leave each open for an hour.
   In the portal, open the screen of a graphical system and of a text console, on a fast and on a bad line, in Chrome, Firefox and Safari. Paste a text with capital letters and symbols. Resize the window, use the full screen, and leave a machine without a mouse pointer to see the dot.
   Take `network` and `disk` out of the option `hotplug` of a machine that runs, and take off a card and a disk in the portal. Until its next start it must say that both are still in use.
4. **SSH:** test it on every node, as root and with sudo. Compare what `systemctl list-units` shows for running guests (`GuestsCommand` in `backend/nodessh/commands.go`) with the guests of the node, because an update relies on it.
5. **Firewall and zones:** watch a zone first, then enforce it, and try each connection that must and must not work. A zone filters only what comes in. How Proxmox orders the rules was read from its source and never tried.
6. **Backups:** open the files of a backup, put one back through the agent and one over SSH, and let a restore drill run.
7. **Ceph:** set it up from the app, then remove and add a disk, a monitor and a filesystem.
8. **Updates:** empty a node, update it, and then a whole cluster. Pull the plug of the ProxCenter server during one run and look at how it goes on.
9. **Replication and recovery:** rehearse, move and move back. Then switch the first cluster off and do an emergency start. Check that no guest ever runs twice.
10. **Migrations:** one machine from each platform you have, offline and warm. Cancel one in the middle.
11. **Kubernetes:** build a cluster, add and remove a worker, upgrade it, back up and restore its database, and destroy it.
12. **Databases for tenants:** make one with one instance and one with three. Connect from a machine that is on the list and from one of another tenant, before and after a change of the list. Fill the disk and grow it. Restore to a time, and to one after the last change. Switch off the node of a primary and connect again. Delete one and look for volumes that stay. Delete the object of another one in the cluster, make a new database, which gets its address, and let the provider take the lost one over from a restore of etcd or Velero. Switch off all nodes for ten minutes and read the alert as provider and as tenant. Everything about CloudNativePG, MetalLB and network policies was read in their source and never ran.
12. **Graphics cards:** compare the load with `nvidia-smi`.
13. **Two servers:** stop the first one and see that the second takes over and the app follows.
13. **Load balancers:** set a cluster and make its template, once with a way into the internet, once without one and once with a proxy for apt. Look into the template by mounting its disk: no account in `/etc/shadow` has a password, no `authorized_keys` and no SSH host key is there, and `ssh`, `apt-daily` and `apt-daily-upgrade` are masked. Make it a second time and see that the first one goes and nothing else. Then make a balancer with two machines as a tenant, and look at both in Proxmox: firewall on with DROP both ways, two cards, and no way out from a shell in the one without the public address. Reach it from the internet, also with HTTPS, and look with `tcpdump` whether VRRP passes in both directions. Switch the node of one machine off, change a listener, switch it on again, and see that the change arrives within two minutes. Restart both machines and see that their cards come back. Load a large file through the balancer again and again while you renew it, once with one machine and once with two, and measure how long nobody answers. Switch off the node of a balancer with one machine, renew it, switch the node on, and see that the old machine does not take the address and goes when the work continues. Delete one, and look whether anything of it is left: machines, disks, rules, addresses. Import an older file of the configuration into a second server, and see that it only compares and changes nothing.
14. **Copied roles:** on an installation from before, look for roles that were copied from a built-in one, and add the new rights as "New rights" in `docs/install.md` says. Then let an administrator with such a role add a user as Tenant Viewer.
15. **Invitations and passwords:** invite a mailbox outside of your own mail server, and ask it for a new password. Look whether the letters arrive or are taken for spam, and whether the date and the link in them are right. Then the same for an address that a tenant's identity provider knows. Its link leads to the portal.
14. **AI agents:** connect a real agent to `/mcp` with a token that only reads, also through the reverse proxy you use, and let it list guests. Then turn changes on, and let it start, change and delete a test guest. Look whether it shows you the question before it deletes, or confirms it by itself. Write an instruction into the notes of a guest, and see whether the agent follows it.
14. **Costs:** before a tenant sees any, compare one month of one virtual datacenter with its guests by hand. Then let one tenant see them, set a budget that is nearly used, and wait for the letter.
14. **Networks:** put a change aside in Proxmox under "Datacenter", "SDN", and one of the cards of a node, without applying them. Then a tenant can change no network, nothing in Proxmox is different, and an alert says so. Apply both on the page "Networks", and see that the list names them and the alert ends. Do the same with a zone that a virtual datacenter uses. Once more, let somebody put a change aside in the seconds in which a tenant makes a network, so that the network waits. Then apply in Proxmox, and see that the network has its firewall about a minute later. After an update of Proxmox, look whether something shows as changed that nobody touched. On a large cluster, look how long making a network takes. Try it also with the token of the connection: without `SDN.Allocate` on `/sdn` it does not see all that waits.
14. **Pools of public addresses:** make a pool on a bridge with a VLAN and one on a VNet, and compare the nodes it names as missing with Proxmox. Give a guest there an address of the pool by hand, press “look”, and see that it is found and not given out. Do the same with a container, with an address that waits for a restart, and with an entry in an IP set `ipfilter-net…`. Then try to share the bridge with a virtual datacenter, which must be refused.
15. **Public addresses on guests:** do this with a Linux machine with cloud-init, one without, and a container, each while it runs, and once with the older and once with the newer firewall. Read “Not proven” in `docs/public-addresses.md` first. Do it in the portal as a tenant, and let somebody read the question before it, who has never done this: they should know afterwards what has changed and what they still have to do. Paste the lines for a way out of its own into a real system.
   - Put an address on it with the way out `public`, and scan it from outside during the first minute. Nothing may answer, not even a ping. Open a port, and only that one answers. The container uses its new way out at once, and the machine after a restart from ProxCenter.
   - Let the guest send from another address of the network, and with ARP for the gateway. Neither may leave the node.
   - Take the address off. The private card has its gateway again, and the firewall of the guest is as before. Put the address on another guest and see how soon it answers there.
   - Do it with the way out `own`, and paste the lines that are shown. The address answers from outside, and the guest goes out by its private card.
   - Take it off a machine that cannot unplug a card (no `network` in its `hotplug` options). It says that it waits, the address does not answer, and the rest goes within five minutes after the machine was off.
   - Kill the server while an address is being put on. After two minutes the address says what is there, and both ways go on from it.
   - Migrate a guest with an address to another node, and read the address again.
   - Clone the guest while it runs, by a tenant and by the provider. The copy has no public card, no rule and no list of it, and its private card has a gateway. Look at the copy in Proxmox before it is started.
   - Back it up, close a port, and restore the backup over it with a start. The port stays closed. Then restore it under another number with a start. It starts without the address, and the first one goes on answering.
   - Take a snapshot, take the address off, and go back. That is refused. Then take a snapshot without the address, put it on, and go back. The page and an alert say that the card is missing, and “put on again” brings it back.
   - Go back to a snapshot with much data, or restore a big backup over a guest with an address, and try to take the address off in the meantime. That is refused until the task has ended. Do it again and cut the connection to Proxmox right after the click: the same holds, and the restored guest is not started.
   - Delete a machine with an address, and make a container with its number at once. The address is free for another guest within five minutes, and the page of the container says nothing of it.
   - Delete the guest. After ten to fifteen minutes the address is free for another one, and not while a node is off.
   - Put a card on the public network by hand, at a guest of a virtual datacenter. It does not start, and after an hour the provider has an alert.
14. **AI agents:** connect a real agent to `/mcp` with a token that only reads, also through the reverse proxy you use, and let it list guests. Then turn changes on, and let it start, change and delete a test guest. Look whether it shows you the question before it deletes or sets a tag, or confirms it by itself. Write an instruction into the notes of a guest, and see whether the agent follows it.
6. **Walls:** read “Not proven without a real cluster” in `docs/guest-walls.md` first. Do all of this once with the older firewall and once with the newer one (`nftables` in the options of a node), and with a Linux and a Windows machine:
   - Put a wall around a running machine that has the firewall off, while you ping it and copy a file from it. Nothing may stop for longer than a moment.
   - Give the machine another address by hand, that of a neighbor, and that of the gateway. Neither `ping` nor `arping` from there may get an answer.
   - Watch a machine that asks for a lease at its first start, and one that finds no DHCP server.
   - Let two machines share an address with keepalived, before and after it was allowed to both.
   - Block the outbound traffic. Names must still be found, an open SSH connection must go on, and `curl` to an address that was not allowed must fail. Then allow one, with a port.
   - Clone, back up and restore such a machine. The copy must not answer with the address of the first one, and must stay blocked.
   - Restore a backup from before the wall over such a machine, with a start. It must not run before its wall is there again.
   - Make a machine without a card, start it, and put a card on the network. Right after that it must not pass for the gateway.
   - Look with `pve-firewall compile` or `nft list ruleset` whether “everything” is written as the design says, and whether the renamed list counts at once.
   - Do some of this from the app. What its question lists must be what Proxmox shows afterwards, and nothing else.
   - Restore the configuration of ProxCenter on a test server. The walls must rest until you let them go on.
   - In the portal, block the outbound traffic of a machine that runs, with one allowed destination, and see that names are found, that destination answers and nothing else does. Then take an extra address away that the machine uses: the page asks first, and the address stops.
   - Sign in as a Tenant Admin. Add a rule whose note starts with spaces and `[pc-wall]`, and one with a line break in it, by hand with `curl`: both must be refused. Then add, move and delete a rule of your own on the page of a machine with a wall, while somebody else changes the list in Proxmox: one of the two is refused, and no rule of the wall is hit.
   - Switch script off in the browser, and press “Add the rule” and “Up” twice, as fast as you can. There is one rule, and it has moved once. Then write a rule with a list of addresses, a range, a macro and ports by name, and compare what Proxmox stored: the stand-in checks none of these.
   - Take the filter, the policy for what goes out and a list away in Proxmox, one after another. The page of the machine must say each time what does not hold any more.
   - Measure how long a round of the job takes with all guests: it reads about ten paths for each, every five minutes. Then measure a creation in a network where many guests ask for a lease, because each of them loses the new address first.
7. **Backups:** open the files of a backup, put one back through the agent and one over SSH, and let a restore drill run.
8. **Ceph:** set it up from the app, then remove and add a disk, a monitor and a filesystem.
9. **Updates:** empty a node, update it, and then a whole cluster. Pull the plug of the ProxCenter server during one run and look at how it goes on.
10. **Replication and recovery:** rehearse, move and move back. Then switch the first cluster off and do an emergency start. Check that no guest ever runs twice.
11. **Migrations:** one machine from each platform you have, offline and warm. Cancel one in the middle.
12. **Kubernetes:** build a cluster, add and remove a worker, upgrade it, back up and restore its database, and destroy it.
13. **Databases for tenants:** make one with one instance and one with three. Connect from a machine that is on the list and from one of another tenant, before and after a change of the list. Fill the disk and grow it. Restore to a time, and to one after the last change. Switch off the node of a primary and connect again. Delete one and look for volumes that stay. Delete the object of another one in the cluster, make a new database, which gets its address, and let the provider take the lost one over from a restore of etcd or Velero. Switch off all nodes for ten minutes and read the alert as provider and as tenant. Do what a tenant does in the portal. Connect with the line for `psql` and the certificate from the page of the database, and with the address that has the password in it, as the page says. Go back to a moment in another time zone than UTC, and look whether it is the one you meant. Everything about CloudNativePG, MetalLB and network policies was read in their source and never ran.
14. **Graphics cards:** compare the load with `nvidia-smi`.
15. **Two servers:** stop the first one and see that the second takes over and the app follows.
13. **Graphics cards:** compare the load with `nvidia-smi`.
14. **Two servers:** stop the first one and see that the second takes over and the app follows.
15. **Copied roles:** on an installation from before, look for roles that were copied from a built-in one, and add the new rights as "New rights" in `docs/install.md` says. Then let an administrator with such a role add a user as Tenant Viewer.
16. **Invitations and passwords:** invite a mailbox outside of your own mail server, and ask it for a new password. Look whether the letters arrive or are taken for spam, and whether the date and the link in them are right. Then the same for an address that a tenant's identity provider knows. Its link leads to the portal.
17. **AI agents:** connect a real agent to `/mcp` with a token that only reads, also through the reverse proxy you use, and let it list guests. Then turn changes on, and let it start, change and delete a test guest. Look whether it shows you the question before it deletes or sets a tag, or confirms it by itself. Let it block the outbound traffic of that guest, write a DNS record and order a database, and compare what each question says with what happens. Write an instruction into the notes of a guest, and see whether the agent follows it.
18. **Costs:** before a tenant sees any, compare one month of one virtual datacenter with its guests by hand. Then let one tenant see them, set a budget that is nearly used, and wait for the letter.
19. **Networks:** put a change aside in Proxmox under "Datacenter", "SDN", and one of the cards of a node, without applying them. Then a tenant can change no network, nothing in Proxmox is different, and an alert says so. Apply both on the page "Networks", and see that the list names them and the alert ends. Do the same with a zone that a virtual datacenter uses. Once more, let somebody put a change aside in the seconds in which a tenant makes a network, so that the network waits. Then apply in Proxmox, and see that the network has its firewall about a minute later. After an update of Proxmox, look whether something shows as changed that nobody touched. On a large cluster, look how long making a network takes. Try it also with the token of the connection: without `SDN.Allocate` on `/sdn` it does not see all that waits.
20. **DNS:** add your PowerDNS server, which should not be the one that serves your own domains, and press the test. Prove a domain that is registered for this, make its records, enter your name servers at the registrar, and ask for it from outside. Then try to get a domain that somebody else has, and one that points to your name servers without a zone. Change a record by hand in PowerDNS and look at what the page says. Let a record follow a public address, set the reverse name of that address, give the address back, and look whether both are gone from outside. Only PowerDNS 4.8.3 with SQLite was ever tried, so repeat this with the version and the database you have.
13. **Databases for tenants:** make one with one instance and one with three. Connect from a machine that is on the list and from one of another tenant, before and after a change of the list. Fill the disk and grow it. Restore to a time, and to one after the last change. Switch off the node of a primary and connect again. Delete one and look for volumes that stay. Delete the object of another one in the cluster, make a new database, which gets its address, and let the provider take the lost one over from a restore of etcd or Velero. Switch off all nodes for ten minutes and read the alert as provider and as tenant. Everything about CloudNativePG, MetalLB and network policies was read in their source and never ran.
14. **Graphics cards:** compare the load with `nvidia-smi`.
15. **Two servers:** stop the first one and see that the second takes over and the app follows. Do it once more in the moment in which the app makes a guest. There must be one guest, and the app must find that out by itself or name the guest to look for.
16. **Copied roles:** on an installation from before, look for roles that were copied from a built-in one, and add the new rights as "New rights" in `docs/install.md` says. Then let an administrator with such a role add a user as Tenant Viewer.
17. **Invitations and passwords:** invite a mailbox outside of your own mail server, and ask it for a new password. Look whether the letters arrive or are taken for spam, and whether the date and the link in them are right. Then the same for an address that a tenant's identity provider knows. Its link leads to the portal. Open the links from the mail program itself, in Safari and Firefox too: the part after `#` must be gone from the address bar at once.
18. **AI agents:** connect a real agent to `/mcp` with a token that only reads, also through the reverse proxy you use, and let it list guests. Then turn changes on, and let it start, change and delete a test guest. Look whether it shows you the question before it deletes or sets a tag, or confirms it by itself. Write an instruction into the notes of a guest, and see whether the agent follows it.
19. **Costs:** before a tenant sees any, compare one month of one virtual datacenter with its guests by hand. Then let one tenant see them, set a budget that is nearly used, and wait for the letter. Open the file of a month from the page “Costs” of the portal in a spreadsheet: its sum must be that of the page.
20. **Networks:** put a change aside in Proxmox under "Datacenter", "SDN", and one of the cards of a node, without applying them. Then a tenant can change no network, nothing in Proxmox is different, and an alert says so. Apply both on the page "Networks", and see that the list names them and the alert ends. Do the same with a zone that a virtual datacenter uses. Once more, let somebody put a change aside in the seconds in which a tenant makes a network, so that the network waits. Then apply in Proxmox, and see that the network has its firewall about a minute later. After an update of Proxmox, look whether something shows as changed that nobody touched. On a large cluster, look how long making a network takes. Try it also with the token of the connection: without `SDN.Allocate` on `/sdn` it does not see all that waits.
21. **DNS:** add your PowerDNS server, which should not be the one that serves your own domains, and press the test. Prove a domain that is registered for this, make its records, enter your name servers at the registrar, and ask for it from outside. Then try to get a domain that somebody else has, and one that points to your name servers without a zone. Change a record by hand in PowerDNS and look at what the page says. Do all of it in the portal as a tenant, and give the page with the proof to somebody who has never seen a DNS record: they should get through without help. Only PowerDNS 4.8.3 with SQLite was ever tried, so repeat this with the version and the database you have.
21. **DNS:** add your PowerDNS server, which should not be the one that serves your own domains, and press the test. Prove a domain that is registered for this, make its records, enter your name servers at the registrar, and ask for it from outside. Then try to get a domain that somebody else has, and one that points to your name servers without a zone. Change a record by hand in PowerDNS and look at what the page says. Let a record follow a public address, set the reverse name of that address, give the address back, and look whether both are gone from outside. Only PowerDNS 4.8.3 with SQLite was ever tried, so repeat this with the version and the database you have.

## Never tried at all

- The app in a real window: the keychain, the file dialogs, the window for single sign-on, the terminal window, copying a link or an address, and "Forgot password?", which opens the browser. All its pages were tested without a window.
- A real mail server, directory, identity provider or certificate authority.
- The portal with a real identity provider: the way there from the link, the way back, and the sign-out, where the header `Refresh` leads on.
- The portal with a screen reader, in Firefox and in Safari, and with many people at once: each open page asks four to ten routes every 15 seconds.
- The portal's pages for networks, backups and activity with a real cluster and a real Backup Server. Make a network there and a backup job for a virtual datacenter, let the job run at its time, and compare the runs, the check of the backups and the history of tasks with Proxmox.
- Debian's full list of weaknesses.
- Updates of the app itself. They need a signing key, and other Macs open the app without a warning only with an Apple Developer ID.

## Decide

These came over from the original as they were:

- A cold migration goes on after two minutes although an ESXi host without a license still runs the machine.
- A migration of the type `live` copies a snapshot of the running machine and then turns it off. What the machine writes in between is lost. The app says so before the start, the API does not.
- An identity of single sign-on belongs to its connection, not to its issuer. When a connection gets another issuer that gives someone the same identifier, that person signs in to the old account. Taking the links away at a change would lock out everybody whose address the new issuer does not vouch for.
- Changing your own password under “Users” does not ask for the present one. `POST /api/v1/auth/password` does.
- Members and tenants see the names of Proxmox nodes on their volumes.
- A storage that a Backup Server binding makes works only with port 8007.
- The version check asks GitHub about the original project.
- One Prometheus for several clusters mixes namespaces of the same name when it has no label for the cluster.

This one is ours: a Tenant Admin may change every firewall rule of the own guests that has no mark of ours, also one that you wrote by hand. `docs/install.md` tells providers where a rule belongs that has to stay. If that is not enough, the rules that are there at the update could get a mark, or `vm.firewall` could go out of the built-in role.

## Known limits

- A wall stops a guest from sending with foreign addresses, but not errors of ICMP and packets that fit an open connection, with the newer firewall of Proxmox. Closing that needs a program on each node.
- A guest whose firewall is off but has a rule, or a policy, gets no wall by itself, because that would wake up. So a tenant who may change the firewall can keep its own guest out of the wall. The provider sees such a guest in the list of the virtual datacenter.
- After a rollback to a snapshot with other addresses, the lists of a guest follow within five minutes. Until then it is cut off.
- Replication makes a full copy each time, and there is no automatic way back after an emergency start.
- ProxCenter does not make its database highly available.
- Nodes for migrations from XCP-ng are not prepared by a button.
- Hardware mappings can only be read.
- There is no SPICE viewer. Such guests show their screen over VNC.
- Tenants with virtual datacenters cannot build Kubernetes clusters, and clusters that were built are not in the backup of the configuration.
