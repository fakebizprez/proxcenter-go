# Zones between guests

An administrator puts guests of a cluster into zones, says which zone may talk to which, watches for a while what would be refused, and then enforces it. It uses only the firewall of Proxmox VE 9. Nothing is installed on nodes. This is our own design: ProxCenter's closed service did something like it, and nothing of its insides is known here.

## What a person sets

- A zone has a name and guests, chosen by hand. The form can choose all guests with a tag at once, but the tag is not followed later: who is in a zone changes only when a person says so. A guest is in one zone at most.
- A zone has a list of what may come in: from a zone (also from itself), from a network, or from anywhere, with a protocol and ports. All of it allows. Guests of one zone may not talk to each other unless a line says so.
- A zone is off, watched or enforced. Watched: what nothing allows is logged and let through. Enforced: it is logged and dropped.
- Only what comes in to a guest is filtered. What goes out stays as it is, because it comes in somewhere else, and there it is filtered.

Saving changes nothing in Proxmox. Then the server compares what is set with what Proxmox has, and shows every single change. A person applies exactly that list. If anything has changed since, the list is shown again.

## What it makes in Proxmox

| Object | Name | Holds |
|---|---|---|
| IP set of the cluster | `pcz-…` | the addresses of a zone, if a line of a zone in use names it as a source |
| Security group | `pcz-…` | one ACCEPT for each line of the zone |
| Two rules at the end of each guest | | the group, and a last rule for all that is left |

All of it has a comment that starts with `[pc-microseg]`. Sets and groups count as ours only with both the name and the comment. Nothing without the mark is changed or deleted, not even inside our own sets and groups: it is shown, and somebody has to remove it by hand.

## What it relies on

Read in the source of `pve-firewall`, and not yet proven on a real cluster:

- The rules of a guest are asked from top to bottom, and the first that fits decides. Ours are at the end, so the rules people wrote keep their order and decide first. Both what they allow and what they refuse goes on as before. A new rule goes on top in Proxmox, so it also comes before ours. A new rule of ours is therefore made switched off, moved to the end, and only then switched on.
- An ACCEPT in a group marks the packet, and the guest then accepts it. What the group does not name goes on to the next rule.
- `policy_in` is never touched. A policy of ACCEPT cannot log, `log_level_in` only counts for DROP and REJECT, and neither can carry a mark. Our last rule does the work instead: it fits everything, logs at the level `notice`, and accepts or drops. The policy is never reached while it is there. There is one exception: when a guest with a wall (`docs/guest-walls.md`) leaves a zone that had switched its firewall on, zones set `policy_in` to ACCEPT, see below.
- Watching must not open a guest that was closed. If the firewall of a guest was on already and its policy refuses, the last rule refuses too while the zone is watched.
- Packets of connections that exist are accepted before any rule of a guest. So enforcing cuts no open connection, and refuses the next one.
- DHCP and the neighbor discovery of IPv6 are let through before the rules, unless an option of the guest says otherwise.
- A guest is filtered only when the firewall is on in the cluster, in the options of the guest and on its network card. Nodes take over changes within about ten seconds.
- By default Proxmox logs one line a second for each rule. The log is a sample, not a count.

The guest tells its address itself, so a guest that lies about it could pass for another one. Proxmox has an IP filter against that. This design does not switch it on.

## Firewalls that are off

- **Cluster.** Zones are refused until somebody turns it on, on the page “Firewall”. It is never done from here, because it also applies the rules of the nodes.
- **Guest.** One whose firewall is off, or off on a card, is left out and shown as not protected. A person can choose it in the list of changes, which says what else then takes effect: its own rules, and its policy for what goes out. What was switched on is written down first, in the database and in the comment of the last rule, and is switched off again when the guest leaves its zone. **A guest with a wall** needs its firewall. So it stays on, together with that of its cards, and `policy_in` becomes ACCEPT, so that the guest is as open for what comes in as before. The wall remembers what the zone had switched on, and gives it back when it goes. The list of changes says so.

## Addresses

A set needs the addresses of the guests. They come from, in this order: what a person typed in, the configuration (cloud-init or the container), the addresses given out for virtual datacenters, and what the running guest says (guest agent, or Proxmox for a container), only for its own network cards. Loopback, link-local and multicast addresses do not count. When two guests of different zones claim an address, the stronger source has it, and the page says so. A guest that is off or does not answer keeps the addresses known last.

A guest without a known address would be refused by the other zones. So a zone cannot be enforced while it allows a zone with such a guest. Type the address in, or take the guest out.

A job (lease `zones`) reads the addresses every five minutes and brings the sets up to date. It only adds and deletes entries with our mark in sets with our mark, for guests that a person has applied. It takes out a guest that was deleted, and never puts it back by itself. It does nothing while a run goes on.

## Applying

1. Fill the sets.
2. Add to the groups.
3. Put the group at the end of each guest.
4. Put the last rule at the end of each guest, and then switch its firewall on, if that was chosen.
5. Take what is too much out of the groups and the sets, and delete those nobody needs. Before that all guests are read once more, because a clone brings the rules with it.

So whatever is allowed is there before anything is refused. Taking away goes the other way round: first a firewall that was switched on here goes off, then the last rule, then the group of the guest, then groups and sets.

**Take everything away** does that for all guests of the cluster, and for all that carries the mark, also from an earlier installation. The guests are then reachable as before.

## When something goes wrong

- Each step reads how things are, changes one thing, and reads again. A change carries Proxmox's digest, so it never hits a list that somebody has just changed. After a lost answer it looks, and does not send again.
- A run stops at the first step that fails and says why. **Continue** does that step again. **Close** ends the run, and what was done stays. The next list of changes has what is left.
- When the server stops, the run is shown as interrupted, and waits for a person.
- A guest that moved is found again. One that was deleted is left out.
- What cannot be read, such as a guest on a node that is off, is named. Groups and sets are not deleted until it can be read.
- Somebody may change our objects in Proxmox. The page compares when it opens and shows the difference. Applying puts it right.

## What would be refused

The page reads the firewall logs of the nodes when it is opened, through the code of the page “Firewall”, and picks the lines of our last rules by their level. It leaves out broadcasts. Nothing is collected on the nodes, so there is as much as Proxmox keeps: about a week. A person can turn a line into an allowance.

## Who

- To look: `node.view` for the whole cluster. To change: `node.manage` for the whole cluster.
- The provider and tenants with clusters of their own. Tenants with virtual datacenters get the answer for a page that does not exist.
- Every change and every run is in the audit log.
- A connection cannot be deleted while something of its zones may be in the cluster.

## Limits

- It was built against a stand-in made from the source of `pve-firewall`. No real cluster has run it yet.
- A guest without hotplug for its network gets a changed card, and with it the filter, at its next start.
- A new guest with the number of a deleted one is told apart when its kind differs, or when the job or the page saw in between that the number was free. Otherwise it takes the place of the old one in the zone.
