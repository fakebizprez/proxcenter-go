# Recovery plans

A recovery plan says how the replicated guests of one cluster start on another: in which groups, how long to wait after each group, and which network becomes which. See `docs/replication.md` for the copies. This is our own design. Nothing here starts by itself.

## The three actions

**Rehearsal.** It clones each copy into a machine with a mark of the rehearsal, takes its network cards out or connects them to an isolated bridge, takes out devices, folders and scripts of the node, because the original may use them, starts the clones group by group, and checks that they run. If wanted it then waits, so that people can look. At the end it stops and deletes what it made, also after a failure. The copies and the sources are not touched, and replication goes on. A bridge counts as isolated when it is a Linux bridge without ports on which the node has no address, because a node with an address may pass packets on. This is checked again before each start. A guest with options for QEMU itself (`args`), or with a mount or network of LXC itself, is not started, because only root on the node can take these out.

**Planned move.** The last group goes first: each source is asked to shut down, never forced, and its start at boot is switched off. Under high availability it gets the state “ignored”. So it cannot come back by itself. Then a last copy is made. Then the copies start in the order of the groups, each only when the source says that the guest is still off. A source that does not answer stops the run. The sources stay, switched off. If somebody gives up in the middle, every source whose copy has not taken over gets its settings back and starts again.

**Emergency start.** The copies start as they are. What changed since the last copy is lost. ProxCenter cannot know that a silent source is off, so the source may still run. Two running copies of a guest answer under the same address and write different data, which nobody can join again. The dialog says so, shows the age of each copy, and asks to type the name of the plan. Before each guest it asks the source cluster once more. It asks again right before the start, and goes back to this question when the guest runs by then. If the guest runs there, the run stops until a person decides. The last steps put the old machines aside: no start at boot and no high availability. They can only work once the source is back, so the run stays open until then.

## Taking over

When a copy takes over, first the database marks the guest as “moved”. From then on replication neither replaces nor deletes this machine. Copies of the guest on other clusters cannot take over any more, until somebody resumes its replication. Then the mark and the tag go away, and the networks are mapped. Once the copy runs, its start at boot is as it was on the source. A copy that nobody starts stays off, also when its node restarts. To go back, make a replication plan and a recovery plan in the other direction. They create a new machine on the old cluster. The old one stays until somebody deletes it.

A copy knows nothing about new addresses. If the other site has other networks, the guests need DHCP or a change inside. For a guest with a wall (`docs/guest-walls.md`) that is not enough: its copy brings the list of its old addresses, so it can use no other one, neither by DHCP nor typed in. Traffic that is blocked stays blocked except to the name servers of the first site. The check of the plan and the takeover say so for each card whose network the plan changes. After the takeover a person switches the wall off, or on anew, on the page “Walls” of the guest. The recovery does not do that by itself, because nobody has said that the guest may do without it.

**A public address stays behind.** It belongs to the first cluster, and later perhaps to somebody else (`docs/public-addresses.md`). Before a copy can start, its public card goes, with its address, its rules and its list, and the private card gets back the way out that it gave up for it. When nobody knows that any more, an alert says so. Right before the start the cards are looked at once more, and a copy with a public card that is not its own stays off. The check of the plan names the guests that lose an address. The way back is the same: whoever returns to the first cluster gets no address there, and its tenant puts it on the new machine. A container whose only card is the public one cannot take over, because its cards are all that it is known by.

## Steps

A run is a list of steps in the database, one for each thing it does to a guest. Every step looks first at how things are, so doing it again is safe: a guest that already runs counts as started.

- **A step fails.** A rehearsal cleans up. A move or an emergency start waits for a person, who can try the step again or leave the guest out.
- **The server stops.** Nobody goes on by itself. After two minutes the run is “interrupted”. A person continues it, one step at a time or all that is left.
- **Somebody ends the run.** A rehearsal cleans up first, and a move puts back what has not moved yet.

One plan has one open run at a time, and no guest is in two open runs.

## What it deletes

Only clones of a rehearsal, with the rules of `docs/replication.md`: the number is in the step, the machine carries the line of this run, and nothing else is ever deleted. A clone may be stopped for this, because the rehearsal started it.

## Who

- To see plans and runs: `automation.view` over the whole tenant and `connection.view` on both clusters.
- To change, start or continue one: `automation.manage` over the whole tenant and `vm.migrate` on both clusters.
- Not for tenants with virtual datacenters.
