# Balancing

ProxCenter's closed service moved guests between nodes by itself. Ours only recommends. A person applies each move, and it goes through the usual route, with the rights, checks and audit row of any other move. Acting alone comes only after a trial on the real cluster, as `strategy.md` says.

## When a cluster is out of balance

- The server looks at the average since the start of the hour before last, from `docs/load.md`, and at who is where now. A guest that started since counts with its load of now.
- It compares the share of memory in use on each node that is online and not in maintenance, and the share of processor time.
- A cluster is out of balance when the fullest node is 15 points or more above the emptiest one, and is itself above 40 percent. Below that, moving something costs more than it helps.
- Three readings of each node are needed. Without them, as on a new server, it says so and recommends nothing.

## Which moves

- A move takes a guest from the fullest node to another. The planner tries each guest there with each other node, and picks the pair that leaves the smallest difference. A move must make the difference smaller by 3 points or more.
- No move may bring its target above 80 percent of memory or processor.
- Then the planner supposes that the move was done, and looks again. It recommends five moves at most for each cluster.
- Only running virtual machines move. A container restarts when it moves, so it is never recommended.
- Proxmox has the last word on each move. Its own check of a migration names the nodes that are allowed, the disks that are local and the devices that are tied to a node. A guest with local disks or devices is left out. High-availability rules, such as guests that must stay apart, are in that check too.
- Proxmox does not check networks. A guest with a public address, also a machine of a balancer, never goes to a node that lacked the network of that address at the last look (`docs/public-addresses.md`).

## Emptying a node

The same planner says where each guest of a node would go, for maintenance. Here every running guest has to leave, so differences do not matter, and each goes to the node that is then least full. What cannot move is listed with the reason. Containers are in this plan, with the note that they restart, and so are guests with local disks, with the note that these are copied. What is off stays, because it does not mind.

## Who

Everyone with `automation.view`, `node.view` and `vm.view` over the whole tenant, for the clusters that the tenant owns. Tenants with virtual datacenters do not see it, because nodes belong to the provider. To apply a move somebody needs `vm.migrate` on the guest.
