# Updating a cluster node by node

A run takes the nodes of one cluster in the order somebody gave, one at a time. It empties a node, installs its updates, restarts it when that is needed, waits until the cluster is healthy, and brings the guests back. Somebody starts it, and it stops at the first thing that is not as it should be. A run can also only empty one node, for work on its hardware, and bring it back later.

This is our own design. ProxCenter's closed service did the same job, and nothing of it is known here.

## What happens to a node

1. **Checks.** All other nodes are online, the cluster has its majority, no other node is in maintenance, and all data in Ceph is healthy. The server reaches the node over SSH and it is the right machine. The list of packages is read anew. Without updates and with nothing to restart for, the node is done. An update to a new main version of Proxmox is refused, because it needs Proxmox's own guide.
2. **Emptying.** The connection must be able to see every guest of the node (`VM.Audit`), or a hidden one would go down with it. The node itself is asked over SSH which guests run on it, now and right before a restart. When high availability has guests, the node goes into maintenance, and high availability moves its guests away. The other running guests move one after another, to where the plan in `docs/balancing.md` puts them. Virtual machines keep running and containers restart. Before the first move the run looks whether every guest can leave. One that cannot is shut down only when this was chosen at the start. Otherwise the run stops, and nothing has moved. Guests of high availability are never shut down by a run. A node without the network of a public address takes no guest that has one, in the plan and once more right before the move. Where high availability brings its guests is its own choice, and it does not know these networks: give such a guest a rule there for the nodes that have it.
3. **Ceph.** Ceph must say that the disks of the node may stop. Then `noout` is set for this node, so that Ceph does not copy its data elsewhere.
4. **Updates.** The node installs its updates by itself, in the background, and the server reads its log. A lost connection or a stopped server does not stop it.
5. **Restart.** Only when the node needs one, only when no guest runs on it, and only when the other nodes keep the majority. A cluster of two nodes without a third vote has none then. A third vote counts when the node that answers the connection reaches it. Proxmox does not say whether the other node does too. It is refused while high availability has guests, because the other node would restart too. Without high availability it needs a choice at the start.
6. **Health.** The node is back, its disks in Ceph run, `noout` is taken away again, and the data in Ceph is whole.
7. **Return.** Maintenance ends. Guests that were shut down start again. Guests that were moved come back, unless this was not wanted.

After the first node the run waits for somebody to look at it, unless something else was chosen: after each node, or never.

## A Backup Server

A run can also update one Proxmox Backup Server. It has the same log, the same decisions and the same way to continue.

1. The machine that answers over SSH must be the server at the address of the connection. Both must say that they have run for the same time. A connection through a proxy has no such address, so it cannot be updated from here.
2. The list of packages is read anew. A new main version is refused.
3. The run waits up to an hour until no backup, restore, check or other task runs. Then the server installs its updates.
4. When the server needs a restart and this was chosen, the run waits again until nothing runs, and restarts it once.
5. At the end every datastore must be usable.

Backups that begin during the restart fail, and Proxmox tries them at their next time. Choose an hour without backups. Ending such a run only closes it, because it sets nothing that would have to be taken back.

## When something goes wrong

- The run stops where it is, says why, and touches no other node. The node stays as it is, for instance in maintenance.
- **Continue** goes on with the step that failed. Each step first looks at how things are, so nothing is done twice: a guest that has left is not moved again, and a node that has restarted does not restart again.
- **Stop** lets the node in work finish, and starts no other.
- **End** is for a run that stands still. It takes back what the run did to its node: `noout`, maintenance, and the guests that were moved or shut down. It never takes back updates. When the node is off, this is not possible. The run can then be closed as it is, and says what is left to do by hand. When taking back fails, Continue tries it again, and installs nothing any more. A guest that was deleted or moved meanwhile is left out.
- When the server stops, the run is marked as interrupted, and waits for somebody to continue it. It never goes on by itself.

What a run set is written down before it is done, and only that is ever taken back. A guest is brought back only when it still runs where the run put it.

## Limits

One run for each cluster. A move may take four hours, the updates of a node two, a restart half an hour, and Ceph an hour to heal.

## Who

- To look: `automation.view`, `node.view` and `vm.view` over the whole tenant.
- To start, continue, stop and end: also `automation.execute`, `node.manage` and `vm.migrate` for the connection, and `vm.start` and `vm.stop` when guests may be shut down.
- For a Backup Server: `automation.execute` and `node.manage` for its connection.
- Tenants with virtual datacenters never see this, because the nodes belong to the provider.

Every start and decision is in the audit log. What the run does itself is in its own log.
