# What was changed in the clusters

The audit log knows what people did in this program. It knows nothing of what somebody changes in the web interface of Proxmox or in a shell. ProxCenter's closed service kept a journal of that. This is our own.

## How it works

- One Go server reads the configuration of every cluster every ten minutes, under the lease `change-log`, and compares it with what it read before. Every difference is a line in the log.
- It reads: guests with their firewall rules, storages, pools, backup jobs, high availability, the options of the datacenter, its firewall (options, rules, groups, aliases, sets), users, groups, roles and permissions, and the network and name servers of each node.
- The first reading of each of these only remembers. So does the first reading after a right was given to the API token.
- What cannot be read is left as it was. A guest or a node counts as deleted only when the cluster answers and no longer lists it.
- A line has the time of the reading that found it and of the one before: the change happened between them. Two changes to one value within ten minutes show as one, and a change that is taken back within ten minutes shows as none.
- A rule of a firewall and a permission have no name in Proxmox. A changed one shows as one that went and one that came. Their order is not watched.

## Who did it

Proxmox does not say who changed a value. The line names the users whose tasks ran on that guest between the two readings. That is a hint and no proof, and it is often empty.

## Secrets

The text of notes, SSH keys, passwords and keys is not kept, only a fingerprint, so the log says that they changed and not how. Proxmox itself never returns passwords of guests and storages.

A deleted guest keeps its last configuration in the log. That helps to build it again.

## Who may read it

Lines show for clusters that somebody may see as a whole (`connection.view`). Tenants with virtual datacenters see none, because the log tells about their neighbors. Lines older than 180 days are deleted.
