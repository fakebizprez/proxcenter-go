# History of load

Proxmox keeps curves for one node or guest at a time. It cannot answer which guests used most last week, and it forgets a guest that is deleted. The closed service of ProxCenter kept its own numbers for this. This is our own design, and balancing and reports build on it.

- One Go server reads every cluster every five minutes. It holds the lease `load-log`.
- The table `load_hours` has one row for each node, guest and storage per hour. A reading adds to the row of the current hour, so there is no second job that sums up. A year of a cluster with 100 guests is about a million small rows.
- A row has the sum of the readings and their number, for an average, and the highest reading. A guest that is off adds nothing, so its average is over the time that it ran.
- Traffic and disk work are counters in Proxmox that start at zero with the guest. The server adds the difference between two readings. The first reading after a start of the server therefore counts nothing. A counter that got smaller started again, and counts from zero.
- The Ceph of a cluster is read along with it, into the table `ceph_hours`: how full it is, bytes and operations per second, and how often it complained. A cluster without Ceph has no rows.
- Rows older than 400 days are deleted once a day.
- A storage that all nodes share has one row. Its id is `/name`, and that of another is `node/name`.
- A cluster that does not answer leaves a gap. Nothing is guessed.

People see the load of what they may see otherwise: guests with `vm.view`, nodes with `node.view` storages with `storage.view`, and Ceph with `connection.view`. Members of tenants with virtual datacenters get their own guests only.

Proxmox gives the number of a deleted guest to a later one. The history of a number therefore goes on under the new guest. That is known and accepted: it only tells how busy a guest was.
