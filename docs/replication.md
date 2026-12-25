# Replication to another cluster

A plan keeps copies of guests of one cluster on another one. ProxCenter's closed service did this with Ceph and ZFS. This is our own design.

## How a copy gets there

Proxmox VE has no replication between clusters. It has three things that can carry a guest: a backup that the other cluster restores, `zfs send`, and mirroring of Ceph RBD. We start with backups, because they work with every storage, for machines and containers, and only through the API.

Both clusters must reach one backup storage: the same datastore of a Backup Server, or a shared folder such as NFS. For each guest a run does this, one guest after another:

1. It backs the guest up to that storage, while the guest runs. The note of the backup carries the mark of the plan and the run.
2. It looks for that backup on the other cluster. If the mark is not there, the two storages are not the same place, and the run fails.
3. It restores the backup into a new machine with a free number. The restore already sets the mark, switches the start at boot and the protection off, and never overwrites anything.
4. Only then does the new machine become the copy, and the older one is deleted. Until then the older one stays complete.
5. It deletes the older backups of this plan and keeps the newest ones, one unless the plan says more.

## What it costs

- **Time:** each run writes the whole guest on the other side. A guest of 100 GB takes about 10 minutes at 200 MB/s. To a Backup Server only what changed is sent, as long as the guest keeps running. A shared folder gets a full backup each time.
- **Room:** twice the guest on the target while a run lasts, once after it, and the backups.
- **Age:** a copy is as old as the start of its backup. Limits below an hour are for small guests only.

Ceph mirroring and `zfs send` would send only changes on both ways. They need the same storage on both sides and commands over SSH as root. They can become a second way for a plan later, behind the same screens. Not built.

## What people see

- For each guest: the time of the last good copy, how old it is against the limit of the plan, and why the last run failed.
- What is not in the copy: disks that backups leave out, folders of the node, and devices of the node.
- An alert when a copy is older than the limit, or when there is none after that time. It ends by itself.

## Marks

A copy has the tag `proxcenter-copy`, and its notes start with a line that names the plan and the run. The notes and tags of the guest follow. A copy is deleted only when all of this is true:

- the database says that this run made a machine with this number,
- the machine carries the line of this plan and this run,
- it is stopped and not locked, and no recovery uses it.

So another machine that got the number later, or a clone of a copy, is never touched. A run also refuses to replace the copy when the number belongs to a new guest: a machine is known by its UUID, a container by the hardware addresses of its network cards. A guest with neither is not replicated. The deletion does not pass `purge`, so Proxmox refuses it for a copy that someone put under high availability. It does not pass `destroy-unreferenced-disks` either, because another cluster may use the same storage. The same three rules hold for backups, with the mark in their note.

## What it never does by itself

- Start a copy, or stop one that somebody started. A copy that runs stays, and the plan says so.
- Touch the guest it copies, apart from the backup.
- Copy a guest again after a recovery started its copy. The guest is then “moved”, until somebody resumes it.

## When the server stops in the middle

One server works on the plans. It holds the lease `replication`. Each run is a row with its step, its tasks and its numbers, which are stored before the request goes out. A run that nobody follows for two minutes becomes “interrupted”. It is not repeated. Its machine and its backup are deleted by the rules above, once their tasks have ended. The next run comes with the schedule or by hand.

After a lost answer the server looks in the task list of the node for the task of that number, before it goes on or gives up.

## Who

- To see plans: `automation.view` over the whole tenant and `connection.view` on both clusters.
- To change or run one: `automation.manage` over the whole tenant and `vm.migrate` on both clusters.
- A tenant that owns clusters has plans between its own ones. Tenants with virtual datacenters have none.

Deleting a plan leaves its copies and backups, unless asked to delete them too. Then the plan stays until all of them are gone. A machine that took over is no copy any more and always stays, but the backups of its guest go too. The same holds for a guest that leaves a plan. What it leaves behind belongs to nobody then: when the guest comes back, it starts with a new copy, and the old one is never deleted by ProxCenter.
