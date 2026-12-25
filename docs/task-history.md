# History of tasks

A Proxmox node remembers a limited number of finished tasks, and they are gone with the node. ProxCenter therefore keeps its own copy.

- One Go server reads the finished tasks of every node every 15 minutes, with the lease `task-log`, into the table `task_log`. Nothing is changed on a node.
- A reading goes back three days before the newest task in the copy, because Proxmox lists tasks by their start and the copy only has finished ones. A task that ran longer than three days can be missing.
- Copies are kept for 90 days, or for what an administrator of the provider sets, from 7 to 730 days. Older rows are deleted twice a day. When a connection is removed, its rows go too.
- The page "Task history" shows what the nodes remember together with the copy, each task once. When a node does not answer, the page says so, and shows its tasks from the copy.
- Only what is in the list is copied, not the log of a task. That still needs the node.

People see the tasks they could see on the nodes: those of their nodes and guests. Tenants with virtual datacenters get only what the nodes remember, and nothing from the copy. Proxmox gives the number of a deleted guest to a later one, so an old task may belong to another tenant.
