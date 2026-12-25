# Incidents

An incident is the record of something that went wrong: when it began and ended, which alerts belong to it, what people found out and did, and what is left to do. ProxCenter's closed service kept such a register. This is our own, and it is only a register: an incident starts, ends and changes nothing by itself.

- Somebody makes an incident, from one or more alerts or from nothing. From alerts it takes the beginning of the first one and the worst severity.
- It keeps a copy of the text and the times of its alerts, so it can still be read when the alerts are deleted. Until then it shows how they are now.
- People add notes and tasks. A note is changed by its author only. A task is done or not, and says who did it. What happened to the incident itself, such as that it was solved or that an alert was added, is noted by the server and cannot be changed.
- It is open until somebody says that it is solved. That can be taken back. Cause and effect can be written down at any time, also later.
- Beside it, the server shows what else happened from two hours before its beginning until its end: nodes, clusters and guests that were down, from `docs/availability.md`, what was changed in the clusters, from `docs/changes.md`, and what people did in this program, from the audit log. The first two show for the clusters that the reader may see (`connection.view`), and the last only to those who may read the audit log.
- Deleting an incident deletes its notes and tasks. The alerts stay.

## Who

Incidents belong to a tenant. To look, somebody needs `alerts.view` for the whole tenant, because an incident can name anything in it. To make and change them, `alerts.manage` for the whole tenant. To delete one, or the note of somebody else, also `admin.settings`. Every change is in the audit log.
