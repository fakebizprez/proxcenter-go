# Availability

ProxCenter's closed service measured how long nodes, clusters and guests were up. Its figures are what service level policies are held against. This is our own design for the same job.

## Measuring

- Every minute the server reads the state of each cluster: which nodes are online, whether the cluster has its majority, and which guests run.
- It writes down only changes, with the node a guest was on, and for each cluster the times in which it answered. This stays small, also for years.
- A node is up when it is online. In maintenance of high availability it counts as maintenance.
- A cluster is up when it has its majority.
- A guest is up when it runs. It is down when it does not, also when somebody shut it down on purpose. Planned work belongs in a maintenance window. On a node that is offline a guest is down. Templates are left out.
- When Proxmox says that it does not know the state of a guest or node, the last known state stays.
- Every cluster is measured, from the first minute on. Nothing has to be chosen.

## What is not known

When a cluster does not answer at all, the server cannot tell an outage from a broken network between them. The same goes for the time in which the server itself was off. Such time counts as not measured, neither up nor down. The share of time that was measured stands beside each figure, so that a good figure over little time does not deceive anybody. That a cluster does not answer is also an alert, see `docs/alerts.md`.

## Figures

- Availability is the time up, as a share of the time up and down.
- The time in a maintenance window counts as neither. A window is for a whole cluster, a node with the guests that were on it at the time, one guest, or all guests of a policy.
- A guest counts from when it was first seen until it was deleted.
- A policy counts all its guests together: those that were chosen, and those that have one of its tags or are in one of its pools now.
- What the target allows is the time down that is left over in the period. When it is used up, the policy is missed.
- Figures are exact to a minute.

## Keeping

400 days, unless the settings say otherwise, from 30 days to five years. Deleting a connection deletes its figures.

## Who

- To look: `connection.view` for the cluster or node. Guests need it for the whole connection. Tenants with virtual datacenters do not see this.
- To change policies and windows: also `alerts.manage`.
- To change how long figures are kept and the target of new policies: `admin.settings` in the provider's tenant.
