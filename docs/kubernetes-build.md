# Building and changing Kubernetes clusters

ProxCenter's closed service installed Helm charts and add-ons, built k3s clusters and looked after them. This is our own design for that. What only reads a cluster is not here: it was ported before.

## Runs

Everything here that takes longer than a request is a run: a row in `k8s_runs`, its steps in `k8s_run_steps` and its log in `k8s_run_lines`. `backend/k8sruns` does this for all of them.

- One run at a time holds a lock, such as “the machines of this cluster” or “this release”. A second one is refused while it works.
- A step first looks at what is there, and does only what is missing. So a run that failed or was stopped can be continued: steps that are done are skipped, and the one it stopped in looks again.
- When the server stops, the run is shown as interrupted at the next start. It never goes on by itself. Someone with the right to start it continues it or undoes it.
- A Helm run cannot be continued, because Helm keeps its own state in the cluster. The release then shows as unfinished, and is rolled back, upgraded or uninstalled.
- Secrets of a run are encrypted in its row and deleted when it is done. Every line of the log and every error goes through a filter that replaces the secrets the run knows.

## Helm

**The Helm library, not manifests of our own.** Charts depend on hooks, on conditions of subcharts, on the check of values against a schema, on CRDs that go first, and on a merge with what others changed. Writing that again would be more code than all of this feature, and each difference would break somebody's chart. A release that the library makes is also one that `helm` on a laptop can read and roll back. The price: `go.mod` grows from 11 to 122 indirect modules, and the server from 36 MB to 97 MB. Taking only the templates from it would have added about 25 MB and none of the above.

The library never opens a connection by itself:

- It reaches the cluster through the client of `backend/k8s`, so with the same address check, certificate and identity. A member of a project acts as themselves, and the cluster refuses what their role does not allow.
- The server downloads charts with a client that refuses private, loopback and link-local addresses at the moment it connects, and follows `HTTPS_PROXY` and `NO_PROXY`. A chart may be 20 MB at most, 100 MB unpacked.
- Charts come only from repositories that are on Artifact Hub. The browser names a repository, a chart and a version, never an address.
- Rendering cannot look up names in DNS.

**Who.** `k8s.manage` on the cluster, or in the project that owns the namespace. Nobody can touch `csi-proxmox`, `metallb-system`, `kyverno` or the Velero of ProxCenter with these routes, because the add-ons own them.

**What the user saw is what runs.** Looking at a chart answers the digest of the package. Install and upgrade send it back, and another package under the same version is refused.

**Secrets.** Values of a release show masked. When an upgrade sends a mask back, the server puts in the value of the current release, and only at the place where the release has that mask. A mask anywhere else is refused with its place.

## Add-ons

The Proxmox CSI driver, MetalLB, Kyverno, Velero and what serves databases, each at a version fixed in the program with the digest of its chart. Installing is a run: check, prepare, chart, wait, finish.

- An install that ProxCenter did not make is shown and never touched. A namespace that belongs to a project is not taken.
- **CSI driver.** The run makes a Proxmox user, `pxc-csi-…@pve`, without a password, so that nobody can sign in as it, one token with separate rights, and the role `PxcCsi` with exactly `Datastore.Allocate`, `Datastore.AllocateSpace`, `Datastore.Audit`, `VM.Audit` and `VM.Config.Disk`. The rights hold on the chosen storages and the machines of this cluster only. It needs `connection.manage`. A role with this name and other rights is refused, not changed, and so is a user that ProxCenter has no record of. When only the name of a node says which machine it is, the user confirms the machine first, because whoever writes to a cluster can name a node like any guest. When the account of the connection may not make the user, the log has the commands for an administrator, and the driver takes the token they print. The driver checks no certificate of a private authority, because its version cannot.
- Uninstalling the driver is refused while the cluster has volumes of it. The user goes only after the chart is gone.
- **MetalLB** gets one range. It may not hold the address of a node, the API server or the gateway.
- **Kyverno** goes with ProxCenter's own policies first. Its webhooks are removed last, so that nothing blocks the cluster. If the uninstall fails, the policies come back.
- **Velero** writes under the folder of its cluster in the chosen S3 target. Its keys are in a Secret, not in the release. A changed target goes to the cluster at once. Uninstalling leaves every backup in the bucket.
- **Databases** (`databases`): the operator CloudNativePG with its backup plugin, both in `cnpg-system`, see `docs/databases.md`. Only the provider has it, in its own clusters. It needs MetalLB, and gets addresses of its own from it: a range that MetalLB gives to nothing else, or a pool of a MetalLB that others installed. It is refused while someone else's operator or database is in the cluster. MetalLB cannot be uninstalled before it. A new range must hold every address that a database has. Uninstalling is refused while the cluster has any database, and leaves the kinds of the operator, because all databases would go with them.
- The namespace of an add-on stays when it goes, because something else may be in it.

## Building a cluster

The form asks for a Proxmox connection, a node for each machine or a list to spread over, a storage, a bridge with an optional VLAN, fixed addresses, sizes, and the version of k3s.

1. **Check**: names, numbers and addresses are free, the storages exist, nothing answers on the addresses.
2. **Image**: each Proxmox node downloads the Ubuntu cloud image to a storage for imports. Proxmox checks its SHA-256, which is fixed in the program (`backend/cloudimage`, which load balancers use too).
3. **Machines**: before each creation the run stores a random identifier (the SMBIOS UUID) and gives it to the new machine. It is the proof that the run made it. Machines carry the tags `proxcenter` and the name of the cluster, as the removal of a cluster expects.
4. **First boot**: the server signs in with an SSH key made for this cluster. The host key is made by the server too and given to the machine with cloud-init, so the first connection is already checked. That needs SSH access to the Proxmox node and a storage for snippets, because Proxmox has no other way in. Without them the form says so, and the first key is trusted only if the user agrees. From then on it is pinned. The file with the host key is deleted from the node once the machine has it. An SSH account of the node that is not root needs `sudo` for `sh` and `rm` for that.
5. **k3s**: each machine downloads the program from the k3s release and compares it with the checksum that the server read. No script from the internet runs. The configuration with the join token goes in as input to a file only root can read. Three or five servers get a shared address with kube-vip.
6. **Register**: the server reads the kubeconfig over SSH, makes a service account for itself, and stores the cluster. The chosen add-ons are then installed as runs of their own.

**Undo** goes backwards and deletes a machine only when its number, its name and its identifier are the ones the run stored. A creation without an answer is looked up by the identifier. What does not match is left and named in the log. The image stays, because other clusters use it.

**Who.** `k8s.provision` over the whole tenant, with `vm.create` on the connection, and `vm.delete` to undo. Tenants with virtual datacenters cannot build clusters yet, because the network and the quota of those need their own rules.

## Workers, versions and etcd

These work only for clusters that ProxCenter built, and only one of them at a time. All need `k8s.manage` on the cluster. What changes machines or their software also needs `k8s.provision` over the whole tenant. Looking at workers and versions needs `k8s.view` and reads only.

- **Add workers**: up to five at a time, with the same steps as a new cluster.
- **Remove a worker**: it is drained, deleted from Kubernetes, and then its machine goes. That needs `vm.delete` and the name of the worker typed. Volumes on the machine itself are lost, and the question says so. The drain respects disruption budgets and fails after ten minutes. A pod that nothing would start again stops it, because it would be lost.
- **Upgrade k3s**: servers first, one at a time, then workers. Each is cordoned, drained, upgraded and must be ready with the new version within ten minutes. The first failure stops the run, and that node stays cordoned. A version is at most one minor step ahead. A snapshot of etcd is taken first. A node that someone had cordoned before stays so.
- **Snapshots of etcd**: on a schedule by k3s itself, or at once. They stay on the servers, and go to an S3 target when one is chosen. The key of the target is in a Secret of the cluster, so choosing one needs `k8s.manage` over the whole tenant. Deleting a snapshot needs `backup.delete` and its name typed.
- **Restore a snapshot**: needs `backup.restore`, the name of the cluster typed, and the password and second factor of the user. Everything that changed since the snapshot is lost. All servers stop, the first starts from the snapshot, the others join again with empty databases.
- **Rebuild**: destroys all machines of the cluster and makes them again with the same names, numbers and addresses, from a snapshot in S3. It asks for the same, and `vm.create` and `vm.delete`. The snapshot is read from the bucket to its end, and must begin as one, before the first machine goes. If the run fails after that, the machines are gone and continuing it is the way back. Volumes on the machines are lost. Those of the CSI driver stay.

## Removing a cluster

That is a request and not a run, as it was before. It is refused while a run works on the cluster. With its machines, it also takes those that a failed run left, and each must have the identifier that was stored for it. Without its machines, ProxCenter forgets the SSH key it made for them. Only a key that the user gave opens them then.

## All clusters at once

`GET /api/v1/k8s/fleet` answers problems and numbers of all clusters that the user may see in full, and `/fleet/search` finds objects by name. The server asks each cluster and keeps the answer for 30 seconds. A cluster that does not answer within ten seconds is named, and the others show.

## Never by itself

Nothing here starts without a person. No run repeats a creation, a deletion or a restore whose outcome it does not know: it looks first, and stops when it cannot tell. Reading never changes anything, neither in a cluster nor in Proxmox.

## Paths

These routes keep the clean paths under `/api/v1/k8s/clusters` that Node had, because API tokens are limited to them by name. The answers are new. Runs are under `/api/v1/k8s/runs`.

## In the app

Clusters are built from the list of clusters. A cluster has its machines, version, add-ons and work under "Cluster", charts under "Applications", and Velero and etcd under "Copies". "Problems" and "Work on clusters" cover all clusters. The dialog of a run shows its steps and log, and closing it stops nothing.
