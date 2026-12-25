# Known weaknesses of nodes

A node of Proxmox VE is a Debian system. Debian publishes a list of every known weakness (CVE) and says for each release which version of a package fixes it. The server compares that list with what is installed on the nodes. ProxCenter's closed service had a check like this. This is our own.

## How it works

- Once a day, one Go server downloads Debian's list from `security-tracker.debian.org`. The request says nothing about this installation. An administrator of the provider can switch it off, and then nothing is downloaded and nothing is checked.
- Then it asks every node over SSH for its installed packages with their source and version. This only reads. A node that cannot be reached over SSH is not checked, and the page says so.
- Versions are compared by Debian's own rules. A weakness counts when the installed version is older than the one that fixes it, or when Debian has no fix yet.
- What Debian marks as not affected, or as having no effect on security, is left out.
- Only the last result of each node is kept.

## What it does not say

- Proxmox builds its own kernel, QEMU, Ceph and other packages. Debian's list knows nothing about their versions, so they are not judged. The page counts them. Proxmox announces its fixes as ordinary updates, which the page Updates shows.
- It looks at nodes only, and not into guests.
- A weakness in a package does not mean that somebody can use it on this node.

## Who

To look, somebody needs `node.view` for the whole cluster. To check at once, `node.manage`. Tenants with virtual datacenters see nothing, because the nodes belong to the provider.
