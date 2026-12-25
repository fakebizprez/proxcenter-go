# Services and filesystems of Ceph

The old interface made monitors, managers, OSDs and pools. It had no metadata servers, no filesystems, and no way to remove a monitor or manager. The server now has these, for the native app. All of it goes through the API of Proxmox, never over SSH, and needs `storage.admin`: on the node for its services, on the cluster for filesystems. Every change is audited.

- `GET nodes/{node}/ceph/safety?service=osd.3&action=destroy` says what Ceph itself thinks, in its own words. No answer counts as unsafe. Ceph has no opinion on managers, so the server counts the others that run.
- `POST nodes/{node}/ceph/mds` makes a metadata server.
- `DELETE nodes/{node}/ceph/service/{service}` destroys a monitor, manager or metadata server that is on this node. Ceph is asked first. A caller may insist with `force=1` on a manager or metadata server, whose loss loses no data, but never on a monitor.
- `GET` and `POST ceph/filesystems` list and make filesystems, with their two pools.
- `DELETE ceph/filesystems/{fs}` destroys a filesystem **with everything in it**. It is refused while a storage of this cluster that is switched on uses it. The pools and the entries of the storages stay unless `removePools=1` and `removeStorages=1` ask for them. Another cluster that uses the same Ceph is not seen. Proxmox versions without this call answer that it must be done on a node.

Proxmox runs each change as a task of its own. If ProxCenter stops meanwhile, the task goes on and is seen in the task list. ProxCenter repeats and undoes nothing.
