package mcp

// ofGuest is the question before a change to a guest: its name, and that its
// configuration is still the one the person was asked about.
func ofGuest(says string) *asks {
	return &asks{look: guestEntry, same: []string{"data.digest", "data.name", "data.hostname", "movedTo"}, says: says}
}

const (
	guestEntry = "vm-config-get"
	theGuest   = `"{data.name|data.hostname}" ({args.guest})`
)

// Why the answer to a change has no text of others.
const (
	aTask = "it names a task of Proxmox"
	done  = "it only says that it is done"
)

func power(action string) map[string]any { return map[string]any{"action": action} }

func init() {
	aSnapshot := arg{name: "snapshot", about: "The name of the snapshot, from list_snapshots."}
	tagging := ofGuest(`Change the tags of ` + theGuest + ` from "{data.tags|none}" to "{args.tags}". A role can belong to a tag, so this can decide who sees, changes and deletes the guest.`)
	tagging.send = map[string]string{"baseTags": "data.tags"} // the route keeps what others add meanwhile
	add(
		tool{name: "list_guests", entry: "vms-list", foreign: true, list: "data.vms",
			about: "List the virtual machines and containers this token can see, with their state, node, use and addresses. The \"id\" of each names it for the other tools.",
			args:  []arg{{name: "connection", at: "connId", optional: true, about: "Only the guests of this connection. Its id is the \"connId\" of a guest."}}},
		tool{name: "get_guest", entry: "vm-config-get", foreign: true, args: []arg{aGuest},
			about: "Show the configuration of one guest: processors, memory, disks, network cards and the changes that wait for its next start."},
		tool{name: "get_guest_status", entry: "vm-status", foreign: true, args: []arg{aGuest},
			about: "Show whether one guest runs, for how long, and how busy it is."},
		tool{name: "get_guest_notes", entry: "vm-notes-get", foreign: true, args: []arg{aGuest}, drop: []string{"data.hasSecret", "data.secret", "data.secureAllowed"},
			about: "Read the notes of one guest. Notes that are sealed are not shown."},
		tool{name: "list_snapshots", entry: "vm-snapshots-list", foreign: true, list: "data.snapshots", args: []arg{aGuest},
			about: "List the snapshots of one guest, the newest first."},
		tool{name: "list_guest_tasks", entry: "vm-tasks-list", foreign: true, list: "data.tasks", args: []arg{aGuest},
			about: "List the last tasks of one guest, such as starts, backups and migrations, and how they ended."},
		tool{name: "get_guest_firewall", entry: "fw-vm-get", foreign: true, args: []arg{aGuest},
			about: "Show the firewall of one guest: its options and its rules."},

		tool{name: "start_guest", entry: "vm-power", plain: aTask, fixed: power("start"), args: []arg{aGuest},
			about: "Start a guest that is stopped. The answer names a task, which get_task follows.", harmless: "nothing that runs is touched"},
		tool{name: "shut_down_guest", entry: "vm-power", plain: aTask, fixed: power("shutdown"), args: []arg{aGuest},
			about: "Ask the system of a guest to shut down. What runs in it ends.", asks: ofGuest("Shut down " + theGuest + ".")},
		tool{name: "reboot_guest", entry: "vm-power", plain: aTask, fixed: power("reboot"), args: []arg{aGuest},
			about: "Restart a guest through its own system. Changes that wait for a restart take effect.", asks: ofGuest("Restart " + theGuest + ".")},
		tool{name: "stop_guest", entry: "vm-power", plain: aTask, fixed: power("stop"), args: []arg{aGuest},
			about: "Switch a guest off at once, as if its power went away. It can lose data, so try shut_down_guest first.", asks: ofGuest("Switch off " + theGuest + " at once, without shutting it down.")},
		tool{name: "create_snapshot", entry: "vm-snapshot-create", plain: aTask, new: true, noKey: "its name refuses a second one",
			about: "Take a snapshot of a guest, to roll back to later.", harmless: "the guest stays as it is",
			args: []arg{aGuest,
				{name: "name", about: "A name of letters, digits, - and _."},
				{name: "description", optional: true, about: "What it is for."},
				{name: "memory", at: "vmstate", is: yesNo, optional: true, onlyOn: "qemu", about: "Also keep the memory of a virtual machine that runs."}}},
		tool{name: "delete_snapshot", entry: "vm-snapshot-delete", plain: aTask, args: []arg{aGuest, {name: "snapshot", at: "name", about: aSnapshot.about}},
			about: "Delete a snapshot of a guest. The guest stays as it is, but nobody can go back to that state.", asks: ofGuest(`Delete the snapshot "{args.snapshot}" of ` + theGuest + ".")},
		tool{name: "roll_back_snapshot", entry: "vm-snapshot-rollback", plain: aTask, args: []arg{aGuest, {name: "snapshot", at: "snapname", about: aSnapshot.about}},
			about: "Put a guest back into the state of a snapshot. Everything that changed in it since then is lost. A guest that runs is switched off.",
			asks:  ofGuest(`Put ` + theGuest + ` back into the state of the snapshot "{args.snapshot}". What changed since then is lost. If it runs, it is switched off, and starts again by itself only when the snapshot has its memory.`)},
		tool{name: "change_guest", entry: "vm-config-update", plain: aTask, harmless: "it changes names and sizes, which can be changed back",
			about: "Change the name, processors or memory of a guest, or whether it starts with its node. Give only what should change. A guest that runs takes some of it only at its next start.",
			args: []arg{aGuest,
				{name: "name", optional: true, onlyOn: "qemu", about: "The new name of a virtual machine."},
				{name: "hostname", optional: true, onlyOn: "lxc", about: "The new name of a container."},
				{name: "cores", is: number, optional: true, about: "Processor cores, for each socket of a virtual machine."},
				{name: "memory", is: number, optional: true, about: "Memory in MiB."},
				{name: "start_with_node", at: "onboot", is: flag, optional: true, about: "Whether it starts when its node starts."}}},
		tool{name: "set_guest_tags", entry: "vm-config-update", foreign: true, asks: tagging,
			about: "Change the tags of a guest. A role can belong to a tag, so this can decide who sees, changes and deletes the guest.",
			args: []arg{aGuest,
				{name: "tags", missing: "none", about: "All the tags it should have, separated by semicolons. They replace those it has, and an empty text takes all away."}}},
		tool{name: "grow_disk", entry: "vm-disk-resize", plain: aTask, harmless: "nothing on the disk changes",
			about: "Make a disk of a guest larger. It cannot be made smaller again, and the system in the guest must take the new room into use.",
			drop:  []string{"message"}, // it takes the new size for the difference
			args: []arg{aGuest,
				{name: "disk", about: "The name of the disk in the configuration, such as scsi0."},
				// Not how much larger: the same call sent again would do it twice.
				{name: "to", at: "size", is: size, about: "Its whole new size with the unit, such as 50G. get_guest shows the size it has."}}},
		tool{name: "migrate_guest", entry: "vm-migrate", plain: aTask,
			about: "Move a guest to another node of its cluster. A virtual machine that runs goes on running, and a container is stopped and started again.",
			asks:  ofGuest("Move " + theGuest + ` to the node "{args.node}", also if it runs: {args.live}. During the move a virtual machine goes on running, and a container is stopped and started again. Storage there: {args.storage}.`),
			args: []arg{aGuest,
				{name: "node", at: "target", about: "The node to move it to."},
				{name: "live", at: "online", is: yesNo, optional: true, missing: "yes", about: "Whether it also moves when it runs. Yes when missing."},
				{name: "storage", at: "targetstorage", optional: true, missing: "the same", about: "The storage for its disks there, when they are on a storage only its node has."}}},
		tool{name: "delete_guest", entry: "vm-delete", plain: aTask, args: []arg{aGuest},
			about: "Delete a guest that is stopped, with its disks. This cannot be undone.", asks: ofGuest("Delete " + theGuest + ", with its disks. This cannot be undone.")},
		tool{name: "back_up_guest", entry: "vm-backup-now", plain: aTask, new: true, noKey: "a second call makes a second backup, and the tool says so",
			about: "Back up a guest now, while it goes on running. A second call makes a second backup, so look with list_guest_tasks after a lost answer.", harmless: "it only adds a backup",
			fixed: map[string]any{"mode": "snapshot"},
			args: []arg{aGuest,
				{name: "storage", about: "The storage for the backup, from list_storage. Its content must have \"backup\"."},
				{name: "notes", optional: true, about: "A note for the backup."}}},
	)
	without("not there yet: an agent has the notes, the state and the disks of a guest in other tools, or no use for it",
		"vm-unlock-get", "vm-snapshot-update", "vm-notes-update", "vm-disk-move")
	without("it cannot be undone and is rarely wanted, so a person does it", "vm-template", "vm-unlock")
	without("it opens or closes the network of a guest. Walls are for that",
		"fw-vm-rule-create", "fw-vm-options-update", "fw-vm-rule-update", "fw-vm-rule-delete", "fw-vm-nic-firewall-update")
	without("it sends a guest and its data to another cluster",
		"vm-remote-migrate", "vm-remote-migrate-check", "vm-remote-migrate-prepare-get", "vm-remote-migrate-prepare", "vm-remote-migrate-shared-storage", "vm-remote-migrate-handover")
}
