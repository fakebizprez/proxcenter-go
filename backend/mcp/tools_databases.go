package mcp

func init() {
	const asIs = "as it is"
	aDatabase := arg{name: "database", about: "The \"id\" of the database, from list_databases. It is not its name."}
	// Every field has to be there, so that nobody is taken off the list by mistake.
	aChoice := func(missing string) arg {
		return arg{name: "allowed", is: object, optional: true, missing: missing, about: "All that may connect. It replaces the list there is. \"allow\" of an offer says which of these it has.", of: []arg{
			{name: "networks", is: texts, about: "The ids of networks of the virtual datacenter, from list_vdc_networks."},
			{name: "addresses", is: texts, about: "The ids of public addresses of the virtual datacenter."},
			{name: "shared", is: yesNo, about: "Whether every machine behind a shared address of the provider may connect. These can belong to other tenants, so only the password protects the database then."},
		}}
	}
	// The target is read together with what is wanted, and says in words what that does: who
	// the ids of the choice are, who is taken off the list, and what it costs.
	const who = "Who may connect: {data.letsIn|args.allowed}."
	add(
		tool{name: "list_databases", entry: "vdc-databases", foreign: true, list: "data.databases", drop: []string{"data.databases.ca"}, args: []arg{aVDC},
			about: "List the PostgreSQL databases of a virtual datacenter with their state, and in \"offers\" the platforms that can make more: their versions, sizes, limits and prices."},
		tool{name: "get_database", entry: "vdc-database-get", foreign: true, args: []arg{aVDC, aDatabase},
			about: "Show one database: where to connect, with which certificate, who may, its backups, and how far the last work on it is. The password is never here: a person reads it in ProxCenter."},
		tool{name: "create_database", entry: "vdc-database-create", foreign: true, new: true,
			about: "Make a PostgreSQL database from an offer of list_databases. It takes some minutes and costs from then on: look with get_database until its state is ready.",
			args: []arg{aVDC,
				{name: "platform", about: "The \"platform\" of the offer."},
				{name: "name", about: "A name of up to 40 small letters, digits and hyphens that starts with a letter."},
				{name: "version", about: "One of the versions of the offer, such as 18."},
				{name: "size", about: "The name of one of the sizes of the offer."},
				{name: "storage_gb", at: "storageGb", is: number, about: "The storage in GiB, from 5 to 16384. It can grow later, and never gets smaller."},
				{name: "instances", is: number, about: "One, or three for a database that goes on when a server is lost. Three cost three times as much."},
				aChoice("nobody")},
			asks: &asks{look: "vdc-databases", with: []string{"platform", "name", "version", "size", "storage_gb", "instances", "allowed"}, same: []string{"data.letsIn", "data.order"},
				says: `Make the PostgreSQL {args.version} database "{args.name}" on the platform "{data.order.platform}" ({args.platform}), with the size {args.size}, {args.storage_gb} GiB of storage and this number of instances: {args.instances}. ` +
					`Storage never gets smaller again. ` + who + ` It costs from when it is ready until it is deleted: {data.order.costs|no price is shown here}.`}},
		tool{name: "change_database", entry: "vdc-database-update", foreign: true,
			about: "Change one thing about a database: who may connect, its size, storage, number of instances or version. It goes on after the answer: look with get_database.",
			args: []arg{aVDC, aDatabase,
				aChoice(asIs),
				{name: "size", optional: true, missing: asIs, about: "The name of another size of its offer. The database restarts."},
				{name: "storage_gb", at: "storageGb", is: number, optional: true, missing: asIs, about: "The whole new storage in GiB. It never gets smaller."},
				{name: "instances", is: number, optional: true, missing: asIs, about: "One or three."},
				{name: "newer_version", at: "image", optional: true, missing: asIs, about: "The \"newer\" that get_database shows. The database restarts."}},
			asks: &asks{look: "vdc-database-get", with: []string{"allowed", "size", "storage_gb", "instances", "newer_version"},
				same: []string{"data.id", "data.name", "data.has", "data.size", "data.storageGb", "data.instances", "data.version", "data.allowed.networks", "data.allowed.addresses", "data.allowed.shared", "data.letsIn", "data.change"},
				says: `Change the database "{data.name}" ({args.database}). It has the size {data.has.size.name}, {data.storageGb} GiB of storage, the version {data.version}, and this number of instances: {data.has.instances}. Its state is {data.state}. What is wrong with it: {data.problem|nothing}. ` +
					`Size: {args.size}. Storage in GiB: {args.storage_gb}. Version: {args.newer_version}. Instances: {args.instances}. ` + who + ` Taken off that list: {data.change.takenOff|nobody}. Left of an earlier change: {data.change.left|nothing}. ` +
					`Another size or version restarts it. Storage never gets smaller again. What it costs: {data.change.costs|no price is shown here}.`}},
		tool{name: "delete_database", entry: "vdc-database-delete", foreign: true, args: []arg{aVDC, aDatabase},
			about: "Delete a database with its disks. It takes a last backup first, and the backups stay for some days, unless it was never ready. What is written after that backup is lost, so stop what uses the database before.",
			asks: &asks{look: "vdc-database-get", same: []string{"data.id", "data.name", "data.keptUntil", "data.deletion"}, send: map[string]string{"name": "data.name"},
				says: `Delete the database "{data.name}" ({args.database}) with its disks. Nobody can connect any more. What becomes of its data: {data.deletion}.`}},
	)
	without("its answer is a password", "vdc-database-password-show", "vdc-database-password-reset")
	without("they are the only copy of a deleted database", "vdc-database-backups-delete")
	without("a person looks at work that stopped, and at the backups", "vdc-database-continue", "vdc-database-backups", "vdc-database-backup-create")
}
