# Restore drills

A backup is proven when a machine made from it has started. A drill restores a backup into a temporary machine, starts it without a network, checks that it runs, writes down the result and deletes the machine. This is our own design.

## What happens

1. The drill takes the newest backup of the guest on the chosen storage. If the guest still exists, the backup must be of the same machine, because clusters that share a Backup Server can use a number twice.
2. It looks whether the node has enough free memory. If not, the drill fails before anything is made.
3. It restores the backup into a new machine with a free number, new addresses on its cards and a mark. It never overwrites anything.
4. It takes out all network cards and discs, and also devices, folders and scripts of the node, because the original may use them. The machine has not run until then. A guest with options for QEMU itself (`args`), or with a mount or network of LXC itself, is not started, because only root on the node can take these out.
5. It starts the machine. The backup is proven when the guest agent answers, or when the machine ran for the set time without stopping. The page says which of the two it was. A machine can run and still show an error on its screen, so there is a picture of it when the node can be reached over SSH.
6. It stops the machine and deletes it.

## When

By hand for one guest, or by a plan with a schedule. A plan names guests, or takes all that have a backup on the storage. Templates are left out, because they never start. It can take a few of them each time. Then those whose last proof is oldest come first, so over time every guest gets its turn. Drills of one server run one after another.

The page shows every guest with the time of its last proven backup, and what went wrong in the last drill. An alert opens when the last drill of a guest failed, and ends with the next one that works.

## What it deletes

Only its temporary machine: the number is in the row of the drill, and the machine carries the line of this drill in its notes. Another machine with that number is never touched. If the machine cannot be deleted, the drill keeps its result, says that something was left, and offers to try again. Backups are only read.

## When the server stops in the middle

One server runs the drills. It holds the lease `drills`. A drill that nobody follows for two minutes becomes “interrupted” and counts as no proof. It is not repeated. Its machine is deleted by the rule above, once the restore has ended.

## Who

The provider only.

- To see results: `backup.view` over the whole tenant.
- To start, plan or clean up: `vm.backup` and `backup.restore` on the node, and `backup.view` on the cluster.

## Left out

Drills on another cluster than the one that has the storage, and checks of a service inside the guest, such as a web page.
