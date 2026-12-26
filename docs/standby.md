# A second server that stands by

One ProxCenter server is in charge. Others can stand by and take over when it goes away. They need the same PostgreSQL database and the same settings, above all `APP_SECRET`, `NEXTAUTH_SECRET` and the keys for stored secrets.

## Why only one is in charge

Two servers that both work would have to share everything that is in memory today, such as the room held in a virtual datacenter, running migrations and the locks on source machines. A server that stands by does nothing with the database but show that it is there, so nothing can happen twice.

## How it works

- Every server writes into the table `servers` every three seconds that it lives. The one in charge holds the row `server` in `scheduler_leases` for 30 seconds from each time. The clock of the database decides, so the clocks of the servers may differ.
- The background jobs have leases of their own in the same table, some for as long as 20 minutes. Whoever becomes the one in charge ends those of the server before, because that one works no more. So after a crash each job begins about a minute after the start, and not when its old lease has run out. What a server was working on, such as the card of a public address, still counts as busy for two minutes.
- A server that stands by takes the row as soon as it is free. It then reads the keys, starts the background work and opens its ports. This is the same as a start after a crash: work that was running shows as interrupted, and nothing is repeated by itself.
- The server in charge stops at once when it sees that another one holds the row. It also stops when it has not reached the database for 20 seconds while another server is in the list, because that one may take over after 30. This counts servers that are silent too, until they come back or somebody forgets them. Without a second server it keeps going, as before.
- To stop, the program replaces itself with a fresh copy, which stands by. Nothing of the old one can go on working.
- When the program is ended normally, it gives the row back, and the next server takes over within three seconds. After a crash it takes up to 30 seconds, also for a single server that starts again.

A server that stands by answers `/api/health/live` with 200. Everything else, also `/api/health`, gets 503 with the code `STANDBY`. It opens no HTTPS port.

## Settings

- `PROXCENTER_SERVER_NAME`: the name of the server. Without it, the host name. Every server needs its own, and it should stay the same after a restart, which matters in containers.
- `PROXCENTER_SERVER_ADDRESS`: where the desktop app reaches this very server, such as `https://px2.example.com`.

## A copy of the database

Everything above goes by one database. A copy of it that is started somewhere else knows nothing of the first, and both servers would think that they are in charge. A copy that comes back in its own place is older than the clusters. In both cases the jobs would change guests to what the copy says, and cut off what came after it.

So the server notices a copy at its start (`backend/atrest`). The table `database_home` has the identifier of the PostgreSQL server, the number of the database and the number of that table. PostgreSQL gives new ones when `pg_restore` or `psql` plays a copy back, also into the same database. When they are not those that are stored, the same rests as after an import of the configuration: walls, the public addresses behind them, load balancers and DNS servers, and plans for replication and drills are off. The log of the server and the audit log (`rest`) say so. The provider lets each go on where it does after an import. From the next start on, the copy counts as the database.

It does not notice a copy of the files: a snapshot of the machine or the volume, a restore to a point in time, or a clone of a virtual machine. PostgreSQL has the same numbers there. For these, `PROXCENTER_AT_REST=true` lets everything rest at each start, until it is taken out again. A move to a new major version of PostgreSQL counts as a copy.

The rest goes on: rules for alerts, reports by e-mail, the sets of zones, migrations in a queue, and the firewall of a network that still waits for it. So a second server on a copy, such as for a test, should not reach the clusters at all.

## How clients find the server in charge

- **The desktop app** learns the addresses from the server after the sign-in and keeps them. When its server cannot be reached or stands by, it asks the others and goes on with the one in charge. The session stays valid, because it is in the database. The app only goes to another address over HTTPS if it used HTTPS before, and it trusts the same certificates.
- **Everything else**, such as API tokens, kubectl and identity providers, needs one name. Point it at a load balancer or a virtual address (keepalived) that checks `/api/health`.

## What a person does

The page "Server" lists the servers. An administrator of the provider can hand over to another one, for maintenance. The server in charge then ends its work as in a normal stop. Running migrations are interrupted, so look at them first. A server that crashed stays in the list and raises an alert until it comes back or somebody forgets it.

## What it does not do

- **The database** is not copied by ProxCenter. A second server helps little when the only database goes down with the first. Run PostgreSQL with replication and failover, for instance with Patroni, or as a guest with high availability in Proxmox, and give both servers its address.
- **An update** of ProxCenter that changes the database: stop the servers that stand by, update the one in charge, then the others. Servers with different versions show as such in the list.
- It installs nothing on other machines.

The simplest way to run one server without this is a guest with high availability in Proxmox: then the cluster starts it on another node.
