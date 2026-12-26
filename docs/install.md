# Installing ProxCenter

ProxCenter is a server, a PostgreSQL 16 database, a small program that makes PDF files, and an app for macOS. The provider uses the app. The people of a tenant use the portal in the browser, see “The portal for tenants” below.

## The server with Docker

1. Write the settings into `packaging/.env`:

   ```sh
   cd packaging
   umask 077
   cat > .env <<END
   POSTGRES_PASSWORD=$(openssl rand -hex 24)
   APP_SECRET=$(openssl rand -hex 32)
   NEXTAUTH_SECRET=$(openssl rand -hex 32)
   PROXCENTER_SETUP_TOKEN=$(openssl rand -hex 16)
   NEXTAUTH_URL=https://proxcenter.example.com
   END
   ```

2. Start it with `docker compose up -d --build`.
3. Open the app, enter the address of `NEXTAUTH_URL`, look at the certificate, and make the first user with the setup token.
4. Under "Server", give it a real certificate: one of your own or one from an ACME service.

**Keep a copy of `.env` in a safe place.** `APP_SECRET` protects the keys of all stored passwords and tokens. Without it, a copy of the database is of little use.

## The server without Docker

`go build ./backend/cmd/proxcenter` makes one program without other files. Give it the settings below as environment variables, and start it as a user without rights of its own. It makes its tables itself.

## Settings

Needed:

| Setting | What it is |
|---|---|
| `DATABASE_URL` | `postgresql://user:password@host:5432/name`. With `?sslmode=verify-full` it checks the certificate of the database |
| `APP_SECRET` | Protects the keys of stored secrets. It must not change |
| `NEXTAUTH_SECRET` | Protects sessions. When it changes, everybody signs in again |
| `NEXTAUTH_URL` | The address people use, with `https://`. The links in invitations and in letters for a new password start with it, and without `https://` none is mailed |

Often useful:

| Setting | What it is | Without it |
|---|---|---|
| `PROXCENTER_LISTEN` | Where plain HTTP is served | `127.0.0.1:3000` |
| `TLS_ENABLED` | `true` turns HTTPS on at the very first start. Later, the app does | off |
| `TLS_PORT` | The port of HTTPS | `8443` |
| `PROXCENTER_SETUP_TOKEN` | Needed to make the first user | the server makes one and writes it to its log |
| `PROXCENTER_REPORTING_URL` | Where the PDF program is | reports are HTML files |
| `PROXCENTER_SERVER_NAME`, `PROXCENTER_SERVER_ADDRESS` | Name and address of this server, see `standby.md` | the host name |
| `PROXCENTER_AT_REST` | `true` when the server starts on a copy of the files of a database, see “Copies” below. Take it out again before the next start | off |
| `PROXCENTER_INSTANCE_ID` | Stays the same when a container is replaced, so that the new one ends what the old one left at once | the host name |
| `SESSION_IDLE_TIMEOUT`, `SESSION_ABSOLUTE_TIMEOUT` | Seconds until a session ends | 12 hours and 7 days |
| `PG_POOL_MAX` | Most connections to the database | the default of the library |
| `HTTPS_PROXY`, `NO_PROXY` | The way to the internet. Proxmox is always reached directly | direct |
| `NODE_EXTRA_CA_CERTS` | A file with more certificate authorities, for ACME and identity providers | those of the system |
| `PROXCENTER_OFFLINE` | `true` for a server without internet | online |
| `PROXCENTER_DEBIAN_TRACKER` | A mirror of Debian's list of weaknesses, see `weaknesses.md` | Debian's own |
| `TEMPLATE_CATALOG_URL`, `TEMPLATE_CATALOG_INSECURE_TLS`, `TEMPLATE_CATALOG_AUTO_UPDATE` | A mirror of the cloud images | the public ones |
| `OLLAMA_URL`, `OLLAMA_MODEL` | The model server of the assistant, until it is set in the app | none |
| `PROXCENTER_KEK_PROVIDER` and more | Keeps the key of stored secrets in a file, Vault, OVH or Scaleway instead of `APP_SECRET`. The page "Server" shows the settings of each | `appsecret` |

Behind a reverse proxy, the proxy must send `X-Forwarded-Proto` and `X-Forwarded-For`, and pass on WebSockets.

AI agents use the address `/mcp` with an API token, see `mcp.md`. For them the proxy must pass on `Authorization` and the headers that begin with `Mcp-`, and wait up to 10 minutes for an answer. Who wants no agents blocks `/mcp` there.

Tenants can have DNS zones on a PowerDNS server of the provider, see `tenant-dns.md`. To check who has a domain, the server asks name servers on the internet itself. So it needs TCP port 53 to the outside, without a proxy, and a resolver that nobody else controls: whoever can change its answers could claim a domain.

## The account in Proxmox

A connection uses an API token. With the role `Administrator` on `/` it may do everything. `PVEAdmin` lacks `Sys.Modify`, `Sys.PowerMgmt`, `Sys.Incoming` and `Sys.AccessNetwork`. The check of a connection names what is missing, with the command that gives it. A token with privilege separation needs each right twice: the user has to have it, and the token too.

These parts of ProxCenter need rights that are easily forgotten. A right on `/vms` can also be given on the resource pools that ProxCenter works with, such as `/pool/vdc-acme-shop`.

| For | Rights | On |
|---|---|---|
| Walls of guests, and public addresses | `VM.Audit`, `VM.Config.Network`, and for public addresses of machines `VM.Config.Cloudinit` | `/vms` |
| | `SDN.Use`, because Proxmox asks for it at each card that is made, changed or taken out | `/sdn/zones`, or each network: `/sdn/zones/localnetwork/vmbr1` for a bridge, `/sdn/zones/<zone>/<network>` for a network of a zone |
| | `Sys.Audit`, for the firewall, the nodes and whether the cluster is whole | `/` |
| Networks of tenants | `SDN.Allocate`, `SDN.Audit` | `/sdn` |
| Load balancers | `VM.Allocate`, `VM.Audit`, `VM.Clone`, `VM.PowerMgmt`, `VM.GuestAgent.Unrestricted`, and `VM.Config.` with `CDROM`, `CPU`, `Cloudinit`, `Disk`, `HWType`, `Memory`, `Network` and `Options` | `/vms` |
| | `SDN.Use` | the network that templates are made on, those of the tenants, and that of the public addresses |
| | `Pool.Allocate`, unless the pool is there | `/pool/pxc-balancers` |
| | `Datastore.AllocateSpace` | the storages for disks and for snippets |
| | `Datastore.AllocateTemplate` | the storage for images |
| | `Sys.AccessNetwork`, so that a node downloads the image. `Sys.Audit` and `Sys.Modify` on `/` do as well | `/nodes/<node>` |

The last two are not needed when the image is on the storage already. The step “Check” of preparing load balancers looks at all of these but the networks of tenants and of public addresses. Before Proxmox VE 9, `VM.Monitor` stands for `VM.GuestAgent.Unrestricted`.

## Copies

- **The database** has everything. Copy it with `docker compose exec -T postgres pg_dump -U proxcenter -Fc proxcenter > proxcenter.dump`, and keep `.env` with it.
- **The configuration alone** can be exported and restored in the app. A file of an older version, or of the original ProxCenter, works too. The built-in roles then have the rights of the version that runs. A role that people made has those of the file, so read "New rights" below.

**When a copy of the database comes back**, it is older than the clusters. The server notices one from `pg_dump` at its first start, and then changes nothing by itself: the walls of guests, load balancers and DNS servers rest, and plans for replication and restore drills are off. Go through them in the app: “Its walls” of each virtual datacenter shows what would change, the cluster of the load balancers has a comparison, and plans are switched on again. A guest that got a public address after the copy was made keeps it as long as its wall rests, and the list names the address it would lose. Leave the walls of its virtual datacenter at rest until you have settled with the tenant what becomes of it.

The server cannot notice a copy of the files, such as a snapshot of the machine or a restore to a point in time. Start it with `PROXCENTER_AT_REST=true` then, and take that out before the next start. Never let two servers with two copies of one database reach the same clusters.

## A new version

Copy the database first. Then build and start the new version. The server brings the database to its new form before it answers, each step whole or not at all. An older version refuses to run on a newer database, so going back needs the copy, see “Going back” below and “When a copy of the database comes back” above. Note which version runs now, such as with `git rev-parse HEAD`.

With several servers, stop those that stand by, update the one in charge, then start the others with the new version.

Update the app on the Macs too, and look at your scripts. An app from before cannot apply the networks of a cluster while something waits there that ProxCenter did not write: it shows the list, but has no way to confirm it. A script gets a 409 with the code `SDN_CONFIRM` then, and sends the same request again with the `digest` of that answer, see `network-guard.md`.

A database of the original ProxCenter is taken over if it has all migrations of its version 1.6.0. Copy it first. Nothing goes the other way.

### What changes by itself

Almost everything new waits until somebody uses it. Two things do not:

- **New guests may send only from their own addresses.** This holds from the first start on, in every virtual datacenter, for each guest with a card on a network whose addresses ProxCenter manages. It counts for guests that are created, cloned, deployed or restored, and for those that get a card on such a network later. Their firewall is switched on for it, what comes in stays open, and the answer to a script does not mention it. Other guests stay as they are.
  - **Whom it hurts:** machines that share an address, as with keepalived or in a cluster, and machines that route or carry other machines. They stop working when they are made or restored after the update, although the same script worked the day before.
  - **What to do:** stop such scripts before the update. After it, open the virtual datacenter in the app, and under “Its walls” press “Do not hold new guests”. A script does the same with `PUT /api/v1/admin/vdcs/{id}/walls` and `{"automatic": false}`. That is for each virtual datacenter, and changes nothing for guests that have a wall already. For those, allow the shared address to each of them on the page “Walls” of the guest, or switch the wall off there, which only the provider can. See `guest-walls.md`.
- **A change that waits in the network of a cluster pauses ProxCenter's own.** When somebody put something aside in Proxmox under “Datacenter”, “SDN”, or in the network of a node, and did not apply it, then nobody can make, change or delete a network of a virtual datacenter there. The answer is 409, and an alert says so. Apply or take back what waits before the update. See `network-guard.md`.

### Going back

The way back is the copy from before the update, in an **empty** database. Never restore it over the new one, also not with `pg_restore --clean`: that leaves tables of both versions, the old version starts on them without a word, and every later update fails.

Everything since the copy is lost for ProxCenter, but not in Proxmox. The old version knows nothing of it, and nobody looks after it any more. So **first, while the new version still runs:**

1. Stop the scripts and tell the tenants. Switch off that new guests are held, as above.
2. Take public addresses off their guests and give them back. Delete load balancers, databases and DNS zones of tenants, or write down which there are: their machines, their addresses and their data stay, and the old version may give the same addresses to others.
3. Take the walls off, on the page “Walls” of each guest that has one under “Its walls”: both the hold to its addresses and the block of outbound traffic. Otherwise they stay in Proxmox. When the old version then changes the address or the card of such a guest, Proxmox drops all that it sends.
4. Write down the guests and networks that were made since the copy. The old version does not know which addresses such guests have, and may give them out again.

Then, in `packaging`, with the copy `proxcenter.dump`:

```sh
docker compose stop server
docker compose exec -T postgres pg_restore --list < proxcenter.dump > /dev/null && echo "the copy can be read"
docker compose exec -T postgres psql -U proxcenter -d postgres -c 'ALTER DATABASE proxcenter RENAME TO proxcenter_newer'
docker compose exec -T postgres createdb -U proxcenter proxcenter
docker compose exec -T postgres pg_restore -U proxcenter -d proxcenter --exit-on-error --single-transaction < proxcenter.dump
git checkout <the version from before>
docker compose up -d --build server
```

Go on only when each line ended without an error. With several servers, stop all of them first, and start none with the new version again. Without Docker, use the same programs of PostgreSQL. `proxcenter_newer` still says what was made since. Delete it with `dropdb` when you need it no more. For the next update, begin at the top.

If a wall was left behind, take it away in Proxmox, in this order: set “IP filter” to “No” in the options of the guest's firewall, then delete its IP sets `ipfilter-net…`, whose comments start with `[pc-wall]`. If its outbound traffic was blocked, set the output policy to what it was, `ACCEPT` if nobody chose another one, and then delete the rules with that mark.

If a server says that the database has parts of a migration already although it is not noted, then a copy was restored over a newer one. Do the commands above with the same copy.

### New rights

A new version can bring new rights. The built-in roles get them at the first start. A role that people made does not, also when it was copied from a built-in one: nobody gets a right that nobody gave them.

This matters most for administrators with a copied role, such as a copy of Tenant Admin. Nobody can give a right that they do not hold. So they can no longer give Tenant Viewer, Tenant Operator or Tenant Admin, nor set the password of someone who has one of these. The app says "You can only grant permissions you hold yourself", with the names of what is missing. In the provider's own tenant the same happens to a copied role that gives VM Admin.

After the update, a super admin opens the page "Rights" of the app. It names each such role, the built-in one it is closest to, and what it lacks. "Add new rights" ticks those, and "Save" gives them to everybody who has the role, so look at the list first. A role that is far from every built-in one is not named, because nobody can say what it should have. Only a super admin can change roles. A role that was made in the tenant of a customer shows only there: choose that tenant under "You work in" first. New are:

| Right | Built-in roles that have it, beside Super Admin and Provider Admin |
|---|---|
| `costs.view` `publicip.view` `balancer.view` `dns.view` `database.view` | Tenant Admin, Tenant Operator, Tenant Viewer |
| `costs.manage` `publicip.manage` `balancer.manage` `dns.manage` `database.manage` `vm.firewall` | Tenant Admin |
| `vm.walls` | Tenant Admin, VM Admin |

**Look at the firewall rules of guests.** With `vm.firewall`, a Tenant Admin changes the rules of the guests in the virtual datacenters of the tenant, and says what happens to what no rule fits. That includes the rules that you wrote there by hand, because nothing tells them from those of the tenant. If one of them has to stay, write it into a zone, or into the firewall of the cluster or of the node, before you update. Whoever wants none of this copies the role, takes `vm.firewall` out of the copy, and gives that one.

## The app

`packaging/app.sh` builds `desktop/build/darwin-arm64/ProxCenter.app` and a disk image. `-platform darwin/universal` also runs on Macs with Intel.

- **Signing.** Without a Developer ID from Apple, macOS asks on each Mac whether to open the app: right-click it and choose Open. With one, set `macos.signingIdentity` in `desktop/mygo.json` and the credentials for notarization, as MyGo's guide to distribution says.
- **Updates.** The app can update itself, but only from an HTTPS address that needs no sign-in, and with a key that you make:
  1. `go run github.com/egoist/mygo/cmd/mygo@v1.0.0-beta.15 keygen` makes the key and says where it is. Keep it safe: whoever has it can send you a changed app.
  2. Add `"updates": {"publicKey": "…", "url": "https://downloads.example.com/proxcenter"}` to `desktop/mygo.json`.
  3. For each version, raise `version` there, run `packaging/app.sh` with `MYGO_UPDATER_PRIVATE_KEY` set to the text of the key, and put the files of `desktop/build` at that address, the `.json` files last.

  Without these steps the app never looks for updates.

## The portal for tenants

It is part of the server, at `/portal` below the address in `NEXTAUTH_URL`. There is nothing to install or to switch on. `docs/portal.md` is its design.

- **Who gets in:** everybody with an account. Its machines are for tenants with virtual datacenters. A tenant with clusters of its own finds only its accounts there, and the provider is led to the app. A role decides what somebody sees and may do, as it does for the API. The provider makes the tenant, its virtual datacenter and its first administrator in the app.
- **`NEXTAUTH_URL` must be the address in the browser.** The way back from an identity provider and its cookies belong to it. Without `https://`, a password goes over the network in the clear.
- **A reverse proxy** must pass on the name in `Host`, `X-Forwarded-Proto` and `X-Forwarded-For`, and WebSockets below `/ws/console/`, or no screen opens. It must wait at least 3 minutes for an answer, because a change of networks can take two. It must not add or change `Content-Security-Policy` and `Referrer-Policy`.
- **A tenant with its own single sign-on** has the address `/portal/sign-in?at=` and its short name. Give them that one: the plain page does not name customers, so it has no button for theirs.
- **Looks:** name, logo, color and the links for help are those of the route `settings/branding`. The app has no page for them yet.
- **No portal:** block `/portal` in the proxy. The links in invitations and in letters for a new password lead there too.
