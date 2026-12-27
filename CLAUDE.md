# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Current state

This repository is a rewrite of ProxCenter, a Proxmox datacenter management platform. The Go server in `backend/` and the macOS app in `desktop/` replace all of it, and nothing of Node is left. The app is for the provider. The people of a tenant get web pages at `/portal`, which the server makes with templ. `docs/self-service.md` has the plan for everything that tenants do themselves. `docs/routes.md` lists the routes, `docs/install.md` says how to install it, `docs/final-test.md` lists what a person must review and try, and `packaging/` has the container setup. What is missing is the test on a real cluster. Read `strategy.md` before starting any work, because it is the source of truth for scope, order and finish criteria. Its "Decisions made" section records what the owner chose to keep and drop.

### Commands

There is one Go module, at the root. The tests start their own temporary PostgreSQL 16, one per test process. Never use npm, npx, pnpm or yarn.

```bash
go build ./backend/cmd/proxcenter
packaging/app.sh                                 # the app, in desktop/build
go vet ./...
go test -race ./...                              # everything, now an hour or more on four cores: give it -timeout 60m
go test ./backend/authz -run TestCan             # one test
go test ./harness -run 'TestHarness/go_matches'  # Go against the recordings of Node
```

The tests need a private address on this computer, or those with a stand-in Kubernetes cluster are skipped. Those with the real HAProxy, keepalived, PowerDNS (with SQLite) are skipped where they are not installed. `go test -v ./... | grep SKIP` names them. Compiling `desktop/app` takes more than 11 GB of memory, or less with `-gcflags=-l`.

To change the database, add a file to `backend/migrate/sql` whose name begins with the time. Never change one that was released. The server runs them when it starts.

To add a route:

1. Write it in `backend/<area>` on top of `backend/api`, and add it from `backend/server/<area>.go`. `api.ForProvider` lets in only the provider, and `vdc.In` whoever holds a permission on the vDC of the path.
2. Test it with `backend/api/apitest`, also for users who may not.
3. When it changes what a recorded route does, explain the intended difference in its scenario.
4. Update `docs/routes.md`, and `docs/security-fixes.md` if it is about security.
5. When API tokens may use it, give it a `Token`, add an entry with `add` in `backend/apitoken/ours_<feature>.go`, and add a tool or a reason with `without` in `backend/mcp/tools_<feature>.go`. `TestEveryEntry` fails otherwise.
6. When it makes something, set `Once`, so that a lost answer does not make it twice.

Go packages:

- `backend/gateway`: finds the route for a request. `backend/migrate`: brings the database to its newest form
- `backend/server`: puts the parts together. Each area adds its routes from its own file
- `backend/api`: what every route is built on. A `Call` knows the caller and has the checks: `Can`, `CanGlobally`, `Scope` for lists, `Infra` for the tenant, `PVE` and `PBS` to load a connection. A route that changes something must say how it is audited. `Kit.Ask` sends a request to another route from inside the program, with the rights of a cookie or a token. What a cluster says in an error goes to a tenant only through `Call.Quiet`. A new route below `vdcs/{id}` needs a line in `backend/server/borders_test.go`
- `backend/keyring`, `backend/audit`, `backend/apitoken`, `backend/principal`, `backend/tenant`, `backend/proxmox`, `backend/nodessh`: the shared code behind `api`
- `backend/once`: lets a request with an `Idempotency-Key` be sent again without being done twice, see `docs/safe-retries.md`. What a route changes outside of `Call.Tx` and the Proxmox client it announces with `once.Changed`
- `backend/mcp`: the tools of AI agents at `/mcp`, see `docs/mcp.md`. A tool is a row in `tools_<area>.go` that names an entry of `backend/apitoken`, and the request goes to its route with `Kit.Ask`. `gate.go` lets in only API tokens, `confirm.go` asks before dangerous changes, and `setting.go` is the switch of a token. When only the route knows what a change does, the question reads the target together with the change (`with`), see `set_guest_walls`
- `backend/portal`: the web interface for the people of a tenant, made with templ, see `docs/portal.md`. It asks the routes with the cookie of the visitor and has no way to the database. An area registers itself with `add` from its own file, and the package comment shows how. `problem.go` words refusals, `ui` has the parts, `static/novnc` is a copy that nobody changes, and `portaltest` is a browser without script for tests. A page needs a line in `everyPage`. After a change of a `.templ` file run `go test ./backend/portal/templates -update`. `go test ./backend/portal -run TestServe -serve` keeps it running for a browser
- `backend/web`: security headers, refusal of writes from other sites, and the form of answers
- `backend/session`: the session cookie, in the form of Node, and the row behind it
- `backend/database`: opens `DATABASE_URL` the way Node does
- `backend/favorites`: the first ported route, and the shortest example
- `backend/signin`: sign-in, single sign-on, the LDAP directory (see `docs/ldap.md`), second factor, first-run setup and own sessions. `signin/ldaptest` is a directory for tests. `own.go` knows which passwords people set themselves, see `docs/invites.md`: whoever stores a password that its owner chose calls `KeepOwnPassword` in the same transaction
- `backend/invites`: invitations into a tenant, and links for a forgotten password, see `docs/invites.md`. A refusal on a public route tells nothing, and its reason goes into the log of the tenant or of the provider
- `backend/rbac`: roles and assignments. Call `rbac.Check`, `rbac.Reachable` or `rbac.Untouchable` when a route gives a role or acts on a user. `give.go` is for a role that is promised now and given later
- `backend/users`, `backend/serviceaccounts`, `backend/encryption`, `backend/auditlog`, `backend/kubectl`: identity routes
- `backend/settings` (with `schema`), `backend/branding`, `backend/broadcast`, `backend/syslog`, `backend/platform`: settings routes
- `backend/tenants`, `backend/vdc`, `backend/vdcnet`, `backend/vdcgpu`, `backend/datacenter`, `backend/idp`: tenant routes. In `backend/vdc`, `May` says what somebody may do in one vDC, `Holds` registers what keeps a vDC, a network or an address in use, and `Free` asks for it before a deletion
- `backend/showback`: what virtual datacenters cost, for the provider and for tenants, with closed months, a forecast and budgets, see `docs/tenant-costs.md`. Another package has its things counted with `showback.Measure`, and asks what one costs with `showback.Prices`
- `backend/walls`: a guest may send only from its own addresses, and opens no connection while its outbound traffic is blocked, with the firewall of Proxmox, see `docs/guest-walls.md`. Whoever makes a guest calls `Expect` and `Protect`, whoever changes one `Begin` and `End`, whoever moves one `Arrive`, and a feature that lets something in `Allow` and `Revoke`
- `backend/publicips`: pools of public addresses, who has which, and putting them on guests, see `docs/public-addresses.md`. `proof.go` and `job.go` decide when an address is free, `settle.go` lets the provider decide, and `copies.go` takes a public card out of clones and old backups. `held` tells other packages what belongs to public addresses and imports none of them. Whoever gives a guest another configuration claims its card with `Card.Keep`, and whoever deletes one calls `held.Deleting`. Ask `held.Lacks` before a guest goes to another node
- `backend/balancers`: load balancers for tenants on machines of the provider with HAProxy and keepalived, see `docs/load-balancers.md`. `make.go`, `change.go`, `renew.go` and `delete.go` are its runs, `job.go` looks every minute, `remove.go` is the only place that deletes a machine, and `compare.go` lets the provider look after an import. Whoever changes a machine holds the row of the balancer with `hold`, and calls `work.ours` first. `ahead.go` says in words what an order does
- `backend/databases`: PostgreSQL databases for tenants on Kubernetes clusters of the provider, with CloudNativePG, see `docs/databases.md`. Each work is a run whose steps write everything from the row of the database, so add a change as an entry in `works` and never write to the cluster from a request, except for the password and a backup. What a database lets in is held in its row, and no other tenant gets a network with it. Tests use `k8stest.Postgres`
- `backend/tenantdns`: domains of tenants on the provider's PowerDNS server: who may have which name (`names.go`), the proof of a domain (`proof.go`), and records, see `docs/tenant-dns.md`. PowerDNS has the records, and we never store them. A row of `dns_links` has the digest of the set we may change and of the one we are about to write, and the second is stored before each write. `dnstest` plays PowerDNS and the name servers of the internet, and starts a real PowerDNS when it is installed
- `backend/connections`: connections, their checks, certificate trust, owner and SSH test. `backend/clusters`: pools, firewall, storages, networks and metrics of a connection
- `backend/cluster`, `backend/ha`, `backend/backupjobs`: cluster settings, high availability and backup jobs
- `backend/audit`: what was done, by whom. `Called` and `Made` give the row the name that a route has read itself, never one from the request. A change to what belongs to a tenant is recorded with `Log.RecordFor`, which writes into the log of that tenant, and also into the one of the provider when the provider made it
- `backend/nodes`: everything of one node except Ceph, restore and the terminal
- `backend/netguard`: looks at what waits in the network of a cluster before ProxCenter changes or applies it, and knows which of that is ours, see `docs/network-guard.md`. Change the network of a cluster only through `Guard.Send` or a function of `backend/vdcnet`
- `backend/ceph`, `backend/sdn`: Ceph of a cluster and its nodes, with its setup (see `docs/ceph.md`), and zones, networks and subnets. Shared EVPN zones are in `backend/vdcnet`
- `backend/guests`: lists, power, snapshots, notes, deletion and migration of guests
- `backend/provision`, `backend/templates`: creation, clone, configuration, disks and restore of guests, and images, blueprints and deployment
- `backend/moves`: moves between virtual datacenters and to other clusters, with their follower
- `backend/quota`: limits of a virtual datacenter and the room held for work in progress. That lives in memory, as other state does, so only one Go server may be in charge
- `backend/standby`: which of several servers on one database is in charge, see `docs/standby.md`. The others start nothing. Only `backend/cmd` uses it to wait, so tests with `server.New` are always in charge. It also ends the leases of the jobs of a server that crashed
- `backend/atrest`: notices at the start that the database is a copy that was played back, and lets walls, balancers, public addresses, DNS servers, replication and drills rest, see `docs/standby.md`. An import of a configuration uses the same. Whoever adds a job that changes guests makes it rest there too
- `backend/gpu`, `backend/ipam`, `backend/lease`: graphics cards with their billing and load (see `docs/cards.md`), addresses of guests, and the lease of background jobs
- `backend/pbs`, `backend/coverage`, `backend/filerestore`: Backup Servers, which guests have a recent backup, and restoring files into a guest
- `backend/inventory`, `backend/fleet`, `backend/resources`, `backend/dashboard`, `backend/tasks`, `backend/hosts`, `backend/sla`: the shared inventory with its poller and live streams, and what is built on it
- `backend/firewall`, `backend/hostkeys`, `backend/securenotes`: firewall of clusters, nodes and guests, trusted SSH host keys, and notes encrypted in the browser. `tenant.go` is what somebody may do with `vm.firewall` alone. A rule whose note starts with `[pc-` is ours, and nobody else changes it. Compare notes of rules with `firewall.SameComment`, because Proxmox changes some
- `backend/vdcadmin`, `backend/providerconns`, `backend/storagepolicy`: the provider's side of virtual datacenters, their Backup Server bindings, and limits on disks
- `backend/configbackup`: export and restore of the configuration. A new table with configuration must be added to `tables.go`
- `backend/compliance`: hardening checks of clusters and nodes, risks, frameworks, reports, policies, profiles and lockouts. `backend/printer`: a page as PDF, and `Sheet` to write a report part by part
- `backend/k8s`: Kubernetes clusters, a client that checks every address, scopes of projects, and the hiding of secrets. `k8s/k8stest` is a cluster for unit tests
- `backend/k8sclusters`, `backend/k8sobjects`, `backend/k8sprojects`, `backend/k8spolicies`: clusters and their removal, objects with YAML and daily work, projects with their network, and the rules for Services of members
- `backend/k8saccess`: personal kubectl accounts, and the relay that acts as a user in the cluster. `backend/kubectl` only marks an account for removal, in the transaction of the change that causes it
- `backend/k8spods`: terminals and files of pods. `backend/k8sregistry`, `backend/k8stargets`, `backend/k8ssettings`: registries with pull secrets, S3 targets of backups, and settings
- `backend/k8sviews`: applications, GitOps, vulnerability reports, certificates and history. `backend/k8shelm`: reads Helm releases, without their secrets
- `backend/k8sruns`: long work on Kubernetes clusters as runs with steps, a log and a lock. A run never goes on by itself after a restart, see `docs/kubernetes-build.md`. Add a kind with `Engine.Add`. A kind with a `Row` works on something that is no cluster, such as a balancer
- `backend/k8scharts`: search of charts, and installing, upgrading, rolling back and removing releases with the Helm library. `Fixed` is a chart that is in the program. `backend/outside`: the client for the internet, which reaches no private address
- `backend/k8sbuild`: builds k3s clusters on Proxmox, adds and removes workers, upgrades, and saves, restores and rebuilds etcd. A machine is ours only with the identifier in `k8s_machines`. `k8stest.Machines` plays the machines
- `backend/k8sfleet`: the problems of all clusters at once, and the search
- `backend/k8smetrics`, `backend/k8scosts`: numbers from Prometheus and OpenCost. `backend/k8sfind`: finds these services in a cluster
- `backend/k8skyverno`, `backend/k8snetwork`: admission rules, network policies and who talks to whom
- `backend/k8snodes`, `backend/k8stopology`: the guests behind nodes, and the graph. `backend/k8sinfra`: what add-ons a cluster has. `backend/k8sbricks`: installs and removes the storage driver, MetalLB and Kyverno. Their charts are in `k8sbricks/charts`
- `backend/k8svelero`, `backend/k8setcd`: Velero with its backups, and the snapshots of etcd
- `backend/alerts`, `backend/sflow`: alerts with their rules and silences, and the setup of flow samples on nodes. `watch.go` applies the rules and `messages.go` sends e-mail and web messages, see `docs/alerts.md`. Another package opens its own alerts with `alerts.Also`
- `backend/tasks/keep.go`: a copy of finished tasks, see `docs/task-history.md`
- `backend/loadlog`: how busy nodes, guests and storages were, by the hour, see `docs/load.md`
- `backend/balance`: recommends moves that balance a cluster or empty a node, and moves nothing itself, see `docs/balancing.md`
- `backend/updates`: updates a cluster node by node, or empties one node, as a run in the database that survives a restart as interrupted, see `docs/updates.md`. Its test has a stand-in cluster that changes with what it is told
- `backend/uptime`: measures each minute how long clusters, nodes and guests were up, and works out figures over a time, see `docs/availability.md`. `backend/sla` holds policies and planned work against them
- `backend/incidents`: the register of what went wrong, with alerts, notes and tasks, see `docs/incidents.md`
- `backend/reports`: files about the infrastructure, also sent by e-mail, see `docs/reports.md`. It reads other routes with `Call.Read`, and `Kit.Acting` gives work without a request the rights of a user
- `backend/changelog`: what was changed in the clusters, also by hand in Proxmox, see `docs/changes.md`
- `backend/weaknesses`: compares the packages of nodes with Debian's list of known weaknesses, see `docs/weaknesses.md`
- `backend/assistant`: the chat, its tools, which only read, and signed cards for actions. An approved card runs once, through the usual route with `Kit.Ask`. `backend/modelhost`: the address of a model server
- `backend/hypervisors`: machines of VMware, Hyper-V, Nutanix and XCP-ng. It reads vSphere's XML with patterns as Node does, because govmomi gives other results
- `backend/migrations`: lists, checks, batches and the operator's decisions. `backend/migrations/engine` runs the jobs: cold copies, virt-v2v, XCP-ng and warm migrations, the batch pump and the sweep after a restart. Its package comment says how a run ends and what is undone
- `backend/edge`: the listeners, HTTPS, redirects and the load balancer. `backend/certs`: certificates and ACME, with `dns` for the providers
- `backend/console`: consoles and shells. `backend/socket`: the WebSockets of pages, and the repeated check of the rights behind them
- `backend/replication`: copies guests to another cluster by a backup and a restore, see `docs/replication.md`. `copies.go` is what a recovery uses. A copy is replaced only when the database and its mark both say that it is ours
- `backend/recovery`: rehearsals, planned moves and emergency starts of replicated guests, as steps a person can continue, see `docs/site-recovery.md`. `public.go` keeps public addresses on the first cluster, and says what a wall cuts off
- `backend/zones`: which guests of a cluster may talk to each other, with sets, groups and guest rules of Proxmox's firewall. A run makes exactly the changes a person saw, see `docs/zones.md`
- `backend/drills`: restores a backup into a temporary machine without network to prove it, see `docs/restore-drills.md`
- `backend/marked`: machines that a program made: their mark, their check before a deletion, and what must be taken out of a clone. `marked.Ask` says whether a number has a guest, also when the option `next-id` of the cluster retired it. `marked/known` tells a guest from a new one that got its number, without asking a cluster. `backend/when`: schedules of plans
- `backend/upkeep`: deletes dead sessions, old audit rows and old requests with a key, and moves secrets to the active key. Add a job with `Kit.Background` and `lease.Every`. `lease.Hold` marks a row as worked on, and stops the work when the row is taken away
- `backend/blank`: the settings of a guest that is made without an image, for the app and the portal
- `backend/pveform`: form values as Proxmox takes them
- `backend/seed`: the rows every installation starts with. `catalogue.json` is the list of permissions and system roles. The program writes them at each start
- `desktop/client`: the only way from the desktop app to the server. Its tests run against the real Go server. Whatever makes something on a route with `Once` goes through `SendOnce` with a `client.Once`, which a dialog takes from `a.once()` as it opens. Never use it for a route without keys
- `desktop`: the program: windows and keychain. `desktop/app` holds the state and views and opens no window. A page needs a section in `main.go`, or it does not show. `desktop/servertest` runs the real server and a stand-in cluster for its tests, and `NewWorkshop` there can build Kubernetes clusters
- In `desktop/app`, `foreign.go` lists machines of other platforms, `bring.go` and `bringmany.go` start migrations, `migrations.go` follows them, and `preparing.go` prepares nodes, networks and limits. `hints.go` and `ready.go` say in plain words what stands in the way
- In `desktop/servertest`, `sources.go` plays vSphere, Prism, XCP-ng and Hyper-V, and `moving.go` gives the nodes SSH and puts migrations into the database. Call `Cluster.Shell` before `Cluster.Connection`. Hyper-V needs port 5985 of this computer, so its tests wait for each other. `NewShaky` is a way to a server that loses answers, and `StartServing` a server with a Kubernetes cluster that can serve databases
- `desktop/client/sealed`: encrypts the secret notes of guests as the web interface does. `testdata/web.json` has notes its code wrote
- `desktop/opennote`: a program of its own that opens a secret note from a guest's configuration without ProxCenter, also with the recovery file of the app
- `desktop/vnc`: the screen of a guest, drawn natively. `TestRealServer` compares it with a running QEMU
- `desktop/prototype`: the MyGo prototype, see `docs/desktop-prototype.md`. Use `ui.NewTester` for views, which opens no window
- `backend/ids`, `backend/password`, `backend/loose`, `backend/issues`: small helpers. `loose` reads values as JavaScript does and `issues` words problems as zod does
- `backend/api/apitest`: unit tests of handlers on a real database. `SignIn` gives a cookie for whole requests with `Kit.Answer`
- `backend/authz`: permissions. `Can` needs a resource, `CanGlobally` needs a global grant, and `ScopesFor` is for lists that filter their results
- `backend/secret`: stored credentials, in the formats Node uses
- `harness`: runs steps and compares the answer, database rows, Proxmox calls and SSH commands with a recording of Node. `scenario_test.go` holds the steps, `Step.Intended` explains a wanted difference, and `planted_test.go` proves that mistakes are caught
- `harness/pgtest`: a migrated database for tests
- `harness/lab`: a stand-in cluster that keeps state, for tests that make, start and delete guests. Two of them can share a backup storage. `firewall.go` keeps a firewall as Proxmox does, `Verdict` says what it lets through, and `Cluster.Leaves` through which of the three firewalls a packet gets out. Make the pool of a vDC with `Cluster.Pools`, or IPAM gives out no address

Harness notes: list a scenario in `licensed` when Node serves it only with a license. Give every user a role through SQL, because Node makes users without one super administrators. A scenario with a vDC must hold the lease of the usage sampler, as `tnAcmeVDC` does. `PVERefusal` and `PVEReply` make the stand-in refuse a call or work out an answer from what was sent, and `SSH.ReplyWith` does so for commands. `PVEPage` answers part of a list with its length, `prepared` gives a scenario settings of its own, and a path in the base URL plays a second cluster. Use `onlyReads` or `onlyMACs` instead of an intended difference for all calls to Proxmox. `SSH.AnyOrder` sorts the commands of a step. A licensed scenario with SSH needs `cpRelay` and Node 26, because Node 24 cannot send SSH through the orchestrator. Record the `hypervisors`, `migrations` and `engine` scenarios with Node 26 too, and hold the lease of the batch pump with `mgHoldPump` when a job is queued. `Step.Wait` waits for work in the background, `Side.Restart` stops the server as a crash does, `Rewrite` explains a difference inside a list of commands or log lines, and `SSH.Decodes` shows scripts that are sent in base64. The harness sorts the calls of a step, so it does not prove their order. Record the `connection` scenarios with Node 26, because Node 24 cannot reach the ESXi stand-in. Helpers of an area carry its prefix, such as `si`, `id` or `tn`. A Kubernetes scenario starts with `kbStage`, `kbKube(s).Serve` gives its cluster the groups of add-ons, and its stand-in cluster is in `harness/kube.go`. To use another build of the original, set `PROXCENTER_REFERENCE` to its folder.

The stand-in Proxmox server in `harness/pve.go` has hand-written answers. Add an answer for each call a route makes. `harness/pbs.go` is the same for Proxmox Backup Server.

## Rules

- Never weaken, skip or delete a comparison test, and never change a recording to hide a difference. Harness changes are reviewed separately.
- After a failed change, ask `proxmox.MaybeDone` before undoing or giving anything back: Proxmox may have done it.
- Only one server may own a background job at a time. Use `backend/lease`.
- Test every permission both ways: allowed users succeed and others are refused.
- There are no license checks, editions or node limits. Never copy or guess at the closed orchestrator's code. Keep ProxCenter's `LICENSE` and copyright notices.
- Each new feature gets a short design in `docs/` before code. Automatic actions start as recommendations only.
- A person reviews permissions, encryption, SSH commands and anything that deletes data.
- The server still reads what Node wrote: its secrets, sessions and database.

## The original

`harness/setup-reference.sh` builds the original Node app in `.reference/`, from the history of this repository. It needs Bun and Node 24.7 or later. Comments such as "ported from `legacy/frontend/src/lib/…`" mean files there. The sibling checkout `../proxcenter-ui` is the original repository: **treat it as read-only.**

It is needed to look up how something worked, and to record it: `go test ./harness -run TestRecord -record <scenario>`. A recording is never overwritten. A few tests start it too, and prove that the harness catches mistakes.

A request there goes through `src/proxy.ts`, which checks cookies and the origin, to `src/app/api/v1/**/route.ts`. Permissions are in `src/lib/rbac/`, tenants in `src/lib/tenant/`, the audit log in `src/lib/audit/withAudit.ts`, encryption in `src/lib/crypto/`, and access to Proxmox in `src/lib/proxmox/`. `src/lib/orchestrator/client.ts` calls the closed service, whose source nobody here has.
