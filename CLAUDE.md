# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Current state

This repository is a planned rewrite of ProxCenter, a Proxmox datacenter management platform. As of December 2026 it contains `strategy.md`, what is left of the reference code in `legacy/`, the route list in `docs/routes.md`, the Go server in `backend/`, the desktop app in `desktop/` and the comparison harness in `harness/`. Go answers the routes listed under "Moved to Go" in `docs/routes.md`. What Node still answers only forwards to the closed orchestrator, or serves the web pages. Read `strategy.md` before starting any work, because it is the source of truth for scope, order and finish criteria. Its "Decisions made" section records what the owner chose to keep and drop.

### Go commands

There is one Go module, at the root. The tests start their own temporary PostgreSQL 16, one per test process. The harness runs two builds of the Node app. `harness/setup-legacy.sh` builds what is left in `legacy/`: run it again after any change there. `harness/setup-reference.sh` builds the original app with every route in `.reference/`, once. Recordings come only from that one.

```bash
go build ./backend/cmd/proxcenter
go vet ./...
go test -race ./...                              # everything, about 5 minutes
go test ./backend/authz -run TestCan             # one test
go test ./harness -run 'TestHarness/go_matches'  # Go against Node only
```

To port a route:

1. Write its scenario in a new `harness/<area>_test.go` and add it to `scenarios` in `init`.
2. Record Node with `go test ./harness -run TestRecord -record <scenario>`. A recording is never overwritten: delete it first, and never to hide a difference.
3. Write the Go version in `backend/<area>` on top of `backend/api`, add it from `backend/server/<area>.go`, and explain each intended difference in the scenario.
4. Delete Node's route and its entries in `routeAuthz.ts` and `readOnlyRoutes.ts`, run `harness/setup-legacy.sh`, and run the harness again.
5. Update `docs/routes.md` and `docs/security-fixes.md`.

Go packages so far:

- `backend/gateway`: answers the routes Go has taken over and passes the rest to Node, which must be on a loopback address
- `backend/server`: puts the parts together. Each area adds its routes from its own file
- `backend/api`: what every route is built on. A `Call` knows the caller and has the checks: `Can`, `CanGlobally`, `Scope` for lists, `Infra` for the tenant, `PVE` and `PBS` to load a connection. A route that changes something must say how it is audited
- `backend/keyring`, `backend/audit`, `backend/apitoken`, `backend/principal`, `backend/tenant`, `backend/proxmox`, `backend/nodessh`: the shared code behind `api`
- `backend/web`: security headers, refusal of writes from other sites, and the form of answers
- `backend/session`: reads the session cookie Node issues and checks the row behind it
- `backend/database`: opens `DATABASE_URL` the way Node does
- `backend/favorites`: the first ported route, and the shortest example
- `backend/signin`: sign-in, single sign-on, the LDAP directory (see `docs/ldap.md`), second factor, first-run setup and own sessions. `signin/ldaptest` is a directory for tests
- `backend/rbac`: roles and assignments. Call `rbac.Check`, `rbac.Reachable` or `rbac.Untouchable` when a route gives a role or acts on a user
- `backend/users`, `backend/serviceaccounts`, `backend/encryption`, `backend/auditlog`, `backend/kubectl`: identity routes
- `backend/settings` (with `schema`), `backend/branding`, `backend/broadcast`, `backend/syslog`, `backend/platform`: settings routes
- `backend/tenants`, `backend/vdc`, `backend/vdcnet`, `backend/vdcgpu`, `backend/datacenter`, `backend/showback`, `backend/idp`: tenant routes
- `backend/connections`: connections, their checks, certificate trust, owner and SSH test. `backend/clusters`: pools, firewall, storages, networks and metrics of a connection
- `backend/cluster`, `backend/ha`, `backend/backupjobs`: cluster settings, high availability and backup jobs
- `backend/nodes`: everything of one node except Ceph, restore and the terminal
- `backend/ceph`, `backend/sdn`: Ceph of a cluster and its nodes, and zones, networks and subnets. Shared EVPN zones are in `backend/vdcnet`
- `backend/guests`: lists, power, snapshots, notes, deletion and migration of guests
- `backend/provision`, `backend/templates`: creation, clone, configuration, disks and restore of guests, and images, blueprints and deployment
- `backend/moves`: moves between virtual datacenters and to other clusters, with their follower
- `backend/quota`: limits of a virtual datacenter and the room held for work in progress. That lives in memory, as other state does, so only one Go server may be in charge
- `backend/standby`: which of several servers on one database is in charge, see `docs/standby.md`. The others start nothing. Only `backend/cmd` uses it to wait, so tests with `server.New` are always in charge
- `backend/gpu`, `backend/ipam`, `backend/lease`: graphics cards with their billing and load (see `docs/cards.md`), addresses of guests, and the lease Node uses for background jobs
- `backend/pbs`, `backend/coverage`, `backend/filerestore`: Backup Servers, which guests have a recent backup, and restoring files into a guest
- `backend/inventory`, `backend/fleet`, `backend/resources`, `backend/dashboard`, `backend/tasks`, `backend/hosts`, `backend/sla`: the shared inventory with its poller and live streams, and what is built on it
- `backend/firewall`, `backend/hostkeys`, `backend/securenotes`: firewall of clusters, nodes and guests, trusted SSH host keys, and notes encrypted in the browser
- `backend/vdcadmin`, `backend/providerconns`, `backend/storagepolicy`: the provider's side of virtual datacenters, their Backup Server bindings, and limits on disks
- `backend/configbackup`: export and restore of the configuration. A new table with configuration must be added to `tables.go`
- `backend/compliance`: hardening checks of clusters and nodes, risks, frameworks, reports, policies, profiles and lockouts. `backend/printer`: a page as PDF, and `Sheet` to write a report part by part
- `backend/k8s`: Kubernetes clusters, a client that checks every address, scopes of projects, and the hiding of secrets. `k8s/k8stest` is a cluster for unit tests
- `backend/k8sclusters`, `backend/k8sobjects`, `backend/k8sprojects`, `backend/k8spolicies`: clusters and their removal, objects with YAML and daily work, projects with their network, and the rules for Services of members
- `backend/k8saccess`: personal kubectl accounts, and the relay that acts as a user in the cluster. `backend/kubectl` only marks an account for removal, in the transaction of the change that causes it
- `backend/k8spods`: terminals and files of pods. `backend/k8sregistry`, `backend/k8stargets`, `backend/k8ssettings`: registries with pull secrets, S3 targets of backups, and settings
- `backend/k8sviews`: applications, GitOps, vulnerability reports, certificates and history. `backend/k8shelm`: Helm releases, read only and without their secrets
- `backend/k8sruns`: long work on Kubernetes clusters as runs with steps, a log and a lock. A run never goes on by itself after a restart, see `docs/kubernetes-build.md`. Add a kind with `Engine.Add`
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
- `backend/assistant`: the chat, its tools, which only read, and signed cards for actions. An approved card runs once, through the usual route with `Kit.Answer`. `backend/modelhost`: the address of a model server
- `backend/hypervisors`: machines of VMware, Hyper-V, Nutanix and XCP-ng. It reads vSphere's XML with patterns as Node does, because govmomi gives other results
- `backend/migrations`: lists, checks, batches and the operator's decisions. `backend/migrations/engine` runs the jobs: cold copies, virt-v2v, XCP-ng and warm migrations, the batch pump and the sweep after a restart. Its package comment says how a run ends and what is undone
- `backend/edge`: the listeners, HTTPS, redirects and the load balancer. `backend/certs`: certificates and ACME, with `dns` for the providers
- `backend/console`: consoles and shells. `backend/socket`: the WebSockets of pages, and the repeated check of the rights behind them
- `backend/replication`: copies guests to another cluster by a backup and a restore, see `docs/replication.md`. `copies.go` is what a recovery uses. A copy is replaced only when the database and its mark both say that it is ours
- `backend/recovery`: rehearsals, planned moves and emergency starts of replicated guests, as steps a person can continue, see `docs/site-recovery.md`
- `backend/drills`: restores a backup into a temporary machine without network to prove it, see `docs/restore-drills.md`
- `backend/marked`: machines that a program made: their mark, their check before a deletion, and what must be taken out of a clone. `backend/when`: schedules of plans
- `backend/upkeep`: deletes dead sessions and old audit rows, and moves secrets to the active key. Add a job with `Kit.Background` and `lease.Every`. `lease.Hold` marks a row as worked on, and stops the work when the row is taken away
- `backend/pveform`: form values as Proxmox takes them
- `backend/seed`: the rows every installation starts with. `catalogue.json` is the list of permissions and system roles. The program writes them at each start
- `desktop/client`: the only way from the desktop app to the server. Its tests run against the real Go server
- `desktop`: the program: windows, keychain and web pages. `desktop/app` holds the state and views and opens no window. A page needs a section in `main.go`, or it does not show. `desktop/servertest` runs the real server and a stand-in cluster for its tests, and `NewWorkshop` there can build Kubernetes clusters
- In `desktop/app`, `foreign.go` lists machines of other platforms, `bring.go` and `bringmany.go` start migrations, `migrations.go` follows them, and `preparing.go` prepares nodes, networks and limits. `hints.go` and `ready.go` say in plain words what stands in the way
- In `desktop/servertest`, `sources.go` plays vSphere, Prism, XCP-ng and Hyper-V, and `moving.go` gives the nodes SSH and puts migrations into the database. Call `Cluster.Shell` before `Cluster.Connection`. Hyper-V needs port 5985 of this computer, so its tests wait for each other
- `desktop/vnc`: the screen of a guest, drawn natively. `TestRealServer` compares it with a running QEMU
- `desktop/prototype`: the MyGo prototype, see `docs/desktop-prototype.md`. Use `ui.NewTester` for views, which opens no window
- `backend/ids`, `backend/password`, `backend/loose`, `backend/issues`: small helpers. `loose` reads values as JavaScript does and `issues` words problems as zod does
- `backend/api/apitest`: unit tests of handlers on a real database
- `backend/authz`: permissions. `Can` needs a resource, `CanGlobally` needs a global grant, and `ScopesFor` is for lists that filter their results
- `backend/secret`: stored credentials, in the formats Node uses
- `harness`: runs steps and compares the answer, database rows, Proxmox calls and SSH commands with a recording of Node. `scenario_test.go` holds the steps, `Step.Intended` explains a wanted difference, and `planted_test.go` proves that mistakes are caught
- `harness/pgtest`: a migrated database for tests
- `harness/lab`: a stand-in cluster that keeps state, for tests that make, start and delete guests. Two of them can share a backup storage

Harness notes: list a scenario in `licensed` when Node serves it only with a license. Give every user a role through SQL, because Node makes users without one super administrators. A scenario with a vDC must hold the lease of Node's usage sampler, as `tnAcmeVDC` does. `PVERefusal` and `PVEReply` make the stand-in refuse a call or work out an answer from what was sent, and `SSH.ReplyWith` does so for commands. `PVEPage` answers part of a list with its length, `prepared` gives a scenario settings of its own, and a path in the base URL plays a second cluster. Use `onlyReads` or `onlyMACs` instead of an intended difference for all calls to Proxmox. `SSH.AnyOrder` sorts the commands of a step. A licensed scenario with SSH needs `cpRelay` and Node 26, because Node 24 cannot send SSH through the orchestrator. Record the `hypervisors`, `migrations` and `engine` scenarios with Node 26 too, and hold the lease of the batch pump with `mgHoldPump` when a job is queued. `Step.Wait` waits for work in the background, `Side.Restart` stops the server as a crash does, `Rewrite` explains a difference inside a list of commands or log lines, and `SSH.Decodes` shows scripts that are sent in base64. The harness sorts the calls of a step, so it does not prove their order. Record the `connection` scenarios with Node 26, because Node 24 cannot reach the ESXi stand-in. Helpers of an area carry its prefix, such as `si`, `id` or `tn`. A Kubernetes scenario starts with `kbStage`, `kbKube(s).Serve` gives its cluster the groups of add-ons, and its stand-in cluster is in `harness/kube.go`. To test against another Node build, set `PROXCENTER_LEGACY` to its folder.

The stand-in Proxmox server in `harness/pve.go` has hand-written answers. Add an answer for each call a route makes. `harness/pbs.go` is the same for Proxmox Backup Server.

## The plan in brief

- **Stage 0:** freeze the reference, list every route, settle licensing, and build the comparison harness.
- **Phase 1:** a Go server replaces the Node backend one route group at a time.
- **Phase 2:** a MyGo desktop app replaces the web interface and talks only to the Go server, through a generated client.
- **Phase 3:** new designs for the features of the closed-source orchestrator.
- **Final test:** everything runs against a real Proxmox VE 9 cluster after it is built. No cluster exists before then.

Planned folders:

- `legacy/`: ProxCenter copied at commit `8e9b48f6`, shrinking as Go replaces it
- `backend/`: the Go server, one program with a package per area
- `desktop/`: the MyGo app
- `harness/`: black-box tests that compare Node with Go
- `docs/`: the route list and design decisions

Planned backend stack: the standard library HTTP server, `pgx` with `sqlc`, `golang.org/x/crypto/ssh`, `client-go` and `govmomi`.

## Rules for the rewrite

- Go sits in front and passes everything it does not handle to Node, including WebSockets and live streams.
- Port behavior faithfully, oddities included. Write down why any difference is intended. The exception is the security gaps in `docs/security-fixes.md`, which Go must fix.
- Record Node's behavior in the harness before porting a route. Switch the route to Go and delete the Node version in the same change.
- Never weaken, skip or delete a comparison test. Harness changes are reviewed separately.
- After a failed change, ask `proxmox.MaybeDone` before undoing or giving anything back: Proxmox may have done it.
- Never send the same change to Node and Go against one cluster, because a VM action could run twice.
- Prisma owns the database schema until Node no longer touches the database.
- Go and Node must each be able to read the secrets and sessions the other writes.
- Only one side may own a background job at a time.
- Test every permission both ways: allowed users succeed and others are refused.
- Port paid features whose code is in `legacy/` as free features. Leave out every license check, edition test and node limit, and note the missing check as an intended difference. Never copy or guess at the closed orchestrator's code. Keep ProxCenter's `LICENSE` and copyright notices.
- A person reviews permissions, encryption, SSH commands and anything that deletes data.

## The reference codebase

The source being ported is `legacy/`, a copy of ProxCenter at commit `8e9b48f6`. The sibling checkout `../proxcenter-ui` is the original. **Treat that checkout as read-only.** The application is in `legacy/frontend/`, and the paths below are relative to that folder.

### How a request flows

1. `start.js` is the production entry point and serves Next.js. The sockets and the kubectl relay it also served are in Go.
2. `src/proxy.ts` is the network gate (Next 16's name for middleware). It handles session cookies, cross-origin write refusal and the API token allowlist, and it deliberately makes no database calls.
3. `src/app/api/v1/**/route.ts` holds the handlers. They usually check permissions, resolve tenant scope, call `src/lib`, and then filter results to what the caller may see.

### Behavior that spans many files

- **Identity:** `src/lib/auth/principal.ts` resolves both browser sessions and API tokens.
- **Permissions:** `src/lib/rbac/` checks permissions and also narrows results by infrastructure scope. `routeAuthz.ts` lists the guard functions and gives the reason for each route that has no check. Its coverage test proves a check exists, not that it is the right one.
- **Tenancy:** `src/lib/tenant/` scopes data. The `default` tenant is the provider, and MSP and IaaS tenants see different subsets of connections.
- **Audit:** `src/lib/audit/withAudit.ts` wraps mutating routes and writes a row even on refusal or failure, unless the route called `audit()` itself.
- **Encryption:** `src/lib/crypto/secret.ts` reads two formats: `v2:<kid>:iv.tag.data` under a keyring key, and the legacy `iv.tag.data` under the SHA-256 of `APP_SECRET`. Both use AES-256-GCM. `keyring/testdata/kek-vectors.json` beside it holds cross-language test vectors that the Go port should also pass.
- **Proxmox access:** `src/lib/proxmox/client.ts` and `pbs-client.ts` are the clients for Proxmox VE and Proxmox Backup Server, and `tlsTrust.ts` holds the certificate trust rules.
- **Orchestrator:** `src/lib/orchestrator/client.ts` calls a closed-source Go service that is not in the checkout. Routes that depend on it belong to Phase 3, including ones outside the `orchestrator` route folder.
- **Background jobs:** `src/instrumentation-node.ts` starts them in the web process. Only some take the database lease in `src/lib/scheduler/lease.ts`.

### Commands

Never use npm, npx, pnpm or yarn. `harness/setup-legacy.sh` installs and builds with Bun. The app still runs on Node 24.7 or later. Run the rest in `legacy/frontend/`, not in the read-only checkout.

```bash
bunx --no-install eslint src
bunx --no-install tsc --noEmit

# One test file, with PostgreSQL
bunx --no-install vitest run src/lib/rbac/infraScope.test.ts

# One pure unit test file, without a database
bunx --no-install vitest run --config vitest.unit.config.ts src/lib/proxmox/diskSize.test.ts
```

The full suite needs `psql` on the path and `POSTGRES_TEST_URL_BASE` set to a writable PostgreSQL. It creates a temporary schema and drops it afterwards.

Most API route tests mock internal modules. Use them to learn intended behavior, not as proof that a Go port matches.
