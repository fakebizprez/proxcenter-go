# ProxCenter rewrite: Go server, MyGo desktop app, then extras

## Goal

- **Phase 1:** a Go server does everything this repository's backend does today.
- **Phase 2:** a MyGo desktop app replaces the web interface, screen by screen.
- **Phase 3:** we design and build the orchestrator features we want, since their source is closed.
- The product is for internal use. The Go server runs all the time, and desktop apps connect to it.

## Locations

- **Existing ProxCenter checkout (reference, left unchanged):** `/Users/fakebizprez/Developer/repositories/proxcenter-ui`
- **New project (all rewrite work):** `/Users/fakebizprez/Developer/repositories/proxcenter-go`

Folders in the new project:

- `legacy/`: ProxCenter copied at commit `8e9b48f6`, with parts deleted as Go replaces them
- `backend/`: the Go server
- `desktop/`: the MyGo app
- `harness/`: the tests that compare Node with Go
- `docs/`: this strategy, the route list and design decisions

Keep ProxCenter's `LICENSE` and copyright notices in the new project.

## What your answers changed

- **No live install** means no customer rollout, no data migration and no production traffic to compare against.
- **No test cluster** means building one comes first. Nothing can be called finished without it.
- We still replace Node piece by piece, because that keeps a working app to compare with at every step.

## Rules taken from the rewrites I researched

- **Build the checker before the code.** Checkly wrote its black-box tests first, then had an AI agent write the Go service against them.
- **Compare effects, not just responses.** Resend also compared database rows, stored files and the emails themselves.
- **Do not trust ported tests alone.** Anthropic's version passed about 98% of its tests while matching only about a quarter of real inputs.
- **Model the real environment exactly.** Checkly's retries failed because its tests assumed 3 queues when production had up to 18 per region.
- **Port faithfully, improve later.** TypeScript's move to Go was a port, not a redesign. Resend kept odd behavior on purpose.
- **Go from simple to tangled.** GitHub started with stateless helpers and left session orchestration until near the end.
- **Delete the old code as each piece lands.** GitHub avoided maintaining two versions of the same component.

## Facts about this codebase that shape the plan

- There are 822 API route files, 106 database models, and about 306,000 lines across the API and shared libraries.
- 601 of the 605 API test files replace internal modules with mocks. They describe behavior well but cannot test a Go server.
- The published API description covers 180 paths, so most routes have no written contract yet.
- 97 route files sit under `orchestrator`, and others call it indirectly. Those belong to Phase 3.
- The largest areas are Kubernetes (about 41,000 lines) and hypervisor migration (about 30,000 lines).
- The interface is a Next.js app, so Node must keep serving pages until Phase 2 ends, even after it stops serving the API.

## Stage 0: Groundwork

1. **Freeze the reference version** by copying commit `8e9b48f6` into `legacy/` in the new project. Upstream changes daily, and a moving target was one of Anthropic's main problems. Review upstream fixes at the end of each stage.
2. **Build the test lab:** a disposable three-node Proxmox VE cluster and a Proxmox Backup Server, with shared storage, Ceph and snapshots for quick resets. Add an ESXi host before migration work starts.
3. **List every route** with its permission, database tables, Proxmox calls, SSH commands and orchestrator use. Mark each one Phase 1, Phase 3 or drop.
4. **Settle licensing.** Port only AGPL Community code. Keep license-gated features out of Phase 1 until it is clear which terms cover them.
5. **Build the comparison harness:**
   - It treats the server as a black box, so the same tests run against Node and Go.
   - It uses a real PostgreSQL, with an identical fresh copy for each side.
   - A stand-in Proxmox server replays responses recorded from the lab and logs every call it receives.
   - A stand-in SSH server logs every command.
   - It compares status, headers, body, database rows, Proxmox calls, SSH commands and audit entries.
   - Times and generated IDs are masked, but their format is still checked.
   - It also runs failure cases: Proxmox down, slow responses, expired tickets and lost database connections.

**Done when** the harness passes Node against itself repeatedly, and catches bugs we plant on purpose.

## Phase 1: Go backend

### Design

- The code lives in `backend/`, as one Go program with a package per area.
- Go's standard HTTP server, `pgx` with `sqlc` for PostgreSQL, `golang.org/x/crypto/ssh`, `client-go` and `govmomi`.
- Go sits in front from day one and passes anything it does not handle to Node, including WebSockets and live streams.
- Prisma stays in charge of the database schema until Node no longer touches the database. Go then takes over from a clean baseline.
- Each Go endpoint gets a written API description, which generates the client the desktop app will use.

### Order of work

1. **Foundation:** the proxy, settings, database access, audit log, sign-in sessions, permissions and encryption. Go must read secrets and sessions made by Node, and Node must read Go's.
2. **Read-only infrastructure:** connections, inventory, nodes, guests, storage, tasks, metrics, the dashboard and the live inventory stream.
3. **Guest changes:** power actions, configuration, snapshots, creation, templates, backups and Backup Server management.
4. **Infrastructure changes:** networking, firewall, Ceph, high availability settings, node administration and SSH actions.
5. **Administration:** users, roles, settings, tenants, virtual datacenters, compliance and incidents, minus anything dropped in Stage 0.
6. **Kubernetes:** only the parts that talk to clusters directly. Provisioning, Helm actions and the kubectl console wait for Phase 3.
7. **Background jobs:** moved one at a time. Only one side may own a job, using the existing database lease where the job has one.
8. **Consoles:** node shell, VM and container console, SPICE and Kubernetes terminals.
9. **Hypervisor migration, last:** Proxmox to Proxmox, then ESXi, then the other sources, then warm migration.

### How each piece gets finished

1. Record Node's behavior in the harness, including errors and permission refusals.
2. Port it faithfully to Go, with unit tests.
3. Get a full match, or write down why a difference is intended.
4. Run it against the real lab cluster.
5. Switch the route to Go and delete the Node version in the same change.

### Safety rules

- Never send the same change to Node and Go on one cluster. A VM action could run twice.
- Test every permission both ways: allowed users succeed and others are refused. The current coverage test proves a check exists, not that it is the right one.
- Fuzz the code that reads outside input, such as Proxmox configuration, disk formats and encrypted values.
- Migration tests must confirm the copied disk matches, the VM boots, and a cancelled or crashed job cleans up.

**Phase 1 is done when** Go serves the whole kept API, Node only serves pages with no database access, and the lab runs for two weeks without an unexplained difference.

## Phase 2: MyGo desktop app

### Early prototype, after Phase 1 step 2

MyGo is three months old and still in beta, so test it before relying on it. Build one small app with:

- a 5,000-row VM table and live charts
- an SSH terminal
- a VM console at 1080p playing video, using noVNC in a web view and then drawn natively
- sign-in to the Go server, shared with web views

Test it on macOS, Windows and Linux, and record memory, CPU use and input delay. If the table or native console fails, build the same prototype in Viva before going further.

### Order of work

1. **App shell:** windows, navigation, sign-in, server selection, notifications and signed updates. Existing React screens open in web views, so the app is usable right away.
2. **Inventory, guests, storage and tasks** as native screens. These are used most and gain most from native tables.
3. **Consoles:** the MyGo terminal plugin first. Native VNC and SPICE can start from Motty's Apache-licensed protocol code if the prototype supports it.
4. **Dashboard, backups, networking, firewall and Ceph.**
5. **Settings, users, roles and the remaining screens.**
6. **Topology diagrams last.** I found no MyGo equivalent, so they stay in a web view unless we write one.

### Working method

- Code lives in `desktop/` and only talks to the Go server through the generated client. It never connects to Proxmox directly.
- **Documentation:** use Context7 for MyGo, which needs you to sign in first. Check its answers against the docs for our pinned MyGo version, because the library changes quickly.
- Pin the MyGo version, wrap its widgets in our own small set of components, and upgrade on purpose rather than automatically.
- Test screens with MyGo's windowless test tools, plus a short manual check on each operating system.
- Remove each React screen once its native version does the same job.

**Phase 2 is done when** every kept screen works in the desktop app, and Next.js and Node are gone.

## Phase 3: Extras

- These are new designs based on what we need, not copies of the closed orchestrator.
- Suggested order: alert rules and notifications, metrics history, LDAP sign-in, reports, workload balancing, rolling updates, replication and site recovery, CVE scans, micro-segmentation, then Kubernetes provisioning.
- Automatic actions, such as balancing and failover, start as recommendations only. They act alone after a trial period in the lab.
- Each feature gets its own short design before any code.

## Working with AI agents

- Give an agent one route group at a time, with its recorded behavior and a clear finish line.
- Agents may not weaken, skip or delete a comparison test. Changes to the harness are reviewed separately.
- A person reviews permissions, encryption, SSH commands and anything that deletes data.
- Turn each repeated review comment into a written rule or an automatic check.

## Main risks

- **The lab does not match your real hardware.** Record new behavior from real clusters before connecting them for changes.
- **MyGo stalls or breaks things.** It depends heavily on one developer. The Go server and API stay useful with any interface.
- **Scope.** Dropping areas you do not need is the biggest time saver available.
- **Upstream drift.** After the freeze, upstream features are only added by choice.

## Decisions I need from you

1. Which areas can be dropped? I suggest demo mode, licensing screens, tenants and virtual datacenters, GPU billing, and ProxCenter's own high-availability setup.
2. Do you need Kubernetes and hypervisor migration at all? Together they are about 70,000 lines.
3. What hardware can host the lab, and which Proxmox versions do you run or expect to run?
4. Which desktop systems matter: macOS, Windows, Linux or all three?
5. Should the new project have a private GitHub repository, and under which account or organization?

## First steps once approved

1. Create the new project folder and copy in the frozen ProxCenter code.
2. Write the route list and mark what to keep, postpone or drop.
3. Set up the lab and record its Proxmox responses.
4. Build the harness and prove it on Node.
5. Add the Go proxy and port one read-only endpoint from start to finish.
