# ProxCenter rewrite: Go server, MyGo desktop app, then extras

## Goal

- **Phase 1:** a Go server does everything this repository's backend does today.
- **Phase 2:** a MyGo desktop app replaces the web interface, screen by screen.
- **Phase 3:** we design and build the orchestrator features we want, since their source is closed.
- **Self-service:** the people of a tenant do more themselves, in a web portal, over the API and with AI agents. `docs/self-service.md` is the plan.
- The product is for internal use. The Go server runs all the time, and desktop apps connect to it.

## Locations

- **Existing ProxCenter checkout (reference, left unchanged):** `/Users/fakebizprez/Developer/repositories/proxcenter-ui`
- **New project (all rewrite work):** `/Users/fakebizprez/Developer/repositories/proxcenter-go`, with its GitHub remote at `fakebizprez/proxcenter-go`

Folders in the new project:

- `backend/`: the Go server
- `desktop/`: the MyGo app
- `harness/`: the tests that compare Node with Go
- `docs/`: the route list, design decisions and how to install it
- `packaging/`: the container setup and the build of the app

ProxCenter at commit `8e9b48f6` was in `legacy/` and shrank as Go replaced it. It is in the history.

This strategy stays at the root of the project.

## Decisions made (December 2026)

- **Dropped:** demo mode and the licensing screens.
- **Kept:** tenants, virtual datacenters, GPU billing, ProxCenter's own high-availability setup, Kubernetes and hypervisor migration. The high-availability setup moves to Phase 3, because every one of its routes only forwards to the orchestrator.
- **Also dropped:** the `monitoring/summary` route, the unused `connections/[id]/guests/cluster` route, and the high availability group routes that Proxmox VE 9 replaced with rules.
- **Paid features:** every paid feature whose code is in `legacy/` is ported in Phase 1 and is free. Go has no license checks, editions or node limits. The owner decided this on the basis of the AGPL `LICENSE` file. Features that run inside the closed orchestrator stay in Phase 3 as our own designs.
- **Security gaps:** Go fixes them instead of copying them. `docs/security-fixes.md` is the list.
- **Proxmox versions:** Proxmox VE 9, with the matching Proxmox Backup Server 4.
- **Desktop system:** macOS only.
- **Pages for tenants:** the app is for the provider. The people of a tenant get web pages at `/portal`, made by the Go server with templ, because a tenant cannot be asked to install a program. There is no Node in it. What tenants can do themselves, and in which order it was built, is in `docs/self-service.md`.
- **Test cluster:** the hardware for a full cluster exists but is not set up. Real-cluster testing happens after everything is built and does not hold up earlier work.
- **No live install** means no customer rollout, no data migration and no production traffic to compare against.
- We replaced Node piece by piece, because that kept a working app to compare with at every step.

## Rules taken from the rewrites I researched

- **Build the checker before the code.** Checkly wrote its black-box tests first, then had an AI agent write the Go service against them.
- **Compare effects, not just responses.** Resend also compared database rows, stored files and the emails themselves.
- **Do not trust ported tests alone.** Anthropic's version passed about 98% of its tests while matching only about a quarter of real inputs.
- **Model the real environment exactly.** Checkly's retries failed because its tests assumed 3 queues when production had up to 18 per region.
- **Port faithfully, improve later.** TypeScript's move to Go was a port, not a redesign. Resend kept odd behavior on purpose. Security gaps are the exception: Go fixes those.
- **Go from simple to tangled.** GitHub started with stateless helpers and left session orchestration until near the end.
- **Delete the old code as each piece lands.** GitHub avoided maintaining two versions of the same component.

## Facts about this codebase that shape the plan

- There are 822 API route files, 106 database models, and about 306,000 lines across the API and shared libraries.
- 601 of the 605 API test files replace internal modules with mocks. They describe behavior well but cannot test a Go server.
- The published API description covers 180 paths, so most routes have no written contract yet.
- 97 route files sit under `orchestrator`, and others need it indirectly. Of 1,150 handlers, 248 belong to Phase 3, 880 to Phase 1, and 22 are dropped. `docs/routes.md` has the full list.
- The largest areas are Kubernetes (about 41,000 lines) and hypervisor migration (about 30,000 lines).
- The interface is a Next.js app, so Node must keep serving pages until Phase 2 ends, even after it stops serving the API.

## Stage 0: Groundwork

1. **Freeze the reference version** by copying commit `8e9b48f6` into `legacy/` in the new project. Done: Before any route moved, `legacy/` matched the commit, except that `package.json` now names `openid-client` 5.7.1, which the app used without declaring, and Bun has its own lock file, `bun.lock`. Upstream changes daily, and a moving target was one of Anthropic's main problems. Review upstream fixes at the end of each stage.
2. **List every route** with its permission, database tables, Proxmox calls, SSH commands and orchestrator use, each marked Phase 1, Phase 3 or drop. Done: see `docs/routes.md`, with source locations in `docs/routes.json`.
3. **Settle licensing.** Done: port all code in `legacy/`, including features behind a license check, and leave the checks out. Keep ProxCenter's `LICENSE` and copyright notices, and publish our changes under the same license to anyone we give the software or network access to.
4. **Build the comparison harness:**
   - It treats the server as a black box, so the same tests run against Node and Go.
   - It uses a real PostgreSQL, with an identical fresh copy for each side.
   - A stand-in Proxmox server answers like Proxmox VE 9 and Backup Server 4, and logs every call it receives. Until the real cluster exists, its responses come from the published Proxmox API schema and the example data in ProxCenter's own tests.
   - A stand-in SSH server logs every command.
   - It compares status, headers, body, database rows, Proxmox calls, SSH commands and audit entries.
   - Times and generated IDs are masked, but their format is still checked.
   - It also runs failure cases: Proxmox down, slow responses, expired tickets and lost database connections.

**Done when** the harness passes Node against itself repeatedly, and catches bugs we plant on purpose. Done for sign-in, connections, nodes, guests, SSH and audit. The stand-in Backup Server came with the first route that needed it.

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
5. **Administration:** users, roles, settings, tenants, virtual datacenters, compliance and GPU billing, minus demo mode and licensing screens.
6. **Kubernetes:** only the parts that talk to clusters directly. Provisioning, Helm actions and the kubectl console wait for Phase 3.
7. **Background jobs:** moved one at a time. Only one side may own a job, using the existing database lease where the job has one.
8. **Consoles:** node shell, VM and container console, SPICE and Kubernetes terminals.
9. **Hypervisor migration, last:** Proxmox to Proxmox, then ESXi, then the other sources, then warm migration.

### How each piece gets finished

1. Record Node's behavior in the harness, including errors and permission refusals.
2. Port it faithfully to Go, with unit tests.
3. Get a full match, or write down why a difference is intended.
4. Switch the route to Go and delete the Node version in the same change.
5. Add anything the stand-in servers cannot prove to the list for the final cluster test.

### Safety rules

- Never send the same change to Node and Go on one cluster. A VM action could run twice.
- Test every permission both ways: allowed users succeed and others are refused. The current coverage test proves a check exists, not that it is the right one.
- Fuzz the code that reads outside input, such as Proxmox configuration, disk formats and encrypted values.
- In the final cluster test, migrations must confirm the copied disk matches, the VM boots, and a cancelled or crashed job cleans up.

**Phase 1 is done when** Go serves the whole kept API, Node only serves pages with no database access, and the full harness passes without an unexplained difference. Done: Go serves everything, and also makes and changes the tables.

## Phase 2: MyGo desktop app

### Early prototype, after Phase 1 step 2

MyGo is three months old and still in beta, so test it before relying on it. We looked at [v1.0.0-beta.15](https://github.com/egoist/mygo). Build one small app with:

- a 5,000-row VM table and live charts
- an SSH terminal
- a VM console at 1080p playing video, using noVNC in a web view and then drawn natively
- sign-in to the Go server, shared with web views

Test it on macOS, and record memory, CPU use and input delay. If the table or native console fails, build the same prototype in Viva before going further.

Done: MyGo passes, so the app is built with it. See `docs/desktop-prototype.md`.

### Order of work

1. **App shell:** windows, navigation, sign-in, server selection, notifications and signed updates. Existing React screens open in web views, so the app is usable right away.
2. **Inventory, guests, storage and tasks** as native screens. These are used most and gain most from native tables.
3. **Consoles:** the MyGo terminal plugin first. Native VNC and SPICE can start from [Motty's](https://github.com/t8y2/motty) Apache-licensed protocol code if the prototype supports it. The code in `internal/rfb` and `internal/spice` does not depend on Viva.
4. **Dashboard, backups, networking, firewall and Ceph.**
5. **Settings, users, roles and the remaining screens.**
6. **Topology diagrams last.** I found no MyGo equivalent, so they stay in a web view unless we write one.

### Working method

- Code lives in `desktop/` and only talks to the Go server through `desktop/client`. It never connects to Proxmox directly. The client is written by hand and tested against the real Go server, because the routes have no description to generate it from.
- **Documentation:** use Context7 for MyGo, which needs you to sign in first. Check its answers against the docs for our pinned MyGo version, because the library changes quickly.
- Pin the MyGo version, wrap its widgets in our own small set of components, and upgrade on purpose rather than automatically.
- Test screens with MyGo's windowless test tools, plus a short manual check on macOS.
- Remove each React screen once its native version does the same job.

**Phase 2 is done when** every kept screen works in the desktop app, and Next.js and Node are gone. Done. The original is in the history of the repository, and `harness/setup-reference.sh` builds it for recordings.

**SPICE has no screen of its own in the app.** Proxmox also offers the screen of such a guest over VNC, and the app shows that. What only SPICE can do, such as sound and USB from the user's computer, needs a SPICE viewer. The route that opens a SPICE session is there if we want to write one.

**Updates of the app** need a signing key and an address, which only the owner can choose. `docs/install.md` says how.

## Phase 3: Extras

- These are new designs based on what we need, not copies of the closed orchestrator.
- Suggested order: alert rules, notifications and incidents, metrics history, LDAP sign-in, reports, workload balancing, rolling updates, replication and site recovery, backup restore drills, ProxCenter's own high-availability setup, CVE scans, micro-segmentation, then Kubernetes provisioning.
- Automatic actions, such as balancing and failover, start as recommendations only. They act alone only after a trial period on the real cluster.
- Each feature gets its own short design before any code.

Done: each has its design in `docs/`, and `docs/routes.md` says which old routes it replaces.

## Final test on the real cluster

This comes after everything is built, and before the app manages anything that matters.

1. Set up the cluster with Proxmox VE 9, Proxmox Backup Server 4, shared storage and Ceph. Add an ESXi host, and any other migration source we need to prove.
2. Record its Proxmox responses and compare them with what the stand-in server returned. Fix every difference that matters.
3. Work through `docs/final-test.md`, the list of behavior the stand-in servers could not prove, starting with SSH commands, consoles, migrations and anything that deletes data.
4. Run for two weeks without an unexplained failure.

## Working with AI agents

- Give an agent one route group at a time, with its recorded behavior and a clear finish line.
- Agents may not weaken, skip or delete a comparison test. Changes to the harness are reviewed separately.
- A person reviews permissions, encryption, SSH commands and anything that deletes data.
- Turn each repeated review comment into a written rule or an automatic check.

## Main risks

- **Nothing meets real Proxmox until the end.** The stand-in servers can be wrong in the same way as the code, so expect a round of fixes in the final test. Setting the cluster up earlier, even with one node, would lower this risk.
- **MyGo stalls or breaks things.** It depends heavily on one developer. The Go server and API stay useful with any interface.
- **Scope.** Almost every area is kept, including the two largest. Dropping one later is still the biggest time saver available.
- **Upstream drift.** After the freeze, upstream features are only added by choice.

## Next steps

1. Review what a person must review: permissions, encryption, SSH commands and everything that deletes data. `docs/final-test.md` lists the files.
2. Set up the real cluster and do the final test above.
3. Make a signing key for the app, if it should update itself.
