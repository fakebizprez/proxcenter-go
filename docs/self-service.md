# Self-service for tenants: the plan

A review of ProxCloud, another portal for Proxmox VE, showed what ProxCenter lacks when tenants should help themselves. This page is the plan to build all of it: what, in which order, by whom, and when it is done. Each feature has its own design, which has the rules, routes and tables.

## What is built

| Feature | Design | Package | State |
|---|---|---|---|
| A guard before network changes | `network-guard.md` | `backend/netguard` | built |
| Only its own addresses, and the switch "block outbound traffic" | `guest-walls.md` | `backend/walls` | the routes and the pages of the portal are built, those of the app are not |
| Safe retries | `safe-retries.md` | `backend/once` | the server is built, the app is not |
| AI agents over MCP | `mcp.md` | `backend/mcp` | built, but for the switch in the app |
| Invitations and forgotten passwords | `invites.md` | `backend/invites` | the routes and the pages of the portal are built, those of the app are not |
| Costs that tenants see | `tenant-costs.md` | `backend/showback` | the routes and the page of the portal are built, the pages of the app are not |
| Public addresses | `public-addresses.md` | `backend/publicips` | planned |
| Load balancers | `load-balancers.md` | `backend/balancers` | planned |
| DNS zones | `tenant-dns.md` | `backend/tenantdns` | the routes are built. Names that follow an address, reverse names, the pages and the tools for agents are not |
| PostgreSQL databases | `databases.md` | `backend/databases` | the routes and the tools for agents are built, the pages are not |
| The portal for tenants, with templ | `portal.md` | `backend/portal` | built but for public addresses, load balancers, DNS and databases |

Settings of the provider for these features are pages of the macOS app.

## Decisions

- **The portal is a web interface again.** `strategy.md` replaced the old one by the app. The app stays, for the provider. Tenants get pages in the browser, made by the Go server with templ. There is no Node and no npm in it.
- **Routes first.** Each feature is complete as routes of `backend/api`. The portal, MCP and the app only call them. So a rule is written once, and it holds for all three.
- **Our own code.** ProxCloud was read for what went wrong there. Its code is not copied. What is taken over unchanged is noVNC and two Helm charts, each with its license and its SHA-256.
- **Everything new is off or changes nothing until somebody uses it.** The exceptions are the guard, and walls for new guests of virtual datacenters, which a provider can switch off. `docs/install.md` tells both under “What changes by itself”, and under “Going back” what stays in Proxmox when an older version takes over again.
- **A role that people made gets no new right by itself**, also when it is a copy of a built-in one. That would give people something nobody decided. The price: an administrator with a copied role lacks the new rights, and so can no longer give the built-in roles, because nobody gives a right they do not hold. `docs/install.md` says what a super admin does about it after the update, and `TestCopiedAdministrator` in `backend/rbac` proves both. The app will show such roles, see stage 5.
- **A restored configuration has the built-in roles of the version that runs.** A file from before the new rights, or from Node, lacks them. `seed.Roles` writes the system roles again in the same transaction.

## Order

Each stage is merged and tested before the next one starts. What stands in one stage can be built at the same time.

1. **Groundwork**, which several features need:
   - all new permissions with their roles, the scopes and the second list for API tokens, and `ourPermissions` in the harness
   - safe retries, `Kit.Ask`, and `proxmox.OnChange`
   - `vdc.May`, `vdc.Uses` and the search for a virtual datacenter by its id, and runs of `backend/k8sruns` that their own package shows
   - the guard before network changes, because later features change networks too
2. **On top of what exists:** walls, MCP, invitations, costs with the meters, and the base of the portal: frame, sign-in, own account, machines.
3. **New resources:** public addresses, DNS zones, databases, and the rest of the portal for what exists.
4. **What needs those:** load balancers, names that follow an address, reverse names, the portal's pages for all new features, and their MCP tools.
5. **The app:** the provider's pages. The list of roles also shows which role that people made lacks rights of the built-in role it is closest to.
6. **Check:** a review by others than those who built it, the whole test suite with the race detector, the portal in a real browser, and the documents.

## How the work is done

- **Test first.** Each design ends with a build order. Every step names the test that fails first. A step is one commit or more, and is done when its test and those of the packages it touched pass.
- **One worktree for each feature**, so that nobody is in the way of others. Shared files are few: `catalogue.json`, `allowlist.go` and the harness list belong to the groundwork. After that a feature adds files of its own.
- **A second pair of eyes.** Somebody who did not build a feature compares it with its design and tries to break it, above all the border between tenants, everything that deletes, and what happens after a lost answer. What is found is fixed before the merge.
- **The comparison with Node stays.** No recording is changed. Every intended difference is explained in its scenario.

## Done when

- every build order is worked through, and what was left out is written into the design
- `go vet ./...` and `go test -race ./...` pass, apart from the tests that need the original app on the computer
- every new route is tested for who may and for who may not
- the portal was used in a browser: signing in, every page at 360 and 1280 pixels, light and dark, without a report of the content security policy
- `docs/routes.md`, `docs/security-fixes.md`, `docs/final-test.md`, `docs/install.md`, `strategy.md` and `CLAUDE.md` say what is there

What no stand-in can prove goes into `docs/final-test.md`. A person reviews permissions, encryption, commands inside machines, and everything that deletes data, before any of this meets a real cluster.
