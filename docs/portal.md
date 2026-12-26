# The portal for tenants

People of a tenant with virtual datacenters (vDCs) work in the browser at `/portal`. The provider keeps the macOS app. The server renders the pages itself with templ, and everything is inside the program: no npm, no build step, nothing from another host. This is our own design, in `backend/portal`. ProxCloud's pages were read for what tenants need and for what went wrong. Nothing of it is copied.

The portal has no rights, no rules and no data of its own. Each page asks routes of the API inside the program, with the cookie of the visitor. So every check, limit and audit row is that of the route.

## What a person sees

**A tenant with vDCs.** A menu on the left, on a phone behind a button: Overview, Machines, Networks, Public addresses, Load balancers, DNS, Databases, Backups, Costs, People, Access keys, Activity. On top the tenant, the vDC if there are several, and the own account. What the person may not use, or the provider does not offer, is not in the menu.

- **Overview.** Usage against the limits of each vDC, costs so far with the forecast, work that runs now, and machines that no backup job covers.
- **A machine** is one page: state and power, screen, size, disks, networks, snapshots, backups, firewall rules, walls, notes, tasks and deletion. Its address is `/portal/machines/{connection}/{type}/{number}`. The host is not in it, because it changes with each move and tenants should not see it. The page finds it with `GET /api/v1/vms?vmids=` each time, and once more with `refresh=list` when it is not in that list or a route says that it is not there. The list can be 15 seconds old, and `G/config` and `G/status` follow a machine that has moved. So these two come next, and everything else goes to the host that they name. The server reads the list anew at most every 30 seconds, so a machine that was just made can take that long to have a page.
- **A new machine** takes two pages, see “A new machine” below.

**A tenant with clusters of its own.** Account, People, Access keys and Activity, and a line that the app is for the rest.

**The provider.** A page that says so: the app with its address, and the tenants the person may enter. A super admin can enter any, and then a bar says on every page that they are a guest there. Entering changes the tenant everywhere the person is signed in, also in the app, because `switch-tenant` works that way. The page says that before. The bar is for super admins only: everybody else who may enter a tenant is a member of it.

## How a page is answered

1. The pages are ordinary paths of `Kit.Path`, marked as public and without keys. So the refusal of other sites, the limit of a body and the judging of a path are those of every route. `Kit.Tree` has none of them, and answers JSON while the stored keys cannot be read.
2. The portal finds out who is there: `/api/auth/session`, `auth/me/tenants`, `rbac/effective` and `vdcs`, all at once. The rights only shape the menu and the buttons. A role can hold for one vDC only, as its pool. The routes of one machine and all that ask `vdc.May`, such as costs and public addresses, count that. Older ones, such as those for networks, new machines and a backup, ask for the connection or a node. Their entries and buttons show only when a scope in `permission_details` covers that (`v.mayWide`, beside `v.may`). Rights that begin with `admin.` count only over the whole tenant.
3. It asks the routes of the page, at once where it can. A part that fails says so in its place, and the rest of the page stays. A figure that nobody could read is never shown as 0.
4. After a change it answers 303 to a page, with a line about what was started.

The requests go through `Kit.Ask` (`docs/mcp.md`) with the cookie, and never with `Authorization`. It passes on the host, the address of the visitor, `User-Agent`, `Accept-Language`, `X-Forwarded-For` and `X-Forwarded-Proto`. So the lock after wrong passwords, the audit log and the list of sessions see the real client. Each request starts from an empty context, so a second change made from one page does not lose its audit row. A crash in a route is caught there. Otherwise it would end the server. Reading ends when the visitor leaves, and after 30 seconds. A change goes on, and the page waits for it for 3 minutes at most, because an apply of networks takes up to two. Cookies that a sign-in route sets are passed on. Nothing is kept between requests, so a server that takes over goes on with the next click.

## Signing in

- **Password.** The form has the address, the password and “Code, if you use a second factor”. When the code was missing, it says so and the password is typed again. The portal never puts a password into a page or a cookie. It reads `/api/auth/csrf` and posts to `/api/auth/callback/credentials` or to `ldap`. When the directory is on, the form asks which of the two the account is from, because a wrong password counts for each that is tried. When local sign-in is hidden, there is no form. While the server cannot read its stored secrets, `auth/providers` does not answer, and the form for a password shows: that way still works.
- **Single sign-on** is a link, `/portal/sign-in/with/{provider}`, and no form. Chrome applies `form-action` to redirects after a form, so a button would be stopped on its way to the identity provider. The link uses the public address of the server (`NEXTAUTH_URL`), because the cookie for the way back belongs to it.
- **A tenant with its own identity provider** has the address `/portal/sign-in?at={slug}`. Only it shows the button, because the list of providers must not name customers. With `force_sso_redirect` it goes there at once, except after a sign-out or an error. The browser remembers the slug, so that the button is there again after a session has ended, and it remembers a sign-out until the next sign-in.
- **Signing out** ends the session here first. When the identity provider has a page for it, the answer to the form is a page that leads there with the header `Refresh`, and also has a link: a redirect would follow the form, and `form-action` would stop it. Chromium does exactly that, and lets the header and the link through.
- **The way back.** A failed sign-on and a sign-out at the identity provider lead to `/login` today. `backend/server/rest.go` sends that to `/portal/sign-in` with the code of the error, and `/login/{slug}` to `?at={slug}`. `/` shows a link to the portal beside the address for the app. After a sign-in the person is where they wanted to go, if that is below `/portal`.
- A user who must set up a second factor gets that page first. Recovery codes and other secrets are in the answer to the form itself, once, and a line says that they do not come again.
- `/portal/invite` and `/portal/password` are those of `docs/invites.md`. All pages send `Referrer-Policy: same-origin`. With `no-referrer` a browser sends `Origin: null` with a form, and over plain HTTP the server would refuse it.

## From a refusal to something a person can do

`problem.go` turns each answer other than 2xx into a sentence, what to do, and where. It looks for the `code` in the words of the area, then in the common words, and then at the status. The page has the status of the route.

| The route answered | The person sees |
|---|---|
| 401 | the sign-in, and then the page again. After a form: “You were signed out. Nothing was changed.” |
| 403 `ENROLLMENT_REQUIRED` | the page for the second factor, and then back |
| 403 `Permission denied: …` | “Your role does not allow this”, the right in words, and that an administrator of the tenant can give it under People |
| 404 | “This is gone, or it is not yours”, and the list it was in |
| 400, 422 with `details.fieldErrors` | the form as typed, each sentence at its field, and the first of them has the focus |
| 400, 409 with other words | the form as typed, with the sentence of the route on top |
| 409 with `violations` | each limit that is too small, the usage, and that the provider can raise it |
| 409 with `seen`, such as `LOOK_FIRST`, also inside `data` | a question: what changes and what else takes effect. Its button sends the same form with `seen`. `v.asksBack` words it as the page that led there |
| 409 because it was changed meanwhile, `vm_moved`, `RULES_CHANGED` | the form with the values of now beside those that were typed |
| 409 `PASSWORD_NOT_OWN`, on joining a tenant | that somebody else may know the password. With the `way` `letter` a button for a letter with the link to a new one, with `account` the page Account, and with `provider` that the provider can add the person. The invitation stays open |
| 409 `ONCE_RUNNING` | “This is still being done”, with a button that sends the same form. The script presses it after `Retry-After` |
| `ONCE_UNKNOWN`, `ONCE_NO_ANSWER` | the thing from `look`, a link to the list it would be in, and a second button “It is not there, make it”, which takes a new key |
| 422 `ONCE_OTHER_REQUEST` | what the first form was about, the same link, and “Make another one” with a new key |
| 429 | how long to wait |
| 503 `ONCE_NOT_STORED` | “Nothing was done this time. If you sent this before, it may have been done then.” The button tries again with the same form and its key |
| 503 with another code, 409 `NETWORK_PAUSED` or `BALANCERS_PAUSED` | “Not possible at the moment. Nothing was changed.”, and the sentence of the route. The button tries again with the same form |
| 5xx or nothing, for a part of a page | “This could not be read”, with a link to try again |
| 5xx or nothing, for a change | “Nobody knows whether this was done. Look at the tasks before you try again.” A change that makes no task says where else to look (`question.seenIn`), such as “the rules” or “the walls”. It is never sent again by itself. A form with a key has a button that sends it once more, because it is not made twice |

- “Nothing was changed” stands only where that is sure: 401, 403, 422, and the codes in our list. A form with a key may have been sent before, so there it is “Nothing was changed this time.” Another refusal shows its own sentence without it, because a route may have done a part before it refused, and `NETWORK_CHANGE_WAITS` says that something is written down.
- Words of Proxmox that people meet often have a sentence of their own, such as a machine that is locked by a backup, runs already, or does not run. Others name hosts, so the page does not show them. It shows a number that is in the log of the server with the route, the status and the text.

## Forms

- Each form carries the tenant it was made for. If the person works in another one now, for instance in a second tab, nothing is sent, and the page offers to go back.
- A form that makes something has a key for `Idempotency-Key`, see `docs/safe-retries.md`. The second page of “New machine” has settled everything: the host from `vdc-placement`, the number from `nextid`, and the whole body. So the same form sent twice makes one machine. Its key is that of the first page. A browser keeps no page that answers a form, so whoever goes back to the second one sends the first form again, and gets another number. With the same key, the route then says that the machine was made, and offers to make another one. A number that was taken meanwhile gives the second page again with a new number.
- **The same form once more**, after a question or a pause, has no field. What was typed can hold a password, so all of it is in one value that is sealed like a cookie, for 30 minutes. It belongs to the address of the form and to the person.
- Configuration, firewall rules and records go back with the digest that was shown. `PUT G/config` takes it as `seen`, and answers 409 once the configuration is another one. Its field `digest` counts only for a disc, because Node ignores it otherwise and a recording has that. A form for notes has a hash of them, which the page compares first. A secret field never comes back filled. Forms have at most 1 MiB, and there are no uploads.
- **A firewall rule is known by what it says.** Its address names its place, but the place changes when somebody adds another rule. So a form carries a hash of the rule it showed, with how many rules say the same. The page looks for that rule, also at another place, and sends its place of now with the digest of the list it has just read. When it is gone, was changed, or stands elsewhere and is there twice, nothing is sent. Only the fields that somebody changed are sent, because a rule can have a macro or source ports, which the form does not show.
- **A form with several lines**, such as allowed destinations, shows the filled ones and two more (`v.room`, `ui.Line`). Its fields are called as the route calls them, `outbound.allowed.0.to`. Empty lines are left out and the others close up before anything is sent (`v.several`), so a refusal of the route stands at the right line.
- What deletes has a page of its own, `…/delete`, which says what goes and what stays. For machines, networks and everything with data the name is typed. That is so for going back to a snapshot and for replacing a machine with a backup too, because both destroy what is there now. The number of a machine can belong to another one since the form was made. So the form also has its identifier (`marked.Identity`), a snapshot or a backup is named with the moment it was made, and a disk with its volume. If one of them is another now, nothing is sent. When a balancer or a database still uses a network or an address, the route refuses (`vdc.Uses`), and the page shows the names.
- **A rule that opens more than it seems asks first.** The untouched form for a new rule would let everybody in on every port. So a rule that names neither an address nor a port is a question, “Let everybody in to web-01?”, before it is sent. The network 0.0.0.0/0 counts as no address. A rule of ours that refuses the rest, such as that of a public address, is another reason to ask: when a rule that lets somebody in would stand above it and also counts for its card, the question names who reaches what there. That is so for a new rule, for one that moves up, and for a change that makes a rule wider. The form for a rule says which card “All cards” includes. The answer holds only for the rules as they were shown. These questions are those of the page, and the route does not ask them.
- **A form that is sent twice does no more than one.** A disk is made larger to a size and not by one. A copy and a new machine from a backup have a key. The host for a new machine is sealed in the form, because nobody has to see it. A new firewall rule needs no key: the form has a hash of the rules that were there, and the route refuses a rule that says exactly what another one says. When such a rule came since, it is this one, and the page says that it is there. The button “Up” says above which rule it goes, and does nothing when the rule has passed that one. When a rule is deleted and another one does the same, the page names it.
- A deleted database keeps its backups. Removing them is a page and a route of its own, which also sends the day until which they are kept, as it was shown. So a deletion that is sent twice never takes them (`docs/databases.md`).

## A new machine

It is an area of its own below the machines, `/portal/machines/new`, and shows as part of their entry in the menu. `/portal/machines/new/{vdc}/{from}` is the same for one vDC, where `from` is `image`, `blueprint` or `blank`. Each has a page of its own, because each needs other things typed.

**The first page asks for little.** Only the name and a way to sign in have no answer yet. The first image, the size that the image recommends, the usual storage and the first network are chosen. The images of the tenant and those that the provider gave it come first, then the popular ones, and the others open below. Each image and size says how much it takes, and beside them stands what is left of the limits. A size that does not fit says so. The page has no prices yet: the lines of `D/costs` have them for what a vDC uses already.

**It refuses only what no machine can have**, at the field: a name with a space, a size that is no number, an image that is not in the list, or a key that is none. A private key is refused. Before anything else, all that is no public key is taken out of what was typed as keys, so none of it ever comes back in a page, whatever else is refused. Without a key, a password or the settings of a blueprint nobody could sign in, so one of them is needed. Whether something fits, and whether the person may do it, the routes decide.

**The second page** shows all of it once more, and what the limits look like with the machine. It names no host. It carries the finished request, sealed with everything that was typed, because that can hold a password. “Change something” leads back to the first page as it was typed, but the password has to be typed again.

- **From an image or a blueprint** the machine goes through `templates/deploy`. With a key, that route refuses a number that is taken at once (`docs/safe-retries.md`). Then `/portal/machines/new/made/{deployment}` follows it, and says the address and the command to sign in when it is ready. When it was not finished, the page says what is left: nothing, a machine that is not set up, one that only has to be started, one that waits for its wall (`docs/guest-walls.md`), or that nobody knows. The record has that from the server, because only the server knows how Proxmox answered (`guestMade` in `docs/safe-retries.md`). Why it failed is in words where a person can do something about it. The rest is behind a number, as for every other answer. A blueprint keeps its settings, but not its network, VLAN and address.
- **Without an image** the values come from `backend/blank`, which the app uses too. Where the vDC allows only some processors, the server chooses one. The machine starts at once when there is a disc to install from. The answer is the list of machines, because the page of a machine is there only when the list has it. In a network without DHCP it also has the address that somebody has to type in, with its prefix, the gateway and the DNS servers. That line shows once. The same stands for good on the page of the machine, as a part for whoever may see networks.
- **An image that is a disc** is offered when it is on a storage. The second page takes the address from `ipam/next-free`, because the route wants to know it before the installation. The last page has it once more, with all that has to be typed in.
- **An answer that got lost** ends at “Nobody knows whether this was done”. If a person makes it again and the number is taken, it is most likely the machine from before. So the page then leads to the machines. Until then it keeps to that number, also when something else was refused in between, because another number would make a second machine.
- **Networks, storages and limits come from `GET vdcs`**, which every page has already. `C/storage` would lack most storages: it leaves out all that vDCs can share, and the usual storage of a vDC is always such a one.

## With and without script

Everything works as links and plain forms. `portal.js` is one file of our own and adds only this:

- **Parts that stay fresh.** An element with `data-live` (`ui.Live`) is read again from the address of the page: every 3 seconds while a task runs, otherwise every 15. Not while the tab is hidden, the focus is inside, or a dialog is open. If it fails, the old content stays with its time. It stops 10 minutes after the last key or click, because each request counts as a use of the session and would keep it alive. When the work ends, the page is loaded once more, unless somebody is at a field. A part that says that it is over (`Over`), such as a new machine that is ready, is not read again.
- These requests have the header `X-Portal-Live`. The server then leaves out the parts that take long and are not marked, such as the backups of a machine (`v.live`), and keeps the line for the next page, because nobody reads this one.
- A form is sent once, and its button says that it works. A question opens as a dialog instead of a page: the script takes it from its page, so a button only says that it leads to one (`Asks`). Copy buttons. Times in the zone of the visitor, otherwise in UTC. The button for the menu of a phone also closes it. The button inside `data-again` is pressed after that many seconds.

**No htmx.** We need one thing of it, to replace a part. Its attributes would start requests also when somebody got them into a page, which the policy below does not stop. By default it allows `eval` and writes a style into the page. If our file grows beyond these points, this is worth another look.

**The screen** needs script. The page posts to the portal, which asks the console route and hands on the one-time address and password. noVNC then opens `/ws/console/{id}` itself, within the 30 seconds a pass lives. That is `screen.js`, a file of its own, because only this page needs noVNC. Each new connection is a new form, so each is in the audit log. Without script, and for who opens the address, the page shows the still picture of `screenshot`. It comes from an address of the portal, because that of the route names the host. From ProxCloud's notes: show a dot when the guest sends an empty pointer, scale again after connecting and when the box changes, give the box a fixed height, and type pasted text key by key, because a text console has no clipboard. The script presses Shift itself, as on a keyboard of the United States.

## What the browser may do

`default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`

- No inline script or style, no `eval`, no exception and no nonce. `data:` is for noVNC. The QR code of a second factor is drawn as SVG, because templ writes no `data:` address into a page. The page with the screen adds `wss://` (or `ws://` without https) and the own name to `connect-src`, because not every browser counts it as `'self'`.
- Pages have `Cache-Control: no-store`. Files are in `backend/portal/static` and have a hash of all of them as a folder in their path, `/portal/static/{hash}/portal.css`, and may be kept for a year. So files that name each other, as the stylesheet does with the typefaces and noVNC with its modules, stay as they are. Another hash is 404. templ escapes all text. `templ.Raw`, its `css` and `script` blocks and `style=` are not used, and `TestNothingUnescaped` looks for them, and for every other way around the escaping, such as `templ.SafeURL` or attributes whose names are only known when the page is made. Bars and graphs are SVG made by the server, whose lengths are attributes and no style.

## Looks

- The five pages in `backend/portal/ui/sample/testdata` settled it, and `TestLikeTheReference` compares the parts with them. An operations ledger: dense, at 14 px, with ruled lines instead of boxes and shadows. A page is a head with its facts and actions, and parts with the title at the left. Limits are rulers with ticks. The typeface is Atkinson Hyperlegible Next, with its Mono for addresses and keys, because it keeps `0` and `O`, and `1`, `l` and `I` apart. Both are inside the program (74 KB, SIL Open Font License), as they were published. Their license lies beside them with the copyright of both, and `packaging/notices` prints it, as it does for every license among embedded files. One accent color, only for the main button, links and the current place. A state is a word with a shape, never a color alone.
- **Branding** comes from `settings/branding/public`: name, logo, icon, color, and the links for help. The color is a file, `/portal/look/{file}`, that comes after the stylesheet. Its name must be six hexadecimal digits and `.css`, anything else is 404. The server darkens it for the light look, and lightens it for the dark one, until text has a contrast of 4.5 on every background of that look, also in a note and under the mouse, and until the text on the main button has it too. A browser keeps it for a day, because its path has no hash.
- Light and dark follow the system, or a choice kept in a cookie. No movement with `prefers-reduced-motion`. At 360 px the rows of a table become blocks with the name of each column, and nothing scrolls sideways but a graph.
- Each field has a label and its error is tied to it. Every page has one heading, a link to skip the menu, visible focus, and targets of at least 24 px, apart from links inside a sentence. Fresh parts are announced politely.

## Pages and the routes they ask

A, O and V are Tenant Admin, Tenant Operator and Tenant Viewer. `C` is `/api/v1/connections/{id}`, `G` is `C/guests/{type}/{node}/{vmid}`, `K` is `/api/v1/guests/{key}`, `D` is `/api/v1/vdcs/{id}`. The rest is below `/api/v1/`. The rights were read in the code for a tenant with vDCs.

| Page | Routes | Right, and who has it |
|---|---|---|
| every page | `/api/auth/session` `auth/me/tenants` `rbac/effective` `vdcs` `broadcasts/active` `settings/branding/public` | signed in. Who may see no vDC has none |
| Sign-in, sign-out | `auth/providers` `/api/auth/csrf` `/api/auth/callback/…` `/api/auth/signin/…` `auth/oidc/logout-url` `/api/auth/signout` | anyone |
| Invite, new password | `invites/accept` `auth/password/forgot` `auth/password/reset` | anyone with a link |
| Tenants | `auth/switch-tenant` | own |
| Overview | `vdcs` `vms` `backups/coverage`; `tasks/running`; `D/costs` | `vm.view`, `connection.view`, `costs.view`: AOV |
| Machines, a machine | `vms` `G/status` GET `G/config` `G/guest` `K/tasks` `tasks/running` `C/rrd` | `vm.view` AOV |
| its reserved addresses | `D/vnets/{vnet}/ipam` for each managed network | `sdn.vnet.view` AOV, on the connection |
| Power | POST `G/{action}` | `vm.start` `vm.stop` `vm.restart` `vm.suspend` AO |
| Screen | `G/screenshot` POST `G/console` `/ws/console/{session}` | `vm.console` AOV |
| Snapshots | GET `K/snapshots`; POST, PUT, DELETE | `vm.view` AOV; `vm.snapshot` AO |
| Backups of a machine | `guests/{vmid}/backups`; POST `C/nodes/{node}/vzdump`; `C/cluster/nextid` `C/vdc-placement` POST `C/nodes/{node}/restore` | `backup.view` AOV; `vm.backup` A; with `backup.restore`, and `vm.delete` to replace, A. These routes ask on the host and the cluster, so a role for one vDC alone cannot do it, and the page offers nothing |
| Size, disks, cards, notes | PUT `G/config`, POST `G/disk/resize`, PUT `K/notes` | `vm.config` AO, within the limits of the vDC |
| Firewall rules | GET `firewall/vms/…`; its changes | `node.view` AOV or `vm.firewall`; `vm.firewall` A, see below |
| Walls of a machine, each protection with its own state, and under Machines the list of a vDC (`/portal/machines/walls`) | `G/walls`, with `?outbound=` for the question before blocking and opening; `D/walls` | `vm.view` AOV, `vm.walls` A |
| Delete, copy | DELETE `G`; `C/cluster/nextid` POST `G/clone` | `vm.delete`, `vm.clone` A. A copy needs `vm.view` on the cluster too, for its number |
| New machine | `templates/catalog` `templates/blueprints` `C/vdc-placement` `C/cluster/nextid` `templates/hardware-hints` `D/vnets/{vnet}/ipam/next-free` `templates/deploy` `templates/deployments/{id}` `D/vnets/{vnet}/ipam`; blank: `C/nodes/{node}/storage/{storage}/content` POST `C/guests/{type}/{node}` | the lists AOV; `vm.create` for the whole tenant or its connection, and `vm.start`, A |
| Networks | `D/vnets` `D/vnets/{vnet}` `…/ipam` `D/evpn-networks` | `sdn.vnet.view` AOV; create, edit, delete A |
| Public addresses, Load balancers, DNS, Databases | `D/public-ips…` `D/balancers…` `D/balancer-certificates…` `D/dns/…` `D/databases…` | `….view` AOV, `….manage` A, as their designs say |
| Backups | `backups/coverage`; `C/backup-jobs…`; DELETE `pbs/{id}/backups/{backup}` | AOV; `backup.job.*` A; `backup.delete` A |
| Costs | `D/costs` `D/costs/export`; `D/costs/budget` | `costs.view` AOV, `costs.manage` A |
| People | `users` `rbac/roles` `rbac/assignments` `invites` `admin/users/{id}/sessions` `admin/users/{id}/2fa/…` | `admin.users` and `admin.rbac` A |
| Access keys | `settings/api-tokens…` `service-accounts…` | `admin.apitokens` A, only with `apiSelfService` of the tenant |
| Activity | `tasks/running` `events?source=tasks`; `audit` | `connection.view` AOV; `admin.audit` A |
| Account | PATCH `users/{id}` for the name, `auth/password`, `auth/2fa/…` `auth/sessions…` | own. An account of an identity provider has no page for the password |

## What tenants cannot do today

Two things were missing in the routes. They are done in their own packages, before their pages.

- **Firewall rules of a machine.** Every change needed `node.manage`, which no role of a tenant has. The permission `vm.firewall`, for Tenant Admin only and checked on the guest, opens the routes of one guest in `backend/firewall/firewall.go`: read its rules and options, add, change and delete a rule, and the options. There it may only switch the firewall on (`enable`) and set `policy_in`. Everything else is 403 `OPTION_OF_PROVIDER`, also switching it off. The page says so before somebody switches it on. The firewall of the cards stays with the provider. The right counts only in a tenant with vDCs. Everyone with `node.manage` keeps what they have, and who has neither gets the same refusal as before. API tokens do not get it, because `firewall:write` includes `node.manage`. The code is `backend/firewall/tenant.go`. With this right alone:
  - No change goes while the guest is in a zone, because then the provider decides: 409 `ZONED`. It is in one from the moment somebody chose it for the zone, also before that was applied, until nothing of the zone is left at it. Reading goes on.
  - **A rule with a mark of ours (`[pc-…]`) stays as it is**, 409 `MANAGED_RULE`. A rule is named by its position, and that can change at any moment. So who changes, moves or deletes one has to send the digest of the list they saw, otherwise it is a 400. The server reads the list, looks at the rule in that place, and sends the digest of exactly that list with the change. If the caller saw another list, or it is another one when the change arrives, the answer is 409 `RULES_CHANGED` and nothing was changed.
  - **A rule without a mark belongs to the tenant**, whoever wrote it. So after the update a Tenant Admin can change or delete the rules that a provider wrote by hand into the firewall of a guest, let in what no rule fits, and let something out above a policy of the provider that refuses it. What has to stay belongs into a zone, or into the firewall of the cluster or of the node. `docs/install.md` says so to who updates.
  - **Nobody forges a mark.** A comment that starts with `[pc-` is refused, also in capitals and after spaces or letters that nobody sees, because Proxmox drops spaces, and so is one with a line break. Otherwise the job of the walls would take the rule for ours and delete it, or it could pass for our last one. The groups of zones (`pcz-…`) cannot be used either.
  - No rule that stands above our last one goes below it with `moveto`. Those that are below already, such as rules that somebody wrote before a wall came, may change places among themselves and go up. A move changes nothing else, so `moveto` stands alone. Proxmox puts a new rule on top in any case, so adding one needs no digest, and a `pos` is refused. New rules of one guest are written one after another. One that says exactly what another one says is refused with 409 `RULE_THERE`, because it does nothing, and whoever deletes one of the two would think that it is gone. A guest has at most 200 rules without a mark when a tenant adds one, then 409 `TOO_MANY_RULES`: all nodes read them from a file system that they share.
  - **What is wrong with a value** is said by the server, at its field: addresses, ports, protocol, card, level of the log. A field that nobody knows is refused, because a rule without its source would be wider than somebody meant. What only Proxmox can know, such as whether a list of addresses exists, comes back as a 400 with its words. Spaces beside the commas of a list are taken out, because the pages show lists that way.
- **The own password.** `PATCH users/{id}` changes it without asking for the old one. In a browser that is too little. `POST /api/v1/auth/password` takes `{"password", "totpCode", "new"}`, checks the old password and the code with the usual lock, applies the rule for passwords of `docs/invites.md`, and ends all other sessions with their access to Kubernetes. In the transaction that stores the password it writes the row in `own_passwords`, which says that the person set it themselves, and goes on saying that it goes back to a letter if the old one did. An account of an identity provider gets 409 `PASSWORD_ELSEWHERE`. The usual lock is that of the second factor: five wrong tries in 15 minutes, whatever the security policies say, and then 429 `TOO_OFTEN` with `Retry-After`. A wrong password or code gets 403 `WRONG_PASSWORD`, and a code that is missing 400 `TOTP_REQUIRED`. It is not 401, which a page takes for the end of the session. What the form gets wrong (400 `PASSWORD_RULE` or `SAME_PASSWORD`) comes first, because a code works only once. The key `new` names no secret, so the row in the audit log leaves out the body of the request.
- Stopping a task needs `node.manage` too. That stays, and the portal has no button for it.

## How several people add pages

An area owns the first part of its path, and is three files: `publicips.go`, `publicips.templ` and `publicips_test.go`. Nobody edits a list. An area can also lie below another one, as `machines/new` does. It belongs to the entry of that one in the menu then, and its pages lead back there. An area can also have no page at all, only a part on the pages of others, as `machines/addresses` has on that of a machine.

```go
func init() {
	add(area{
		path: "public-ips", title: "Public addresses", menu: network, order: 30,
		needs: "publicip.view", // only for the menu
		pages: []page{
			{at: "", show: publicIPs, asks: []string{"GET /api/v1/vdcs/{id}/public-ips"}},
			{at: "{vdc}/{ip}/attach", show: askAttach, send: attach, asks: []string{
				"GET /api/v1/vdcs/{id}/public-ips/{ipId}/plan", "POST /api/v1/vdcs/{id}/public-ips/{ipId}/attach"}},
		},
		words:   map[string]words{"PUBLIC_ADDRESS": {say: "This machine has a public address.", do: "Take it off first."}},
		machine: addressesOfMachine, // a part on the page of a machine. "overview" is the same for the first page
	})
}

func publicIPs(v *visit) templ.Component {
	list, no := ask[addressList](v, get("/api/v1/vdcs/", v.vdc.ID, "/public-ips"))
	return publicIPsPage(v, list, no) // no is nil, or what to say in its place
}
```

- `get`, `post`, `put`, `patch` and `del` take a piece of the route, a value, a piece of the route, and so on. `ask` escapes each value, takes an empty one or `..` for something that is not there, and refuses a route that the page does not list in `asks`. `where` adds a query, `with` a body, and `once` the key of the form. A part of a page (`machine`, `overview`) may ask what any page of its area lists.
- `no` is a component: `@no` stands in the place of what could not be read. A page that is about one thing returns `v.failed(no)`.
- After a refused change, `v.again(no)` runs `show` once more, so the form has the values of now. `v.field` and `v.pick` put in what was typed and what is wrong with it, and `v.wrong` is for the top of the form. What a form does not show, for instance because it has no such field, stands above it, so nothing gets lost. When the answer asks for another page, such as a question, `again` returns that one. After a success, `v.done` leads to a page with a line about what was started.
- `v.sends` makes the hidden values of a form, and `v.makes` those with a key. `address` builds the address of a page and escapes each part.
- A page with `send` and without `show` is for a button. Whoever opens it gets to the page above it.
- `needs` counts a role that holds only for the vDC that is open. An area whose routes ask for the connection or a node sets `wide: true` beside it. `in` says that a tenant with clusters of its own (`customers`) or also the provider (`everywhere`) has the area, and `when` is for anything else, such as `apiSelfService` of the tenant. An `open` area is for people who are not signed in.
- `{vdc}` in a path opens that vDC, so `v.vdc` is always the one that the page is about. One that is not theirs is 404.
- In a path, a parameter is a whole part. Two pages may fit the same address only when one of them is the more exact one. Otherwise Go's `ServeMux` ends the server at its start.
- `Register` keeps three functions of the server: `Kit.Ask`, not `Kit.Answer`, and `Seal` and `Unseal` of the sessions for short notes in cookies. An area gets a `visit`, which has no way to a database or a cluster.
- `backend/portal/ui` has the shared parts, one templ file each: `Frame` and `Alone` around a page, `Head`, `Part`, `Table`, `Facts`, `Limits`, `Graph`, `Steps`, `State`, `Note`, `Empty`, `Button`, `Form`, `Line`, `Search`, `Field`, `Pick`, `Question`, `Changes`, `Live`, `Time`, `Pages` and `Copy`. Its package comment has the rules, and each part says when to use it. The drawings are not exported, because a shape needs its word. `ui/sample` builds whole pages from them, as examples and to look at: `go test ./backend/portal/ui/sample -write <folder>`.
- `forRight` opens a page about a machine for who holds a right. The routes decide, but nobody should fill in a form to be refused then. `onMachine` makes such a page, and `v.machine` finds the machine.
- `TestEveryPageEveryRole` in `roles_test.go` has a line for each page with its status for every role. A new page adds one.
- `backend/portal/ui/uitest` checks a finished page: labels, errors at their fields, ids, names of columns, buttons with the name of their row, no inline style or script. Every test of a page calls `uitest.Check`.
- `backend/portal/portaltest` runs the whole server with a tenant that has two vDCs, one person for each role, one whose role holds for one vDC only, a neighbor on the same cluster, a tenant with a cluster of its own, the provider, clusters of `harness/lab`, and a Backup Server with a namespace for each vDC. Its browser opens links and presses buttons by their words, sends what a form carries, and checks each page with `uitest` and for the headers. Such a test is in the package `portal_test`, because `portaltest` imports the server and so the portal.

**templ** is `github.com/a-h/templ` v0.3.1118 (MIT). At run time it needs nothing but the standard library. The generated `*_templ.go` files are committed. `TestGenerated` in `backend/portal/templates` makes them again in memory with the parser and generator of the same module, and compares. `go test ./backend/portal/templates -update` writes them, so nobody installs a tool. That package imports no template, so it also works while the generated code does not compile, which is so after every new component. This adds `github.com/a-h/parse` for tests.

**noVNC** is the only copied program: `core/` and `vendor/pako/` of the tag v1.7.0, from the source archive on GitHub, unchanged, with `LICENSE.txt`, `AUTHORS` and its license texts. It is under MPL-2.0, parts under MIT and BSD, so its files stay together in `static/novnc` and are served as they are. They are modules that browsers load without a build. A test compares them with a list of SHA-256. `packaging/notices` prints its licenses too, and the portal links to them.

## Who, and what is stored

- No new right for the portal itself, and no way in for API tokens. It is there after the update, and opens nothing that the same session could not reach before. A provider who does not want it blocks `/portal` in the proxy in front. Links in invitations then lead nowhere.
- No table and no migration. `own_passwords` belongs to `docs/invites.md`. The audit rows are those of the routes. Cookies besides those of the sign-in: a note for the next page (sealed, one minute), the token of an invitation or a new password (sealed, 30 minutes, see `docs/invites.md`), the look, the slug of the sign-in and that somebody has signed out, and the chosen vDC in `pc_vdc_context`, which the routes know already.

## The comparison with Node

Node's pages were dropped, so no recording has a page. The portal changes no route. The groundwork explains `vm.firewall`, in the category `vm`, in `rbac-reads`, `rbac-effective` and `TestSeed` with the list `ourPermissions`, see `docs/tenant-costs.md`. The `firewall-*` scenarios must stay equal without a new explanation. `firewall-grant-node` is the one to watch: its user holds every permission on one node, so also the new one, and must still be refused. They belong to the provider, where the new right does not count. `TestWhatNoRouteAnswers` is a test of our own and gets the new answers for `/` and `/login`.

## Not proven

Which user the images of the vendors let in when nobody names one, and whether a system comes up with the address and the keys it was given. noVNC against a real Proxmox and on a bad line. The way back from a real identity provider. Safari with `connect-src`. How many open pages one server carries, because each asks four to ten routes. Work with a screen reader. `docs/final-test.md` gets a line for each.

**Figures of a cluster that is away.** `GET vdcs` counted nothing for a vDC whose pool could not be read, as Node did, so the first page would have said 0. Now the figures of before stay, and the page says from when they are. The scenario `vdcs` explains the difference.

## Left out on purpose

- Pages for the provider, Kubernetes, graphics cards, moves between vDCs, restoring single files, the settings of single sign-on, and the switch for AI agents. The app has them, and an area can follow. Also SPICE, uploads of images, other languages, and encrypted notes, because their key would be in a page that the server makes.
- In the firewall rules of a machine: adding the rules of a security group, and macros, source ports and levels of the log. The pages show them, and the API takes them. The firewall of a card, which only the provider switches.
- For new machines: containers, networks where somebody chooses the VLAN, an address of one's own choice, high availability, a disc that a node fetches from an address, and saving a blueprint. The app has them.
- A key for new API tokens. A form for one that is sent twice makes two, and the second is in the list to delete.

## Build order

First comes the groundwork of `docs/self-service.md`: `Kit.Ask`, all permissions with their roles, `ourPermissions`, `backend/once`, `vdc.May` and `vdc.Uses`. Nothing below makes them. Steps 1 to 8 are the base, 9 to 11 the pages for what exists, and 12 those for the new features. Within these groups, 9 to 11 can go on beside each other, and so can the pages of 12. Each step starts with the test that fails.

1. **templ.** `TestGenerated` with the first part, the badge. Then `TestParts` in `ui/sample`: a label for each field, the error tied to it, unique ids, no inline style or script. *Done.*
2. **Asking.** `Kit.Ask` has its own test. `TestAsk` is about what the portal adds: cookies there and back, the address of the client in the audit log, two changes from one page with two audit rows, a route that takes too long, a visitor who leaves during a change, a route that crashed, a path that is not listed. Then `TestProblem` with every line of the table. *Done.*
3. **The frame.** `TestHeaders`, `TestFormOfAnotherSite`, `TestUnknownPage`. `TestBrandContrast` with 4,096 colors, and 404 for a file whose name is no color. *Done.* An unknown address answers 404 without a sign-in.
4. **Signing in.** `TestSignIn`: wrong, locked after the usual number, with a code, with the directory, back to the page, and a target on another site. `TestSignOn` with a stand-in identity provider, also with an error, for a tenant and after a sign-out. Then `TestWhatNoRouteAnswers`. *Done.*
5. **Who is there.** `TestVisitor`: vDCs, own clusters, the provider, a super admin in a tenant, two tenants, a second factor that is due, and a role for one vDC only, whose menu has the new features and no Networks. `TestFormOfAnotherTenant`. *Done, with the first page (the usage of the open vDC, and the parts that areas add), the choice of a tenant, a vDC and a look, and a page Account that has only these and the sign-out.* `TestPortalAsks` of step 7 is there too: it finds each route in `asks` on the whole server.
6. **Own account.** `TestChangeOwnPassword` in `backend/signin`: wrong, locked, a code, a short one, another session that ends, and a row in `own_passwords` that fits the new password. That route is built, with the invitations. Then the pages. *Done: name, password, second factor with another app and new codes, and where somebody is signed in.* A new name shows only after the next sign-in, because the session keeps the old one. The page says so.
7. **Machines.** `TestEveryPageEveryRole` starts here and lists each page with its status for A, O, V, somebody whose role holds for one vDC only, and another tenant. Every later step adds lines. Then `TestMachineMoved`. *Done.*
8. **One machine.** `TestPower`, `TestSnapshots`, `TestBackupAndRestore`, `TestResizeChangedMeanwhile`, `TestDeleteNeedsTheName`. *Done, also `TestDisks`, `TestCards`, `TestNotes`, `TestCopy` and `TestOverview`.*
9. **Firewall rules.** `TestTenantRules…` in `backend/firewall`: each role, one for one vDC only, a guest of another tenant, somebody of the provider with only this right, a guest in a zone, an option that is not allowed. A marked rule, an old digest, and a list that changes between the look and the write: our rule stays. A forged mark, also after a space and after a line break, and a rule that would go below our last one. Then the harness, and the page. *Done, with `TestFirewallPage`, `TestFirewallChangedMeanwhile`, `TestSwitchFirewallOn` and `TestFirewallWords`.* The page says when no rule counts: the firewall of the machine, of a card or of the whole cluster is off. The last comes from `clusterFirewall` of the walls, because a tenant cannot read the options of a cluster. Switching the firewall on first shows which rules wake up, and asks what happens to what fits none. It also names the cards that a sleeping filter for addresses would leave without any address, and says that only the provider can switch it off again. *Then, after a review: `TestOpenToEverybody`, `TestAboveOurRules`, `TestFirewallSentTwice` and `TestFilterWakesUp`, and `TestTenantRuleOnce` and `TestTenantRulesEnd` in `backend/firewall`.*
10. **New machine.** `TestNewMachine`: image, blueprint, blank where it is allowed and where it is not, over the limit, no host free, a number that is gone. `TestNewMachineOnce` loses the answer and sends again, and goes back as a browser does: one guest. `TestNumberOfNewMachine` makes several while an image is fetched. `TestNewMachineFails` lets each step fail. `TestPrivateKey` pastes the wrong half of a key in every way. The values of a blank machine come from `Plan.settings` in `desktop/client/create.go`, which moves to a small package `backend/blank` for both. *Done, and made in Chromium in every way at 360 and 1280 px, light and dark, with and without script, without a report of the policy.*
11. **What is there already**, one area and one test each: `TestNetworksPage`, `TestBackupsPage`, `TestActivityPage`, `TestPeoplePage`, and `TestAccessKeysPage` with `TestSecretShowsOnce`.
12. **What is new**, each when its routes are there: `TestInvitePage`, `TestPasswordPage`, `TestCostsPage`, `TestWallsPage`, `TestPublicAddressesPage`, `TestBalancersPage`, `TestDNSPage`, `TestDatabasesPage`. The first also with a password that somebody else set. Walls for a machine and for the list of a vDC (*done, with `TestBlockOutboundPage`, `TestWallTrouble`, `TestBrokenWall`, `TestWallNotInEffect` and `TestWallsOfVDC`*). Databases with a deletion that is sent twice and leaves the backups.
13. **Script.** `TestLive` checks what the server marks and answers. `TestVendored` for noVNC and `TestScreen` for the pass. Then `TestNotices` in `packaging/notices`. *Done.*
14. **A browser.** Playwright in Chrome, outside of `go test` and of this repository: every page at 360 and 1280 px, light and dark, with and without script, with the keyboard alone, and with no report of the policy. Then `docs/routes.md`, `docs/install.md`, `docs/final-test.md`, `docs/security-fixes.md` and `CLAUDE.md`.
