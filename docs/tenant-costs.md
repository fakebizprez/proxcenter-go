# Costs that tenants see

The provider already sees what each virtual datacenter (vDC) costs, on the page “Costs”. A tenant sees nothing of it. This is the design for the tenant's side: what the month cost so far, what it will probably cost, the months before, a file, and a budget that sends a letter. It extends `backend/showback`. It also says how public addresses, balancers and databases get a price.

Nothing here asks Proxmox. Every figure comes from what the server has counted already.

## What a person sees

**The tenant**, for one of its vDCs:

- The cost of this month so far, by kind: processors, memory, guests, storage by policy, graphics cards, and later addresses, balancers and databases. Each with how much, the price and the cost.
- A forecast for the whole month, the cost of each day, and the months before.
- The provider's note, such as “Without VAT. The invoice counts.”, and its own monthly budget with how much of it is used.

**The provider** decides for each tenant whether it sees costs, from which month on, and which note stands under them. This is off until somebody turns it on. The provider can open the same view of any vDC, to check what a tenant sees. All of this is on the page “Costs” of the app, where the prices are already.

The page of the portal is `backend/portal/costs.go`, see `docs/portal.md`. It shows the vDCs that the tenant can open there. One that was switched off or deleted is only in the route, which needs its id, and in the provider's view.

## What the figures rest on

| Kind | Counted in | By guest |
|---|---|---|
| Processors, memory, guests, storage | `vdc_usage_history`, one row for the whole vDC every 15 minutes | no |
| Graphics cards | `gpu_usage_hours`, one row for each guest and card per hour | yes |
| Everything new | `meter_hours`, see “Meters” | by address, balancer or database |

- **The usage history does not know guests.** The sampler reads each guest, adds them up and keeps only the sum. So the answer has no cost by guest, except for cards, and the page says so. `load_hours` is no way out: it says how busy a guest was, not what it holds, and a guest that is off has no rows there. Nothing is divided by guess.
- What counts is what guests hold, whether they run or not. Only cards have a second price for stopped guests. Time that was not measured is free, as in the provider's report.
- Days and months are in UTC. A month of storage is 730 hours, so storage costs a little more in a long month. A sum is rounded once, at its end, so lines can differ from their sum by a cent.
- The history has storages, not policies. A line of storage names the policies of the vDC on it, which is one at most: a storage has one policy. What is on a storage that is not measured is a line without a `storageId`.

**One sum.** The total of the tenant is the figure of the vDC in the provider's report, plus the figure of the vDC in the provider's bill of cards. It is worked out by the same code. The provider's report splits storage only where a storage has its own price. The tenant's lines are split further, for each storage that is measured, but only for show: the split never makes the sum. A storage can hold more than the guests do, such as disks without a guest. Then its line gets smaller, and the total no larger.

**Cards have their own currency** in their own settings. When it is another one than that of the other prices, nothing is added up: the lines of the cards have hours and no cost, and the provider's page says why.

## The answer

`GET /api/v1/vdcs/{id}/costs?month=2026-12`. Without `month` it is the running one.

```json
{"data": {
  "vdcId": "…", "vdcName": "Shop", "month": "2026-12", "closed": false, "measuredUntil": "2026-12-18T09:45:00.000Z",
  "currency": "EUR", "note": "Without VAT.", "total": 83.96, "noPrice": ["vm"],
  "lines": [
    {"kind": "vcpu", "unit": "Core-Hours", "quantity": 3342, "price": 0.01, "cost": 33.42},
    {"kind": "ram", "unit": "GiB-Hours", "quantity": 6684, "price": 0.002, "cost": 13.37},
    {"kind": "storage", "storageId": "nvme", "policies": ["Fast"], "unit": "GiB-Months", "quantity": 57.23, "price": 0.3, "cost": 17.17},
    {"kind": "card", "name": "NVIDIA L4", "state": "running", "unit": "Card-Hours", "quantity": 40, "price": 0.5, "cost": 20,
     "items": [{"name": "render", "vmid": 104, "quantity": 40, "cost": 20}]},
    {"kind": "vm", "unit": "VM-Hours", "quantity": 1671}],
  "days": [{"day": "2026-12-01", "costs": {"vcpu": 1.92, "ram": 0.77, "storage": 0.99}}],
  "forecast": {"total": 133.9, "perHour": 0.1531, "hoursLeft": 326.25, "approximate": ["cards", "noPrice"]},
  "months": [{"month": "2026-11", "total": 139.02, "currency": "EUR", "closed": true}],
  "budget": {"amount": 150, "currency": "EUR", "usedPercent": 56, "problem": ""}}}
```

- **A field that is left out is unknown, not zero.** A line without a price has no `price` and no `cost`, and `noPrice` names its kind. The total holds only what has a price, as in the provider's report. When nothing has a price, `total` and `forecast` are left out, and also when nobody measured the vDC in that month. One that was measured and held nothing has a total of 0.
- `items` are left out for a caller who may not see the guests of the whole vDC, which is `vm.view`. For a meter it is the right that the meter names. `incomplete` is true when the history of that month is not whole any more.
- A deleted vDC still answers, for the tenant it had last.

`GET /api/v1/vdcs/{id}/costs/export?month=` is the same as a CSV file: day, vDC, kind, name, quantity, unit, price, cost. It has a line for each day and line of the answer, so the sum of its lines is the total. It is not the FOCUS file of the provider, because that one has the list price beside the agreed one, and names the connection and the pool. Texts that a spreadsheet would run as a formula get a quote in front.

## Forecast

Cost so far, plus the hours left in the month times what the vDC costs in an hour **now**.

- “Now” is the newest sample of the usage. For cards and meters it is the last full hour.
- It is not “so far, divided by the days, times the days of the month”. That is wrong for weeks after somebody adds or deletes a large guest.
- It is left out when the vDC is not being measured: no sample for three intervals, or a counter that has not run for an hour. A counter only matters when the vDC had something in it this month.
- `perHour` has four decimals, or more when the first two digits come later. So 0 always means that nothing with a price is held, or that it is free, and never something small.
- `approximate` says what makes it rough: `cards`, because a stopped guest pays another price, and `noPrice`. A deleted vDC adds nothing more, and a month that is over has no forecast.

## Months that are over

The provider's report puts today's prices on every month. For a tenant that would mean that last year's costs change when a price changes. So a month is **closed**: three days after its end, the job writes the finished lines into `cost_months`, and the tenant sees those from then on.

- Until then the month is worked out anew each time and has `closed: false`. The three days are for the provider to correct a price. One that changes during a month counts for the whole of that month, and the page with the prices says so.
- Months before the one the provider chose are never shown. If the provider chooses an earlier month, the job closes it at today's prices.
- A month waits for prices, or a provider who turns this on before setting any would have to work each month out again. It stays open while nothing has a price. It also stays open while the vDC used processors, memory, storage or guests and none of these has a price: one for a card or an address does not say that the rest is meant to be free. A price of 0 does. A month with only cards or meters needs a price for them alone. When some of the four have a price and others not, it closes, and `noPrice` names the others.
- `months` has every closed month, and the last one also while it is open. An older one that is still open is not in the list, but can be asked for.
- **A deleted vDC keeps its closed months** as long as its tenant is there. It is found by its newest usage sample. When all of these are deleted, or when there were none, it is found by what a meter counted, and then by its closed months. These keep the connection and the pool, so the rights on them are asked as before. Only one that had nothing but graphics cards, because the usage was not measured, is not found any more.
- `rework` works a closed month out again at today's prices and replaces it. The answer and the audit log have the total of each vDC before and after. It is refused with 409 and the code `NO_PRICES` when a month could not close with the prices of today, because damaged or missing prices would put nothing in the place of a finished total. With `HISTORY_NOT_WHOLE` it is refused when the history of that month is not whole any more, because the result would be too small. That is also so when less of anything but storage is counted than before.
- **A month closes only when all of its history is there.** With a history of the usage or of the cards that is kept for less than 35 days none can, and the provider's page says so. Keeping it for longer brings nothing back. So whatever deletes old rows of the usage, the cards or the meters notes until when, in the same statement (`vdc.Purge`). A month that begins before the newest of these times stays open and has `incomplete: true`, however long the history is kept now. What was deleted before a server had this note is not known.

## What never leaves the server

The tenant's answer is a type of its own, filled field by field. It is not the provider's answer with fields taken out.

- The price of a line is what this vDC pays. Nothing says that it was agreed, or what the general price is. Kinds that the vDC did not use have no line, so their prices do not show. Only an offer, such as the sizes of a database, names a price before anything is used, see `Prices`. Whoever may order it reads that price, also without `costs.view`. Whoever may only look at what is there does not.
- Not in it: prices and names of other tenants, the names of the connection, its nodes and its pool, and who changed a price. The id of a storage is in it, because tenants see that in their list of vDCs already. There is no field for a private remark of the provider: what is not stored cannot leak.

## Meters

A meter counts something that the usage history does not see. The package that has the thing registers one while its routes are registered. `backend/showback` does the rest.

```go
// Meter is something of virtual datacenters that has a price of its own.
type Meter struct {
	Name       string // "public-ip". It is stored, so it never changes.
	Title      string // "Public addresses"
	Unit       string // of one for an hour: "Address-Hours"
	Monthly    bool   // the price is for 730 hours, not for one
	Category   string // the ServiceCategory of FOCUS, such as "Networking"
	Permission string // who may see each single thing, such as "publicip.view"
	// Count returns everything that is held now, in every vDC. An error leaves a gap.
	Count func(context.Context) ([]Reading, error)
}

// Reading is one thing that a vDC holds.
type Reading struct {
	VDC, Item, Name string    // Item is an identifier that stays, Name is for people
	Quantity        float64   // in the unit, such as 1 address or 4 processors
	Since           time.Time // it is not counted before this
}

// Measure adds a meter. A name that is taken or not allowed panics at the start.
func Measure(k *api.Kit, m Meter)

// Prices returns what this vDC pays for one unit in an hour, by the name of the
// meter. It is empty when its tenant does not see costs. A meter without a price
// is left out.
func Prices(ctx context.Context, db authz.Querier, vdc string, meters ...string) (prices map[string]float64, currency string, err error)
```

- **It is asked, and not told.** The other way would be that a package reports “taken” and “given back”. Then one forgotten way of deleting something bills it for ever. Here the table of the package is the truth, and it is asked every five minutes.
- Each pass adds the time since the last one to the hour of each item, as the counter of cards does, and splits it where an hour ends. It counts at most two intervals, so a server that was off for a day bills ten minutes of it, and a meter that fails once loses nothing. Each hour of an item knows until when it is counted, so a clock that is set back bills nothing twice. `Count` never asks a cluster. The time of the last pass of each meter is in the setting `costs.meters`, which is not there until something was held.
- The unit ends with `-Hours`. With a price for a month, the bill counts in months, as it does for storage: 73 `GiB-Hours` are 0.1 `GiB-Months`.
- `Permission` is for the `items` of a line. A name that is taken, a field that is empty and a unit of another form panic at the start.
- The prices are in `meter_prices`: a general one and one for a vDC. They are not in the settings of the other prices, because an older app that saves those would delete them. For the same reason PUT changes only the meters that it names. A price is stored with whether it is for a month, because `Prices` knows no meters.
- `Prices` is for a page that offers something, such as the sizes of a database. It takes the price of the vDC before the general one, and divides a monthly one by 730. The currency is that of the other prices. It does not say whether a price was agreed.
- Meters show in the provider's report and files too, or the sums would differ. A server where nothing is metered answers as today.
- **What runs as a guest in the pool of a vDC is counted already**, with its processors, memory and disk. A balancer or a database that is such a guest must not have a meter for the same things. It may have one for the service, or its guests stay outside the pool. Planned names are `public-ip`, `balancer`, `database-vcpu`, `database-ram` and `database-storage`.

## Budget

A tenant sets one amount for each vDC and month, of 0.01 or more and in cents. When 80 percent are used, and again at 100 percent, one letter goes to the tenant's administrators: the enabled members who hold `costs.manage` for the whole tenant, 50 at most. A super admin of the provider who is a member gets none.

- A budget only warns. It stops and refuses nothing. The page also shows when the forecast is above it, but no letter goes out for that, because a forecast moves.
- It uses the mail server that alerts use. The letter has the vDC, the month, the amount and the budget.
- `usedPercent` is rounded down. So it says 80 and 100 when a letter goes out about that, and not a little before.
- Whoever goes over both levels at once gets one letter, about the higher one. Another amount warns again, and the same amount does not.
- One reader is enough. An address that the mail server does not take, because its mailbox is gone, goes to the log and keeps the letter from nobody else. Whoever was refused gets no second try, also when the server only wanted it later: the others would get the letter again.
- What was sent is written down after the mail server took it for somebody. A letter that fails is tried again every hour of that month, and the budget shows the problem without the address of the server. A server that lets nobody in is asked once in a pass, and not once for each letter. After a crash a letter can come twice. That is better than none.
- A level can also be reached after the last pass of a month. So on the first day of a month the job looks at the one before once more, and tries every hour while the mail server is away. That does not concern a budget that was set in the new month, nor a month that the tenant does not see.
- The budget keeps the currency it was set in. When the provider changes the currency, the budget rests until somebody sets it again. Its `problem` says so, and `usedPercent` is left out.
- Only the running month of a vDC that is there has a budget. The provider sees it and cannot set it, and it cannot be set while costs are not shown.

## Routes

| Route | Who |
|---|---|
| GET `vdcs/{id}/costs`, GET `vdcs/{id}/costs/export` | the tenant with `costs.view`, or the provider with `admin.settings.view` and `reports.view`, as for its report |
| PUT `vdcs/{id}/costs/budget`: `{"amount": 150}`, or null for none | the tenant with `costs.manage` |
| GET `admin/showback/tenants` | the provider with `admin.settings` |
| PUT `admin/showback/tenants/{tenantId}`: `{"shown": true, "since": "2026-12", "note": "…"}` | the same |
| POST `admin/showback/tenants/{tenantId}/months/{month}/rework` | the same |
| GET, PUT `admin/showback/meters`: the meters with their prices | the same |

The list of tenants has those that can have vDCs, with the months that can be worked out again. It also names what is wrong, as `problems` with a code and a text: `NO_PRICES`, `CARDS_IN_ANOTHER_CURRENCY`, `NOT_MEASURED`, `HISTORY_TOO_SHORT` and `CARD_HISTORY_TOO_SHORT`. `NO_PRICES` is about processors, memory, storage and guests, whatever cards and meters cost.

## Who

- Two new permissions. `costs.view`: see what own vDCs cost. `costs.manage`: set their budget. Tenant Admin gets both, Tenant Operator and Tenant Viewer get `costs.view`. A tenant can make a role with only `costs.view` for its bookkeeping: it does not need `vm.view`.
- The costs are those of the whole vDC. So the right must cover it: for the whole tenant, its connection or its pool. `vdc.May` asks exactly that, for every new feature. A right on one guest, one node or a tag is not enough. The usage history of today is more generous there.
- `vdc.May` knows only a vDC that is there, and for its tenant only one that is switched on. `vdc.MayAlsoGone` also finds one that is switched off, because it goes on costing, and a deleted one by its id in the usage history, and asks the same about the tenant, the connection and the pool it had last. Neither can get a new budget.
- A vDC of another tenant and one that does not exist give the same refusal, so nobody learns which ids exist. When costs are not shown, the tenant gets a 404 with the code `COSTS_NOT_SHOWN`. The portal hides the page, because `auth/me/tenants` has `costsShown` only for a tenant that sees the running month.
- Every change is in the audit log: that of the budget at the tenant, the others at the provider. API tokens reach only the two GET routes, with the scope `costs:read`.

## What is stored

Migrations `20261226050000_tenant_costs.sql` and `20261226150000_tenant_costs_whole.sql`. All times are in UTC.

| Table | Holds | In the backup of the configuration |
|---|---|---|
| `tenant_cost_settings` | tenant, shown, since, note, when and by whom | yes |
| `vdc_budgets` | vDC, amount, currency, the month and level that was warned of, the last problem | yes |
| `meter_prices` | meter, vDC or empty for the general one, price, and whether it is for a month. No foreign key, because the last month of a deleted vDC still needs its price | yes |
| `meter_hours` | hour, meter, vDC, item, amount, until when that is counted, and the names as they were, with an index on vDC and hour | no, it is history |
| `cost_months` | vDC, month, tenant, name, connection, pool, currency, total, and the lines of each day as JSON | no, it is history |
| `history_deleted` | until when rows of `vdc_usage_history`, `gpu_usage_hours` and `meter_hours` were deleted | no, it is about the history |

Costs never keep a vDC from being deleted, so they have no line in `vdc.Uses`. Its budget goes with it. `cost_months` goes with its tenant. `meter_hours` is kept as long as the usage history. One Go server works, under the lease `tenant-costs`: meters every five minutes, months and budgets every hour. These are two loops, so that a meter never waits for a mail server or for the months of many vDCs. The second one takes the lease again before each vDC.

## When something goes wrong

- A meter that cannot be read leaves a gap and a line in the log. A vDC that fails is tried again after an hour. Neither stops the others. A month that is closed already is never written again by the job.
- Damaged settings of prices count as no prices, as today.

## The comparison with Node

- `showback`, `showback-settings`, `vdc-usage-history`, `admin-vdc-usage` and `vdc-gpu` stay as they are. No answer of theirs changes while nothing is metered, and the settings of the prices keep their form.
- New permissions change `rbac-reads`, `rbac-effective` and `TestSeed`, which list all of them. They need an explained difference. One list `ourPermissions` in `harness/ours_test.go` serves every new feature. `Step.ours` makes a `Rewrite` for each name and place, only in the steps whose answer shows our names. There is an error when a name does not appear in the step, and a difference when one appears that the step does not name, such as a right too many of a Tenant Viewer:
  - It drops the names from the lists of permissions at these places. Then it drops the entries of `body.categories` that held only them and are empty now.
  - An empty list stays an empty list. `null` in its place is still a difference, and “planted null is caught” in `TestHarness` proves it.
  - `body.meta.total` is a number and no list. `Step.Intended` explains it in “list permissions” and “list permissions with a token”. “viewer lists permissions” needs nothing, because Go refuses that one already.
  - `TestSeed` compares tables, so its SQL leaves out the same rows of `rbac_permissions` and `rbac_role_permissions`.
  - `admin-config-backup` counts the rows it exports. The roles have 59 more, and a `Rewrite` allows exactly these. A further permission changes that number.
- The categories are `costs`, `balancer`, `dns` and `database` for the permissions of these features, `vm` for `vm.walls` and `vm.firewall`, and `sdn` for `publicip.view` and `publicip.manage`. New names go to the end of the catalogue and of each role, because the recordings compare the order.
- The scope `costs:read` changes three steps of `api-tokens`, together with the other new scopes, see `docs/mcp.md`.
- The job writes nothing while no costs are shown and nothing is metered. It asks no cluster, so `holdJobs` needs no change.

## Not proven

- The amounts were never compared with an invoice. Before a provider shows costs, somebody should compare one month of one vDC with its guests by hand. `docs/final-test.md` gets that line.
- How well the sizes in the usage history fit thin storage and Ceph is only known from stand-ins. This design changes nothing about it.

## Left out on purpose

- Cost by guest. The sampler could keep a row for each guest and day, since it reads the figures anyway. That is a design of its own, and would only count from then on.
- Invoices, tax, discounts, payment and credit. This shows costs. It is no bill.
- One sum over all vDCs of a tenant, which the provider's report has, and a history of prices within a month.

## Build order

First comes the groundwork of `docs/self-service.md`. This feature needs from it:

- `costs.view` and `costs.manage` in the catalogue with their roles, and `ourPermissions`. `TestCostRoles` in `backend/seed` says who holds the two.
- The second lists of `backend/apitoken`, with the scope `costs:read`.
- `vdc.May`, and the search for a vDC by its id. `TestByID` in `backend/vdc`: a live one, a deleted one, none. `own` and `AnyHistory` use the search too, and `vdc-usage-history` and `admin-vdc-usage` must stay equal.

Each step starts with the test that fails. All are in `backend/showback` on `apitest`, unless a package is named.

All steps are built.

1. **Migration and switch.** `TestShown`: off by default, an unknown tenant, the provider's own tenant, a month that is none, a note that is too long, and everyone who may not. `TestRoundTrip` in `backend/configbackup` gets the three tables.
2. **This month.** `TestTotalIsTheProviders`: the same samples through both routes, with a storage that has its own price and one that holds more than the vDC. Then `TestStorageByPolicy`.
3. **Who.** `TestWhoSeesCosts`: each tenant role, a role with only `costs.view`, a right on one guest, a node, a tag, a pool and a connection, another tenant, the provider with half its rights, costs that are off, a month before the chosen one, and a deleted vDC for each of them.
4. **Leaks.** `TestNothingLeaks`: odd prices and names for everything that is secret, and none of them in the answer, the file or the letter.
5. **Cards.** `TestBillOfVDC` in `backend/gpu`: the same figure as in the provider's bill. Then `TestCardsInAnotherCurrency`.
6. **Forecast.** `TestForecast`: a steady vDC, one that has just grown, one that costs next to nothing, one that is not measured, one that is gone, the last hour of a month, and a kind without a price.
7. **Meters.** `TestMeasure`: two passes, an hour in between, a server that was off, a reading that fails, something newer than the last pass, a vDC that is gone, a name that is taken. `TestClockSetBack`: the same hour twice. Then `TestMetersInTheReport`: both routes and the FOCUS file. `TestPrices`: a general price, one for this vDC, a monthly one, one of 0, none, costs that are off, and costs that are shown only from next month on. Public addresses, balancers and databases need this step.
8. **Closed months.** `TestMonthCloses`: not on the second day, once on the fourth, and unchanged after a new price. `TestMonthWithoutItsBeginningStaysOpen`: a history that is kept for a shorter time and then for longer. `TestMonthStaysOpen` and `TestMonthOfCardsOrMetersCloses`: which prices a month needs. `TestMonthsOfADeletedVDC`, and `TestByIDWithoutSamples` in `backend/vdc`. Then `TestRework`: both totals in the answer, a history that is not whole, and prices that are gone.
9. **File.** `TestCostsFile`: the sum of its lines, and a name that starts like a formula.
10. **Budget.** `TestUsedPercent`, and `TestBudgetLetters` with `apitest.MailServer`: 79, 80 and 100 percent, a new month, a mail server that is off, another currency, and who gets the letter. `TestLetterPastAMailboxThatIsGone`. `TestLetterAboutTheEndOfAMonth`: a level that is reached after the last pass. `TestMetersDoNotWaitForLetters` and `TestSilentMailServer`: one that takes the connection and says nothing. `TestLeaseIsTakenAgain`: another process gets the lease between two vDCs.
11. **API tokens.** `TestCostsWithAToken`: a token with the scope, one without, one of another tenant, one for another connection, and a maker who lost the right. `backend/apitoken/ours_costs.go` adds the entries of the two GET routes to the second list, and `TestOwnEntries` checks them by itself. The maker must hold `costs.view` too, on each call. Then `docs/routes.md`, `docs/final-test.md` and the line about `showback` in `CLAUDE.md`.
12. **The app.** The page “Costs” has a second tab, “What tenants see”: what is wrong, the switch with its month and note for each tenant, the view that a tenant gets, and working a month out again, with both totals. The view has the vDCs of the tenant and the deleted ones that still have usage samples, and says so when the tenant does not see that month. “Prices of services” beside “Prices” has the meters. `TestTenantCosts` in `desktop/client` and `TestCostsForTenants` in `desktop/app` use a server with a meter of its own (`servertest.StartMetered`). `TestRunningMonth` has the forecast, the budget and graphics cards. A small quantity shows with as many digits as say something: an address for a day is 0.0329 months, and has a cost beside it. The page for tenants is in `docs/portal.md`.
