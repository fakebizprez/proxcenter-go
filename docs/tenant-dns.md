# DNS zones for tenants

A tenant puts a domain on the provider's name servers and edits its records. The provider runs a PowerDNS server, and ProxCenter speaks to its HTTP API. This is our own design, in `backend/tenantdns`. ProxCloud has a version of it, and its notes about what went wrong were read. No code is copied. Nothing of this talks to Proxmox. The portal, the app and MCP use only the routes below, the portal and MCP through `Kit.Ask`.

The danger is not a wrong record. It is a tenant who takes a name that is not theirs. A name server answers from the longest zone it has, without asking who made it. So most of this page is about who may have which name.

## What a person sees

**The provider** adds a DNS server: the address of its API, the key, the name servers that domains should point to, and the start of authority (SOA) for new zones. A button tests it. Then it gives virtual datacenters (vDCs) the use of it, each with a limit on zones and, if wanted, parent domains such as `example.net`. It sees all zones, who has them, and what does not fit.

**The tenant** types a domain. Below a parent domain, such as `shop.example.net`, the zone is there at once. For a domain of its own, the page shows one TXT record to put where the domain is served today, and a button “Check and create”. After that it shows the name servers to enter at the registrar, and whether the domain points to them yet. Then the tenant edits records, sees which name follows an address or a balancer, downloads the zone as a file, or deletes it.

## Which names a tenant can have

A name is turned into its ASCII form (`idna.Lookup`), in small letters. All of this is refused, also with a proof:

- **A public suffix**, such as `co.uk` or `github.io`, by the list in `golang.org/x/net/publicsuffix`, a name with an ending the list does not know, and everything below `arpa`. Who has a suffix would answer for everybody below it.
- **A name that equals a zone on the server or in our tables, or is above or below one**, whoever has it, also the same tenant. PowerDNS would answer from the longer one, and the records of the other would fall silent. A tenant who wants `eu.example.org` writes `eu` into `example.org`.
- **A reserved name, and all above and below it**: the registered domains of `NEXTAUTH_URL` and `APP_URL`, the name servers, the parent domains, and what the provider adds.

The one exception is a single label right below a parent domain. There it does not count that the parent domain is reserved, or that it or a domain above it is a zone of the provider. Often `example.net` is such a zone, and `customers.example.net` the parent domain. Every other rule holds there too, also when a vDC has one of these zones. A tenant gets the same words for all of these, `DNS_NAME_TAKEN`. The provider's log has the reason.

**A parent domain is never in the registered domain of ProxCenter itself**, that of `NEXTAUTH_URL` or `APP_URL`. Such a one is refused when the DNS server is saved. If the address of ProxCenter moves there later, no zone is made below that parent any more, and the server shows it as its problem. A website at `shop.example.net` can set cookies for all of `example.net`, and ProxCenter takes the first session cookie that a browser sends. So somebody could work in the account of an attacker and type keys into it. For its other services the provider has to see to that itself, and tenants below one parent domain can do it to each other. A parent domain on the public suffix list ends both.

**Below a parent domain no proof is needed**, so the label has rules of its own: three letters or more, no `_`, no `xn--`, and not on a list with `www`, `mail`, `autodiscover`, `wpad`, `mta-sts`, `admin`, `login` and the like, which the provider can extend: an entry of `reserved` without a dot is such a label. An entry with a dot reserves the name and all above and below it, so a parent domain at or below one is refused when the server is saved. If a zone of the provider on the server has a record at or below the name, the name is taken.

**A name below a parent domain that was given back is held for its tenant for 90 days**, because visitors, cookies and sign-ins still go there. The provider sets the days, and can end a hold.

- **Held names of a vDC count for its limit**, as its zones do. Otherwise a vDC with a limit of 1 could make and delete one good name after the other, and nobody else would get them. A name that the vDC takes again counts once.
- **A hold outlives the vDC and the tenant.** Nobody else gets the name before its date, also when its tenant is deleted.

## The proof

The record is `_proxcenter-challenge.<domain>`, TXT, `proxcenter-verification=` and 32 random bytes. The value belongs to one vDC and one name. It is no secret, because DNS shows it to everybody, so the page can show it again. It is good for 7 days and one zone. It blocks nobody: two tenants can try for one domain, and the one who can publish the record gets it.

When somebody presses the button:

1. **The zone above says who the name servers are**, not the domain itself. The server starts at the zone of the public suffix, whose name servers its own resolver knows. It asks there, without recursion, to which servers the domain is delegated, and goes down label by label to the last delegation. That list counts. For the suffix one answer is enough, because the tenant has no say there. From the registered domain on, all servers of a zone are asked. More than half must answer, and those that do must name the same ones. An address that comes with a delegation, for a host below the zone that delegates, is used. Other hosts are looked up, but never one inside the domain: without its address it counts as silent. A suffix need not be a zone, and then the zone above it is asked.
2. Each delegated server then says which name servers the domain itself names. A list that leaves out a delegated server is refused. Servers that only such a list names are asked too. If the domain's own list counted alone, one forgotten name server that somebody took over could name only itself.
3. The server asks **each of them itself** for the TXT record. This and all questions above go over TCP. No resolver in between can have an old answer. Over UDP an answer can be forged by somebody who knows when the question goes out, and the tenant does.
4. An answer counts when it is authoritative, for exactly this name, and no alias. With a wildcard alias to a hoster, a customer of that hoster could otherwise prove the domain.
5. **Every server on either list that answers must show the value, and more than half of the delegated ones must answer.** So one server that somebody else took over is not enough. A delegated server only counts for the proof when it gives both, its list and the value. Against it each counts alone: a list that leaves out a delegated server, or an answer without the value.

- **Only public addresses are asked**, because the tenant chooses the name servers. The check is made on the very address that is dialed. A name server in a private network, one without an address and one that is silent all get the same words. Otherwise a tenant could find out which names exist inside the provider's network.
- **The domain points to our name servers already**, as the zone above says. Then nobody can publish the record, and that is right: the old holder may have left it so, and anyone could claim it. The answer is `DNS_POINTS_HERE`. **The provider can vouch** for a name, with a reason that goes into the audit log. The same route gives a vDC a zone that is on the server already: the field `account` gets the mark, and its records stay. The audit row says with `existed` that the zone was there before. When its setting `soa_edit_api` is empty, as in every zone made with `pdnsutil`, it becomes `DEFAULT`. Otherwise PowerDNS would not raise the serial, and with the kind `Master` the other name servers would never fetch what the tenant writes. A setting that somebody chose stays. That works for a zone without a mark, for one with a mark of ProxCenter that no row has, and for one of this vDC whose mark somebody replaced. A zone with any other text in that field belongs to another program and is refused, and so is a copy of a zone elsewhere. A tenant can press “Check and create” again when making a vouched zone failed, but never gets a zone that way that is on the server by then. Vouching stands for the proof and for the list of labels. All other rules hold, also the limit, and here the answer says why a name cannot be had.
- One look every 10 seconds for a zone, 8 name servers at most for one zone, two addresses of each, 5 seconds in all. The 8 hold for every zone on the way down, also for `look`: when one has more, nobody of them is looked up or asked. Otherwise a tenant could have the server open thousands of connections at once. A server that was silent once is not asked again in the same look. Only `prove` and `look` count for the 10 seconds, and the looks of one vDC wait for each other. A vDC can have 10 names that wait, also below a parent domain, where a name only waits when it could not be made. What the provider vouches for does not count against them.
- The proof shows who can change the domain at this moment. It is not checked again. If somebody proves a domain that another tenant has here, the name is taken, and the provider has to decide.

## The state of a zone

| State | Means | Next |
|---|---|---|
| `waiting` | nothing is in PowerDNS yet: the proof is missing, or making it failed | create, or it goes after 7 days. `active` when its zone is there after all |
| `making` | the request to PowerDNS went out | `active`, or back to `waiting` |
| `active` | the zone is there | delete |
| `removing` | the deletion went out | gone |

- Going to `making` is one transaction with a lock for all DNS zones: it compares the name with all rows and all held names, counts zones and held names against the limit, and checks the grant again. PowerDNS is asked for its list just before that. A unique index on the name of all but `waiting` rows is the last guard.
- **The mark.** Each row has a random mark, `pxc-` and 24 characters, which goes into the field `account` of the zone. In PostgreSQL and MySQL, PowerDNS keeps only 40 characters there. Every write and every deletion first reads the zone, and goes on only when its name and its mark are those of the row.

## What is sent to PowerDNS

All below `/api/v1/servers/{serverId}`, with `X-API-Key`:

| What | Request |
|---|---|
| Test, list | GET of the server itself, and `/zones?dnssec=false`. The test then asks each name server over TCP for the SOA of one zone in the list, and warns when a parent domain is in a signed zone |
| Make | POST `/zones`: name, `kind`, `account`, `nameservers`, `soa_edit_api: "DEFAULT"`, and the SOA. Without one, PowerDNS takes its own setting, which names `a.misconfigured.dns.server.invalid` until somebody changes it |
| Read | GET `/zones/{name}`, always the whole of it. PowerDNS can filter with `rrset_name`, but 4.8.3 then leaves out the records that are switched off, and the next change would delete them |
| Change | PATCH `/zones/{name}`, one set with `REPLACE` or `DELETE`. It names no comments, so those of others stay, until the whole set is deleted. Records that are switched off are sent along as they are |
| Mark | PUT `/zones/{name}` with `account`, and with `soa_edit_api: "DEFAULT"` when the zone has none, for a zone that the provider gives to a vDC. The rest of the zone stays. The setting is only in the answer about one zone, not in the list |
| File, delete | GET `/zones/{name}/export` with `Accept: text/plain`, or the text comes inside JSON. DELETE `/zones/{name}` |

`kind` is `Native` when the database copies the zones, or `Master` for transfers. The provider chooses. An answer without a list, or one that breaks off, is an error and never “no zones”. A zone variant such as `example.org..inside` counts as `example.org`.

**The client is our own**, in `backend/tenantdns/pdns.go`. The one in `backend/certs/dns/powerdns.go` adds single TXT values to zones it does not own, gives its errors as text without a status, and its words are in the recordings of `tls`. Sharing it would save about 60 lines and could change those words. It stays as it is.

**Where the server may call.** An administrator of the provider sets the address of the API, so the rule is that of `backend/modelhost`: private and local addresses are fine, those where a cloud hands out keys are refused when they are dialed, and no proxy is used. For that, `modelhost` exports its dialer. Two things are stricter. A redirect is not followed. And `http` is only allowed to a private or local address, because PowerDNS has no TLS of its own and the key would be readable. A certificate authority can be given for a proxy in front of it. There is no switch to skip the check of a certificate. When the address or the authority changes, the key must be typed again, or somebody could send it to a server of theirs. The name servers of tenants are dialed by the rule of `backend/outside`, which exports it.

## Records

- Types: A, AAAA, CNAME, MX, TXT, SRV, CAA, and NS below the top of the zone. The SOA and the NS records at the top belong to the provider. Any other type is shown and cannot be changed here. `LUA` would run a program on the name server.
- A set is all records of one name and type, and is written whole. The name is given without the domain, `@` for the top, and `*` only as the first label. A name that ends with the domain or a dot is refused, because `www.example.org.example.org` is the usual mistake. So is a backslash.
- A, AAAA: an address, neither unspecified nor multicast. CNAME: one, not at the top, and alone at its name. MX, SRV: numbers from 0 to 65535, and a host name, not an address. A single dot in its place says that there is no server. CAA: 0 or 128, a tag and a text, with or without quotes. TXT: the text itself, 4096 bytes at most and no control characters. The server adds quotes and splits it. NS: not beside other records, and not where records below it would vanish. Only the addresses of the name servers it names may stand below.
- A host name is always the whole one, with or without a dot at its end. What was written by other means and cannot be read as text is shown as PowerDNS has it, and cannot be changed here.
- `_` is allowed in names of TXT, CNAME and SRV records, and in the target of a CNAME. The TTL is between 60 seconds and a day, or what the provider sets. At most 50 records in a set, 2000 sets in a zone, and 1 MB in all, because each change reads the whole zone. When it refuses a record that passed these rules, the page shows its words.
- **`seen`.** Reading a set gives a digest. A change must send it back. When the set has changed since, or `seen` is missing, the answer is 409 `LOOK_FIRST` with the set as it is now, as walls do. The order of the records does not count, because PowerDNS keeps none. The audit row has the set before and after.
- Records that are switched off are shown apart, as `off`. They stay when a set changes, unless the same record is sent, which switches it on. Deleting the set deletes them too. PowerDNS takes only one alias at a name, also when that one is off. So another alias is refused there until the set is deleted, and the answer says so.
- Two changes of one zone wait for each other, in the memory of the server that is in charge, as PowerDNS has no write on a condition.
- An A or AAAA record on an address of the provider's pools that this vDC does not hold is shown with a warning. Whoever gets that address next would answer for the name. Each set has it as `warning`. A set that follows an address has no such trouble, because its record goes with the address.

**Records are not stored in ProxCenter.** PowerDNS has them, and every page reads them there. So there is nothing that could drift apart, except the zones themselves and the names that follow something.

## Names that follow an address or a balancer

Instead of an address, a tenant can choose one of its public addresses or balancers for an A record. The record changes with it, and goes when the address is given back. This is off unless somebody chooses it. The code is in `backend/tenantdns/follow.go`.

```go
// Source is a kind of thing with a public address that records can follow.
type Source struct {
	Kind string // "public-ip" or "balancer". It is stored, so it never changes.
	// Find returns the address and the name of one that this vDC has, or nil when it is gone.
	// In a transaction it locks the row, so that the thing stays until that ends.
	Find func(ctx context.Context, db authz.Querier, vdc, id string) (*netip.Addr, string, error)
}

func Follow(k *api.Kit, s Source)                                       // while the routes are registered
func Changed(ctx context.Context, tx pgx.Tx, kind, id string) error     // in the transaction that changes or deletes it
func Settle(k *api.Kit)                                                 // right after it. It wakes the job and does not wait
```

- **The row has the digest of the set we may change** (`seen`): what we wrote last, or what the person saw who chose this. Beside it stands that of the set we are about to write (`writing`), from before the request goes out until its end is sure. Only these two are changed or taken out, and only while the set still is exactly one of them. So a request that arrives late, or a server that stops right after it, leaves nothing that we take for the work of somebody else, also when the address is given back in between. Otherwise it shows as `changed`, and a person decides: for the address once more, or against it. Records that the provider switched off stay.
- **The wish is stored before anything is written.** So the job finishes what a crash or a lost answer interrupted. When PowerDNS surely refused, the row before comes back, whoever it belonged to, or none. The transaction that stores it locks the address, so nobody gives that back meanwhile.
- **`Changed` only counts up** in the rows, in the transaction of the change. So giving back an address never waits for a DNS server, and a change that comes while the job writes is not lost. While the server is paused, or somebody replaced the zone, nothing is written. The job reads the settings of the server again before each set, so a pause counts at once.
- **An address that is missing without a word**, as after an import, has nobody who said `Changed`. A record that followed it stays with the state `gone`, and a person decides.
- Such a set cannot be edited by hand (`DNS_FOLLOWS`). The page says what it follows, and offers to let go of it. Then it stays as it is.
- An address that is taken back from its rest is a new row. The record is gone by then, or the job takes it out, and nothing brings it back.
- A public address registers in `backend/publicips`, and says `Changed` in the one place that ends its time. A balancer registers in `backend/balancers/follow.go`. It keeps its address as long as it is there, so only its deletion says something. When the tenant had the address before the balancer, a record that follows the balancer goes, and one that follows the address stays.

## The pages of the portal

They are in `backend/portal/dns.go` and `records.go`, and say “domain” where the routes say “zone”. `docs/portal.md` has what holds for all pages.

- **A domain has one page**, with what comes next. While it waits, that is the record in a form to copy (name, value, and one line as in a zone file), the button “Check and create”, and the name servers for later. After a look that was not enough, each name server stands there with what it did. When a request went out and nobody knows its end, the page is read again until somebody does.
- **Moving a domain is the last step**, and the page says so: first the records, then the name servers at the registrar. It looks where the domain points only when somebody presses the button, because a look takes up to five seconds and only one goes every ten. A domain below a parent domain has no such button.
- **A set of records is one form**, one record in each line. The table shows all sets, also those of the provider and those that nobody can change here, with the reason.
- **A new record at a name that has some of its type** leads to the form of the whole set, with the new one below the others. Nothing is written before a person has seen all of it.
- **What a record can follow** stands in one list: the public addresses of the vDC, and its load balancers by name. Each kind is there only for who may see it (`publicip.view`, `balancer.view`) and where the provider offers it. A load balancer that is being deleted is not offered. An address that a load balancer has stands there too, because the two differ: a record that follows the load balancer goes with it, and one that follows the address stays while the vDC has the address. The question before a deletion of a load balancer says that such records go. Its page does not name them: no route gives them, and finding them would ask the DNS server for every domain of the vDC.
- **When somebody else was faster** (`LOOK_FIRST`), the form comes back as it was typed, with a list of what sending it would change now: what comes, and what goes that the other person wrote. A deletion shows the records of now and asks again. A form that is refused for another reason, such as a wrong TTL, keeps the digest of what the person saw. So the next try still says it.
- **While the server is paused** the pages of a domain say so, and offer nothing that would change it. Records can be read.
- **When the records cannot be read** the page keeps what is known about the domain, such as that somebody replaced it.
- **Two things about texts belong to the page**, because a form has lines. A text with a line break cannot be changed there, only deleted. One in quotes is refused unless it is there already: whoever copies it with them would get the quotes as a part of the text, and an SPF record like that counts for nobody. Two quotes with nothing between them stand for an empty text.
- **While a set waits to go**, the page says that it can still lead to the address. One that somebody changed by hand stays, and says so, and nothing offers what is gone once more.
- **Deleting** a domain needs its name typed, in either alphabet, and offers the file first. The form also carries the state that its question was about. If an attempt has become a domain meanwhile, the question comes again with other words. Records go after a question without a name, bound to the digest.

## Reverse names

The tenant can set the name of a public address it holds, which mail servers need. The provider lists the reverse zones of its own on the server where that is allowed (`reverseZones`). Only whole IPv4 zones of `/24`, `/16` and `/8`, only one PTR record, and only when the name already points to that address. Otherwise somebody could give their address the name of a bank. In the app they are the field “Reverse zones” of a server, which says what it opens, and that the zones must be on the server already. When the route refuses, its sentence shows. The code is in `backend/tenantdns/reverse.go`.

- **The record is a row like one that follows an address**, only that it has a name in the place of the address. So it goes when the address is given back, and all of the section above holds. When the provider has changed it meanwhile, it stays, and our row goes.
- **After an import** the job takes out the names whose address nobody has any more, as soon as the server is switched on. No person could: the holder before does not see the address any more, and the next one did not set the name.
- **It needs no grant.** Whoever has the address can name it, also with a domain that is served elsewhere. `dns.view` and `dns.manage` count.
- **Our own resolver says where a name points.** That is less strict than a proof, because little can be won: a mail server looks for itself whether the name leads back. A name that does not exist and one that leads elsewhere get the same words, `DNS_NOT_POINTING`. It is not checked again later.
- **An address has one place.** Two reverse zones with the same addresses are refused, also on two servers. A zone cannot be taken off the list, nor the server deleted, while names of tenants are in it.
- **A name that the provider wrote** can be replaced by the holder of the address, and not deleted. It does not come back by itself.
- The test of the server says when such a zone is missing, is a copy, has a longer zone beside it, or a serial that does not grow. Without the zone, or without a setting, the answer is `DNS_NO_REVERSE`.

## Routes

| Route | Request | Answer |
|---|---|---|
| GET, POST `/api/v1/admin/dns-servers` | name, apiUrl, apiKey, serverId, ca, nameServers, kind, `soa` with contact, refresh, retry, expire and minimum, `ttl` with least and most, parents, reserved, holdDays, reverseZones | `{"servers": […]}`, with `hasKey`, never the key |
| GET, PUT, DELETE `…/{id}` | the same, `paused` | the server with its grants, the last look and its problem |
| POST `…/{id}/test` | | `{"version", "checks": [{"id", "state", "text"}]}` |
| PUT, DELETE `…/{id}/grants/{vdcId}` | `{"most": 5, "parents": ["example.net"]}` | the grant |
| GET, POST `…/{id}/zones` | `{"name", "vdcId", "reason"}` | `{"zones", "held", "problem"}`: all zones, each with its `problems` in words, and the held names. While the server does not answer, those we know and the `problem`. Or the one vouched for |
| DELETE `…/{id}/held/{name}` | | the hold is over |
| GET, POST `/api/v1/vdcs/{id}/dns/zones` | `{"name": "example.org"}` | `{"most", "used", "held": [{"name", "until"}], "parents", "nameServers", "paused", "zones"}`, or the zone, 201 |
| GET, DELETE `…/{zoneId}` | DELETE: `?name=example.org` | the zone |
| POST `…/{zoneId}/prove` | | the zone, or 409 `DNS_NOT_PROVEN` with `asked`, one line for each name server |
| POST `…/{zoneId}/look` | | `{"pointsHere": false, "found": ["ns1.other.example"]}` |
| GET `…/{zoneId}/records`, GET `…/{zoneId}/file` | | `{"zone", "sets"}`, or the text of the zone |
| GET, PUT, DELETE `…/{zoneId}/records/{type}/{name}` | `{"ttl": 300, "records": ["203.0.113.10"], "seen"}`, or `{"follow": {"kind", "id"}, "seen"}`. DELETE: `?seen=` | the set. One that is empty is an answer, not a 404 |
| GET, PUT, DELETE `/api/v1/vdcs/{id}/dns/reverse/{address}` | `{"name", "seen"}`. DELETE: `?seen=` | `{"address", "record", "names", "state", "paused", "seen"}`. An address that the vDC does not have is a 404 |

- `{"follow": {"kind": "public-ip", "id"}, "seen"}` has a set follow something, with an own `ttl` if wanted. For a public address the id can be the address itself. `{"follow": null, "seen"}` without records lets go. `follows` of a set is null or `{"kind", "id", "name", "address", "state"}`, and the state is `ok`, `due` (not written yet), `changed` (by hand) or `gone` (after an import). `state` of a reverse name is the same, and empty when it was not set here.
- `contact` of the SOA is an e-mail address. All its times have usual values. In a PUT, `ttl`, `parents`, `reserved`, `holdDays`, `reverseZones` and `paused` keep their value when they are not sent. An empty list empties it.
- A zone is `{"id", "name", "unicode", "state", "basis": "proof", "proof": {"record", "value", "until"}, "problem": {"code", "text"}, "nameServers", "paused", "createdAt"}`. `paused` says that the provider lets nobody change anything on its server. `basis` is `proof`, `parent` or `provider`. `proof` is there while the zone waits for one, and `problem` when there is one. Asking again for a name that waits gives the same zone with the same value. A set is `{"name", "type", "ttl", "records", "off", "writable", "why", "warning", "follows", "seen"}`. Read alone it also has `zone`, the name of its zone, so that a question before a change can say where it is. The field is called `records`, because the audit log hides everything called `values`.
- A refusal has a `code` beside `error`: `DNS_NOT_ALLOWED` (the vDC has no server), `DNS_NAME_TAKEN`, `DNS_LIMIT`, `DNS_TOO_MANY` (10 names wait), `DNS_TOO_SOON` (429, with `Retry-After`), `DNS_NOT_PROVEN`, `DNS_PROOF_OVER`, `DNS_POINTS_HERE`, `DNS_NOT_FOUND` (`look` could not find out the name servers of the domain), `DNS_PAUSED`, `DNS_BUSY`, `DNS_NO_ANSWER` (502, nothing was changed), `DNS_NOT_SURE` (502), `DNS_NOT_MADE` and `DNS_NOT_REMOVED` (502, PowerDNS refused), `DNS_ZONE_MISSING` and `DNS_ZONE_FOREIGN`. For records there are `LOOK_FIRST`, `DNS_NOT_THERE` (the zone still waits), `DNS_FOLLOWS`, `DNS_NOT_WRITABLE` and `DNS_REFUSED` with the words of PowerDNS. A name that is no domain, or a label with a wrong form, gives 400 with the reason.
- Making a server, a zone and a vouched zone knows the key of `docs/safe-retries.md`, and calls `once.Changed` before PowerDNS is asked. `prove` needs none, because a second one finds the zone. PUT and DELETE of records have `seen`.

## Who

- Two permissions in the category `dns`, `dns.view` and `dns.manage` (dangerous), checked with `vdc.May`. It asks for the connection of the vDC together with its pool, so a role for this vDC alone counts too. Tenant Admin gets both, Tenant Operator and Tenant Viewer the first. A right on one guest is not enough. A vDC of another tenant, one that the provider switched off and one that does not exist give the same 404.
- The provider can do the same for any vDC. Servers need `admin.settings.view` to look and `admin.settings` to change. Grants, vouching and ending a hold need `admin.settings.vdcs`.
- Every change is in the audit log, category `dns`: `dns_server`, `dns_grant`, `dns_zone`, `dns_record`. The test and the look leave no row, because they change nothing.
- What happens to a zone, its records and a name that is held is in the log of the tenant. When the provider does it, the row says who it was, but has no IP address and no browser, and the log of the provider has a row of its own. The reason of a zone that the provider vouches for is only there, because it can speak of others.
- When the job finds out that a zone was made or deleted after all, the log of the tenant gets the row that the request would have left (`create`, `prove`, `vouch` or `delete`), without a user.
- API tokens: `backend/apitoken/ours_dns.go` adds the entries to the second list, as in `docs/mcp.md`. The scopes `dns:read` and `dns:write` are there from the groundwork. The routes below `/api/v1/admin` get no entry. `look` needs `dns:write`, because a scope that only reads takes nothing but GET. AI agents get the tools of `docs/mcp.md`. There is none for a new zone, because a person shows that a domain is theirs and enters the name servers.
- A tenant never sees the address of the API, what PowerDNS says about itself, or another holder. A person reviews `proof.go`, the rules for names, and everything that deletes a zone.

## What is stored

Migration `20261226080000_tenant_dns.sql`, all times in UTC:

| Table | Holds |
|---|---|
| `dns_servers` | the settings above, `api_key_enc`, paused, last look, problem, and what the last comparison found |
| `dns_grants` | vDC (one server each), server, limit, parents |
| `dns_zones` | server, vDC, name, mark, state, basis, proof value and its end, last look, when the request went out, problem, made by whom |
| `dns_links` | zone or reverse zone, name, type, TTL, kind and id of what it follows, the digests of the set we may change and of the one we are about to write, how often something changed and how far we have followed. In the migrations `20261226170000_dns_links.sql` and `20261226180000_dns_links_writing.sql` |
| `dns_freed` | the held names: a name below a parent domain, its former tenant and vDC, until when. It has no foreign key, so a row stays when they are deleted |

Zones and grants go with their vDC. A server can be deleted while there are only waiting zones and held names: the grants and the waiting zones go with it, the held names stay. All tables go into the backup of the configuration, in the section `tenants`. The key is moved to a new data key by itself, because its table is in that list. **After an import every server is paused**, as replication is. A copy of ProxCenter that is only a test would otherwise delete the real zones, because it has the same marks. Nothing is written to a paused server until the provider has seen the comparison and switched it on.

## When something goes wrong

- **No answer from PowerDNS.** A refused connection and a 4xx changed nothing. After anything else the server looks. A zone with our mark is made. A set that is as asked is written. Otherwise the answer is 502 `DNS_NOT_SURE`, and because the request may still arrive, that name cannot be changed for two minutes. For a record, the server only has that in memory. A second creation is safe: PowerDNS says 409, and the mark says whether it is ours.
- **The server stops halfway.** A job (lease `tenant-dns`) looks each minute at rows that are `making` or `removing` for longer than a minute. It only finds out and writes down the result: a zone that is not there two minutes after the request went out goes back to `waiting`, and one that is still there back to `active`, each with its problem. It never creates or deletes a zone by itself. The only thing it writes are the records that follow something and are due, also at once when `Settle` wakes it. It touches nothing, not even its lease, while there is no DNS server.
- **Each hour** the job reads the list of each server once and compares, also of one that is paused. After a list it could not read it tries again each minute, and what it found before still counts. The rows are read before and after the list, and only what is `active` in both can be missing, foreign or in the way of another zone. So nothing is said about a zone that its tenant deletes at this moment. What it finds is shown, and the provider gets an alert (`alerts.Also`), also when a server does not answer:

| Found | Then |
|---|---|
| A record was changed by hand | The page shows it. An edit made from an older view is refused |
| The zone is gone | `DNS_ZONE_MISSING`. Nothing is written. Deleting takes only our row away |
| The zone has another mark | `DNS_ZONE_FOREIGN`. It is neither changed nor deleted |
| A zone with our mark and no row | The provider sees it, and can give it to a vDC |
| A zone with the mark of a row that waits | The row becomes `active`. The request came after everybody had given it up, or an import brought back the row from before. Everything about the name was decided before the mark went out |
| A zone above or below one of a tenant, or a variant of it | The provider sees both. The zone of the provider above a parent domain does not count |

- **Deleting a zone** needs its name typed, or the answer is `DNS_NAME_DIFFERS`. One with another mark stays, and a tenant keeps the entry. When the provider deletes it here, only our row goes. It takes the domain off the net, mail too, so the page says that and offers the file first. Deleting an attempt that waits looks for the zone too, and deletes it when it has our mark. If a request went out for it once and PowerDNS does not answer now, the attempt stays. For a name below a parent domain, the transaction that takes our row away also writes the hold, also when the provider had vouched for the name.
- **Deleting a vDC** is refused while it has a zone that is not `waiting`, with the names. A tenant cannot be deleted while it has a vDC, so no zone is ever left without an owner. This package adds a query for these zones to the list in `backend/vdc/uses.go`. `remove` in `backend/vdcadmin` asks that list with `vdc.Uses` before anything else, because `checkEmpty` can already change the pool in Proxmox, and again in the last transaction. Held names keep no vDC from going. A grant or a server cannot be deleted either while zones use it, and a lower limit takes nothing away.

## The comparison with Node

- No recorded route sends anything new to Proxmox. Deleting a vDC only asks our database, before its first request to Proxmox and at the end, so `admin-vdc-delete` and `admin-vdc-tokens` stay as they are. `tls` stays as it is, because `backend/certs` is not touched. The job does nothing while there is no DNS server, so `holdJobs` needs no change.
- The permissions and scopes change `rbac-reads`, `rbac-effective`, `TestSeed` and `api-tokens`. The groundwork explains that for all new features, with `ourPermissions` (`docs/tenant-costs.md`) and the second lists (`docs/mcp.md`). What is left here is the reason `cbOurs` in `admin-config-backup`, which names the new tables.

## Not proven

- It is built against a stand-in. `TestRealPowerDNS` asks a real server the same when `pdns_server` is on the computer. It passes with 4.8.3 and SQLite, and there a second server fetches the zones too. `TestDNSPagesOnPowerDNS` in `backend/portal` uses the pages with one, and `TestRealFollow` has a record follow an address and names that address there. What real resolvers do with such a name was never seen. Other versions, and PostgreSQL and MySQL behind it, were never tried. The proof was never tried against the real internet.
- Whether the resolver of the installation tells the truth. It says who the name servers of a public suffix are, and gives the address of each name server that came without one. One that answers for whole domains from inside can only make a proof fail, but one that somebody else controls can make it succeed. `docs/install.md` gets a line about it, and that the server needs TCP port 53 to the internet.
- The list of public suffixes is as old as the program. Between reading and writing a set there is a moment in which a change by hand is lost. PowerDNS has no write on a condition.
- `docs/final-test.md` gets a domain that is proven, moved to the name servers, and answered from outside.

## Left out on purpose

- **DNSSEC.** The registrar would need a key from here, and a zone that is deleted or moved too early vanishes for everybody who checks. If a parent domain is in a signed zone on the server, the provider must add NS records there for each zone below it, or those who check get no answer. The test says so.
- Zones below own zones, moving a zone to another vDC, import of a zone file, slave zones, domains that stay with another DNS service, and registering domains. Checking a proof again later. Certificates for tenants, which need a TXT value beside others and come with their own design. Names for guests by themselves. A price: a zone costs nothing.

## Build order

First comes the groundwork of `docs/self-service.md`: the permissions with their roles, the scopes, the second lists of `backend/apitoken`, `ourPermissions`, `backend/once`, `vdc.May` and `vdc.Uses`. This feature finds them there and only adds its entries. `TestDNSRoles` in `backend/seed`, who has which permission, belongs to it. Following and reverse names come a stage later, because they need `docs/public-addresses.md` and `docs/load-balancers.md`. Tests are in `backend/tenantdns` on `apitest`, unless a package is named.

1. **Stand-in.** `TestStandIn` in `backend/tenantdns/dnstest`: zones that stay, 409, 422 for a set beside a CNAME, an `account` of 41 characters, a lost answer, a list that breaks off, and name servers that answer over TCP and delegate to each other. A zone that is put there by hand has no `soa_edit_api`, and then its serial stays. `TestRealPowerDNS` asks a real one the same.
2. **Client and addresses.** `TestWhereItCalls`: a cloud address behind a name, a redirect, `http` to a public address, another authority. `TestDial` in `backend/modelhost`, `TestPublic` in `backend/outside`.
3. **Servers and grants.** `TestServers`: who may, the key in no answer and no log, a new address without the key, a parent domain in the registered domain of ProxCenter, and one that gets there because the address of ProxCenter changes. `TestServerTest` for the button. Then `TestDNSServersRest` in `backend/configbackup`: everything comes back, and an import pauses.
4. **Names.** `TestNames`, a table of names that are refused and allowed: suffixes, `arpa`, other alphabets, above, below, equal, reserved, labels below a parent, also one that is a name server. A held name, for its tenant, for another one, and after its tenant was deleted.
5. **Proof.** `TestProof`: one line for each rule of that section, with a private name server, an alias, a wildcard, a server that is not authoritative, and servers that are ours. One of three delegated servers lies: it names only itself, it names more of its own while the other two are silent, it gives its own address for the other two, or it delegates a name below the domain to itself. `TestTooManyNameServers`: a zone on the way down that names a crowd, also for `look`. `TestProofTellsNothing`: three kinds of failure, one text.
6. **Make.** `TestMakeZone`, `TestLastPlace` (many at once for one place and for names above and below each other, and held names that fill the limit), `TestMakeAfterOthers` (what was decided while a request waited), `TestOneLookAtATime`, `TestMakeLostAnswer`, `TestTooManyAttempts`, `TestMakeOnce` with a key.
7. **Who.** `TestWhoMayDNS`: each tenant role, a right on the pool of the vDC, one on the pool of another, a right on one guest, another tenant, the provider, a token with and without the scope.
8. **Records.** `TestRecords`: each type, each refusal, escapes there and back, sets that are switched off, comments that stay. `FuzzText`: what goes in as TXT comes out the same. `TestLookFirst`, `TestRecordLostAnswer`, `TestNotTheZone`. `TestRealPowerDNS` in this package takes a zone with every type through its life on a real server.
9. **Delete.** `TestDeleteZone`: another mark, another name, gone already, a lost answer. `TestHeld`: a vDC with a limit of 1 that makes and deletes one name after the other has one, until the provider ends the hold. `TestKeptByZones` in `backend/vdcadmin`: nothing was sent to Proxmox, also with a guest in the pool that is gone.
10. **Job.** `TestLooks`: each line of the table, a list that breaks off, a server that stopped in `making` and `removing`, and nothing sent to PowerDNS but questions. `TestDNSAlerts`.
11. **Vouch.** `TestVouch`: a zone that exists, one with a foreign mark, a copy of a zone elsewhere, both also in the place of a zone we made, a name of another vDC, one that is held for another tenant, a vDC of another server, a server that is paused, the serial after a change, and no reason. `TestRealPowerDNSSecond`: two real servers with the kind `Master`, where the second one fetches each change, also of a zone made with `pdnsutil`.
12. **Tokens and tools.** The entries in `backend/apitoken/ours_dns.go`, which `TestOwnEntries` checks by itself, those in `TestOnceRoutes` of `backend/server`, and the rows in `backend/mcp` with `TestDNSTools`. Then the harness, `docs/routes.md`, `docs/final-test.md` and `CLAUDE.md`. After that the page “DNS servers” of the app: `TestDNSServers` in `desktop/client` and `TestDNSServersPage` in `desktop/app`, against the stand-in. It has the servers with their test and the pause after an import, who may use one, all domains with what does not fit, vouching, deleting with the name typed, and the held names. Then `TestDNSPage` and `TestDNSRecordsPage` in `backend/portal`, which are done.
13. **Follow.** `TestFollow`: an address that changes, also while the job writes, one that goes, a set changed by hand, a DNS server that is off or paused, lost answers, and an address that goes back while somebody chooses it. `TestAddressGoesWhileUnsure` for an address that goes back before anybody knows whether its record or name was written, `TestPausedDuringARound`, and `TestAddressMissingAfterImport` for the state `gone`. `TestSettle` for the job that hears of it at once, and `TestStrangeAddress` for the warning. `TestRealFollow` for both kinds of names on a real server. `TestRecordsFollow` and `TestRecordGoesAtOnce` in `backend/publicips` and `TestRecordFollowsBalancer` in `backend/balancers` for the calls there, of which the last two run the job, and `TestFollowPages` and `TestFollowBalancer` in `backend/portal`.
14. **Reverse names.** `TestReverse`: an address of another vDC, a name that points elsewhere, one of the provider, an address that was given back, its next holder, and the settings. `TestRefusedNameOfNextHolder` for a refusal that must not save the name before. `TestReverseNamePages` in `backend/portal`, and the field of the app in `TestDNSServersPage`.

**State:** all steps are built, with the pages of the portal, the page of the app and the tools for agents, against the stand-in, and in part against a real PowerDNS. Agents can let a record follow a public address, and not a load balancer. What “Not proven” says still holds.
