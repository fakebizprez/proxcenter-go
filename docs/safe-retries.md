# Safe retries

A client whose connection broke does not know whether its guest was made. If it asks again, it may get a second one. With this design it sends the header `Idempotency-Key` with a request that creates something, and the same request sent again never makes a second one. It is our own design. The statuses 409 and 422 are those of the IETF draft `draft-ietf-httpapi-idempotency-key-header-09`. Without the header, everything is exactly as before.

## What a client does

1. It makes a random key, one for each thing it wants. A UUID will do.
2. It settles everything about the request, also the number of a guest, before it sends it the first time.
3. After a lost answer it sends the same bytes with the same key to the same path.
4. It takes a new key only for a new thing, or after a person has looked.

A key is 1 to 255 visible ASCII characters, but no quote and no backslash. The draft puts it in quotes. The server takes it with and without them, as the same key.

## What the server answers

| The key was | Answer |
|---|---|
| never seen, or its request surely changed nothing | the route runs, and answers as without a key |
| used by a request that still runs | 409, `ONCE_RUNNING`, `Retry-After` |
| used by a request that was done | the status and the answer of then |
| used for another method, path, query or body | 422, `ONCE_OTHER_REQUEST`, `look` |
| used by a request whose end nobody knows | 409, `ONCE_UNKNOWN`, `look` |
| used by a request that was done, but its answer cannot be given again | 409, `ONCE_NO_ANSWER`, `look` |
| not a valid key, or sent twice | 400, `ONCE_BAD_KEY` |

- The words in capitals are the field `code`, beside `error`.
- When the key counted, the answer has the header `Idempotency-Replayed`, `true` or `false`. `true` stands only on an answer of then. A request that is refused before, such as one without a sign-in or with a bad key, does not have it, and neither has 413 or 503. A route that does not know keys ignores them, as today.
- `look` says what to look at, for a person and for a program: `{"kind":"guest","id":"105","name":"web-1","connectionId":"…","node":"pve1"}`. It holds only what the request itself named.
- A body with a key may have 1 MiB, otherwise 413. If the key cannot be stored or looked up, the answer is 503 with `ONCE_NOT_STORED`. Nothing was done this time, but the same request may have been done before. So the client sends it again with the same key.

The answer is that of then. A guest that was deleted since still shows as made, and a task that failed since still shows as started. So a key stands for the request and not for the task behind it. A client follows the task or the deployment as always. When that failed, the next try is a new request with a new key, because a failed task may have left something.

## Which routes

| Route | `look` takes from | Right |
|---|---|---|
| POST `connections/{id}/guests/{type}/{node}` | path, `vmid`, `name` or `hostname` | `vm.create` |
| POST `connections/{id}/guests/{type}/{node}/{vmid}/clone` | path, `newid`, `name`, `target` | `vm.clone` |
| POST `connections/{id}/nodes/{node}/restore` | path, `vmid`, `name` | `backup.restore` |
| POST `connections/{id}/backup-jobs` | path, `comment` | `backup.job.create` |
| POST `templates/deploy` | `connectionId`, `node`, `vmid`, `vmName` | `vm.create` |

Every new route that makes something that could be there twice has it from the start: public addresses and their pools, balancers and their certificates, DNS servers and zones, databases and their platforms. Invitations have none: only one can be open for an address, and the answer may hold a link that must not be kept (`docs/invites.md`).

There is no new path and no new permission. API tokens need nothing new in the allowlist.

## Where it sits

`api.Route` gets a field `Once *once.Route`:

- `Right`: the permission the caller must still hold somewhere in the tenant to be given a stored answer. It is asked with `Call.Scope`. So a role for one virtual datacenter, which is stored as its pool, is enough.
- `Makes`: a function that reads path and body and returns what `look` shows (`once.Thing`).

`Kit.OnceRoutes` lists the routes that take a key.

The check runs in `Kit.handler` as the last thing before `Do`. So the session or the token, its scope, its rate limit and the state of the stored secrets were checked before, and the row for the audit log is written around it. A route with `Once` must be a POST, must have a caller and `Right`, and may not have `NoKeys`. Otherwise the program panics at its start, as for other mistakes in a route.

The key belongs to a tenant and a caller. Another user, another token or the same user in another tenant has keys of their own, and so do a person and their own API token. Method, path, query and body belong to what is compared, not to the key. That is stricter than one key for each path: a retry that picks another node has another path, and must be refused instead of making a second guest there.

## What is stored

Table `once_requests`, in `20261226020000_once.sql`:

| Column | Holds |
|---|---|
| `id` | SHA-256 of tenant, kind and id of the caller, and key. The primary key |
| `tenant_id`, `route` | the tenant and the pattern of the route, for support |
| `request_mac` | HMAC-SHA256 of method, path, query and body |
| `state` | `running`, `done` or `unknown` |
| `made` | what `look` shows |
| `status`, `answer_enc` | the answer, once it is done |
| `problem` | the error of a request whose end nobody knows |
| `holder`, `beat` | a name for this one run of it, and when its process last said that it goes on |
| `created_at`, `expires_at` | |

- The body is never stored. It can hold the password of a guest, and a plain hash would let somebody who reads the table try passwords. The key of the HMAC is derived from `Keys.Pepper` with a label of its own.
- The answer can name what only the caller may see. It is sealed with `Keys.Encrypt` like a stored secret. The job that moves secrets to a new key must know the column, so `once_requests.answer_enc` goes into the list `more` of `backend/upkeep/secrets.go`. An answer over 256 KiB is not kept, and neither is an empty one.
- The texts in `made` come from the request, so they are cut at 200 characters and lose their control characters. The error in `problem` is cut at 500.
- The table is history and no configuration. It is not in `backend/configbackup/tables.go`.

## How a request ends

The row is inserted before the route runs. Of two requests with one key, one insert wins, also with two servers on one database. The answer is held back until its row is written. The route runs to its end when the client leaves.

| End | The row |
|---|---|
| success (2xx) | `done`, with the answer, for 24 hours |
| failure, and nothing was changed | deleted: the key is free at once |
| failure, and something was changed or may have been | `unknown`, for 7 days |
| the route panics | `unknown` |
| the server stops in the middle | stays `running` with an old `beat`, and counts as `unknown` |

The error of the route alone cannot decide this. A clone returns an error when its audit row cannot be written, but the copy is already being made. And a lookup that got no answer looks like a lost change to `proxmox.MaybeDone`. So the server notes what was sent:

- **Proxmox.** The client tells the request about each call other than a GET that was done, or for which `proxmox.MaybeDone` is true. A refusal, or 595 from a proxy, does not count. `proxmox.OnChange` puts the listener into the context. Uploads and other streams go around it, so a route with them calls `once.Changed` itself.
- **The database.** `Call.Tx` tells it when a transaction was committed, or when the answer to the commit was lost. A commit that PostgreSQL refused stored nothing.
- **Everything else**, such as Kubernetes, SSH, a DNS server or mail: the route calls `once.Changed` before it sends.
- A route that has surely put everything back may call `once.PutBack`. No route does so yet: they all leave a key that nobody can judge.

These calls do nothing for a request without a key.

The rest of a clone, a restore, a deployment or a run goes on after the answer, and keeps the context of its request. Its calls still reach the listener. So the listener is safe for several goroutines, and what it hears once the route has returned no longer counts. What goes on in the background belongs to the task and not to the key.

When the end is not known, the first answer is the one of the route, with `code` and `look` added. A `code` of the route itself gives way. The next ones say 409.

## When nobody knows

The message names the thing: “Nobody knows whether guest 105 was made. Look whether it is there. Ask again with a new key only if it is not.” The server does not look by itself, because a guest with that number may belong to somebody else.

The way out is always a new key, so nothing is blocked for ever. After 7 days the row goes, and the key would be new again. So a client must not repeat a request for that long, and after 24 hours not even one that was done.

## When the server stops

`lease.Hold` writes `beat` every 20 seconds while the route runs. Its context is not used: a creation is not cut because the database was away. A beat older than two minutes (`lease.Stale`) means that nobody works on it. Until then the answer is `ONCE_RUNNING`, afterwards `ONCE_UNKNOWN`. That is worked out when it is read and not stored, so a request that was only slow can still become `done`.

A server that stands by answers no request. The one that takes over finds the row in the database and treats it the same way (see `docs/standby.md`). It never runs the request again by itself.

The server gives open requests three seconds when it stops, so a restart is a common reason for a lost answer.

## The number of a guest

The client chooses the number of a guest, usually the next free one. A retry that asks for the next free number again is told 106, because 105 is now taken by the guest it does not know about. This is how a second guest comes to be.

- With the same key and 106 instead of 105, the body differs: 422, and `look` names 105. The server does not overlook the number, because the client would then follow guest 106 while 105 is made.
- With the same key and 105, it gets the first answer.
- After a sure refusal, such as “105 is taken”, the key is free. The client may take a fresh number with the same key.
- A deployment answers before its guest is made, so a taken number would only show when it has failed. With a key, `templates/deploy` therefore asks Proxmox about the number first, and refuses a taken one with 409 and `NUMBER_TAKEN`. Without a key it asks nothing, as before.
- The number of a deployment under way is taken too, although Proxmox still calls it free: fetching the image can take minutes, and then one of the two would fail. The record of the deployment says so, on the same connection and for an hour at most, because that is how long one may take. A lock on the number makes the second of two at the same moment wait for the record of the first. `cluster/nextid` does not offer such a number, with a key or without one.
- When a deployment with a key has failed, its record says with `guestMade` whether its guest is there, `true` or `false`. Without the field nobody knows, because the answer about the creation was lost. A client then has to look before it makes another one. A record made without a key never has it, as before.
- With a new key and 105, Proxmox itself refuses, because the number is in use. This is a second net, but not for a restore with `force`, which would replace the guest again.
- With a new key and 106 there is no help. That is a new request.

## The desktop app

- `Once` in `desktop/client/once.go` is one thing to make: its key, for guests their numbers, and the turn of who wants it. A dialog takes one with `Client.Once` when it opens. A click closes the dialog, so nobody can press twice. If the action ran twice all the same, the key would make nothing new either. The form for a database platform stays open until its cluster fits, and that for a pool of public addresses until the server takes it. Their buttons are off while the server works, and a refusal that says what is wrong leaves the key free.
- `SendOnce` sends a body with a key. After a lost answer it sends the same bytes again, and after `ONCE_RUNNING` and `ONCE_NOT_STORED` it waits as told. Three more things count as a lost answer: an error of 500 and more without an `error`, because the server itself always says why, so a proxy got no answer; an error whose end is missing; and one with `Idempotency-Replayed` that is no JSON. It gives up after three minutes. It returns every other refusal at once, also when no server is there and nothing was sent.
- When the thing may be there all the same, the error is an `Unsure`, which names what to look for. That is so after the three minutes, for `ONCE_UNKNOWN`, after a success that cannot be read, such as the page of a hotel, and for a refusal after a lost answer that does not come from the route: one without `Idempotency-Replayed`, such as 401, and 403, because the right may be gone. After any other error the thing is not there.
- An error of the server that did not look at the key (500 and more without `Idempotency-Replayed`) ends nothing once an answer got lost. A server that starts, or one that stands by, answers that way.
- **A turn** is the time in which one user is signed in and works in one tenant. A key belongs to both, so for the next user the server would not know it, and would make the thing anew in their name. `EndTurn` ends it before the cookies or the tenant change: signing in, signing out, a session that is over, and going to another tenant. What is asked again stops then with an `Unsure`, and a request that was not sent yet is not sent. Moving to the other server is no new turn.
- `Create`, `Clone` and `Deploy` choose the numbers once, and then call `SendOnce`. When several guests are made at once, each has its own key. They stop at the first that is not made.
- `elsewhere` in `charge.go` may send a request with a key to the other server also after a lost answer. Without a key it does so only for a GET.
- The app says when it asks again, because that can take minutes and somebody would open the dialog anew. What an `Unsure` says stays until somebody has closed it, or until somebody else signs in, and the list behind the dialog is read again.
- The app makes guests, copies, guests from images, backup jobs, DNS servers, vouched domains, database platforms and pools of public addresses with a key. It has no dialog that restores a guest from a backup, so it does not use that route.
- `SendOnce` is only for routes that know keys. Any other would make a second one.

## The portal and MCP

Both send their requests through `Kit.Ask` (`docs/mcp.md`), and set the header in the `Question`. Each question starts from an empty context, so what one request changed never counts for another.

- **The portal** puts a fresh key into each form that makes something, as a hidden field. Where two pages make one thing, the first one has the key and the second one passes it on. So a double click, or loading the page again after sending, creates one thing. A form that comes back with an error to correct keeps its key only when the key is free.
- **MCP** offers a tool that makes a guest, or another thing that could be there twice, only when its route has `Once`. The tool takes the key as `request_id`, and its text tells the model to send the same one again after a lost answer. A tool that asks first, such as `create_balancer`, passes the key on only with the confirmed call. A confirmation works once, so after a lost answer the agent is asked again and keeps its `request_id`.
- **The assistant** uses `Kit.Ask` too, and sends no key: each of its cards runs only once.

## Who

- Nobody gets a new right. The route makes its own checks when it runs. The new ones of a virtual datacenter do that with `May` of `backend/vdc`.
- A stored answer goes only to the same caller in the same tenant, who must be signed in or have a valid token, and must still hold `Right`. Otherwise it is 403. The same goes for every other word about an earlier request.
- `Right` counts anywhere in the tenant. So somebody whose role was moved from one virtual datacenter to another still gets the stored answer to an earlier request about the first one, while the key is kept. That is accepted: it is their own answer, nobody else gets it, nothing is done again, and no such answer has a secret.
- The audit log gets the row of the request that ran. A repeated answer changed nothing and gets none. The refusals 409 and 422 show as failures. A token gets its usual row for each request.

## Cleaning up

A job in `backend/upkeep` (lease `once`) deletes rows after `expires_at` every hour. The insert also takes over a row that has run out, so nothing depends on the job.

## Rules for a new route

- Best is a route that stores its row and its run in one transaction as the last thing that can fail, and leaves the rest to the run. Then a request is never `unknown` unless the server stops.
- It announces every change that goes neither through the Proxmox client nor through `Call.Tx`. `Start` of `backend/k8sruns` uses `Call.Tx`.
- `c.DB.Exec` is not seen. That is right for a row that is written before Proxmox is asked, and that the route deletes itself when Proxmox surely refused (`!proxmox.MaybeDone`): the reserved addresses of a new guest, and its waiting wall (`docs/guest-walls.md`). With `Call.Tx`, a refusal such as “105 is taken” would leave `unknown` for 7 days.
- It answers with JSON, and with the id of what it made. A secret is never in that answer, because it would be kept for a day. A route that must answer with one gets no key.

## Limits

- Which failures may have changed something is what `proxmox.MaybeDone` assumes, and it is tested against stand-ins only. A real cluster must show it, and above all which status a proxy in front of Proxmox sends.
- The row and what the route stores are two transactions. A server that stops between them leaves `unknown`, although the thing is there.
- Only a deployment looks at the numbers of other deployments. A creation, a clone or a restore that was offered a number before a deployment began still gets it, and then the deployment fails: nothing is made twice, and its record says that nothing was made.
- A deployment that was at work when the server stopped keeps its last step today, and a repeated answer leads to that record. Fixing this belongs to `backend/templates`.
- The app does not hear when the same user goes to another tenant in another window or in the portal. The tenant is stored with the user and not with the session. If that happens within the three minutes in which the app asks again, the request runs in the other tenant. It needs a right there on the same cluster, and otherwise ends as `Unsure`.

Left out on purpose: a list of keys, a route to free one, and a server that waits until the first request has ended. These have no key:

- **Changes and deletions.** So a deletion that is sent twice must do no more than one that is sent once. A route that would go further the second time is split, as for a database and its backups (`docs/databases.md`).
- **A Kubernetes cluster, a network of a virtual datacenter and a snapshot.** Their name already refuses a second one.
- **A backup.** The same request sent again makes a second one. The tool of MCP says so.

## Build order

All of this is groundwork, and is built before the features, as are `Kit.Ask`, `May` of `backend/vdc` and the own kinds of `backend/k8sruns` (`docs/self-service.md`). A feature finds `Once` in `api.Route`. It sets it on its routes, adds them to the list of step 9, and tests them in its own package.

**State:** steps 1 to 10 are built. For step 11, only the scenarios of the areas that were changed have run so far. All of them run in the check at the end (`docs/self-service.md`).

No recording changes, and no step needs `Step.Intended`: the harness sends no such header.

1. `proxmox.OnChange`. `TestOnChange` in `backend/proxmox`: a GET, a refusal and 595 say nothing. A change that was done, lost or answered with 596 says so once.
2. The table and `backend/once`. The migration makes `TestKnowsEveryColumn` in `backend/upkeep` fail until the column is in the list. Then `TestOneWins` (many at once, one runs), `TestReplay` (the row holds neither body nor answer in the clear), `TestDeadServer` (an old beat, and a late end that still counts), `TestBeat` (it goes on until the end, also without the client), `TestRetryNotStored` (the first request stays as it is), `TestLostInsert` (the key is free) and `TestExpired`.
3. The hook in `backend/api`. `TestPathRefusesUnfinishedRoutes` gets the wrong uses of `Once`. `TestOnce` sends whole requests: no header and no row, each line of the two tables above, one audit row for two requests, a panic, a second `Kit` on the same database, and a route whose work in the background sends more after the answer. Run it with `-race`. Then `Start` uses `Call.Tx`, with `TestStartOnce` in `backend/k8sruns`: a lock that is held leaves the key free, and a run that was stored but could not begin leaves `unknown`.
4. Who, with a new helper `apitest.Ask` that sends a whole request as a signed-in user. `TestOnceCallers`: another user, a token, another tenant, and a user who lost the right gets 403 while one who has it gets the answer, also one who has it only on the pool of a virtual datacenter.
5. Creation. `TestCreateOnce` in `backend/provision`, with the cases of `TestLostAnswer`: the stand-in is asked once whatever is repeated, and a fresh number gets 422 with the old one. A sure refusal leaves a free key and no reserved address. `docs/guest-walls.md` adds a network with walls, where it leaves no waiting row either.
6. Clone and restore, on `harness/lab` with `Trouble.Lost`, `Away` and `Status`. `TestCloneGoesOn` lets the audit row fail after the clone has started, and looks at the row again when the rest of the copy is done. Run it with `-race`. `TestForcedRestoreOnce` shows that only the key keeps a forced restore from running twice.
7. Deployment. `TestDeployOnce`, with `-race`: two at the same time leave one record and one guest.
8. Cleaning up. `TestOnceRows` in `backend/upkeep`: only what has run out goes, and only with the lease.
9. `TestOnceRoutes` in `backend/server` compares all routes that have `Once` with a list, so that a new one is added there together with its test. It starts with the four of the table above. Then `docs/routes.md` and `CLAUDE.md`.
10. The app. `TestSendOnce` in `desktop/client`, behind a proxy that loses the first answers: one guest, one number. `TestSendOnceAnswers` has what the client does with each answer, and `TestSendOnceForOne` what it does when somebody else signs in or the tenant changes while it asks. `TestTheServerInChargeChanges` gets a creation whose answer is lost while the other server takes over. `TestDialogsMakeOnce` in `desktop/app` opens each dialog that makes guests, and the one for backup jobs. `TestNextOneSeesNothing` signs out in the middle.
11. `go test ./harness -run 'TestHarness/go_matches'` must pass without a change.
