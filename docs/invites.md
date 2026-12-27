# Invitations and forgotten passwords

An administrator of a tenant, or the provider, invites an e-mail address into a tenant with a role. The person gets a mail with a link, sets a name and a password, or signs in when they have an account, and is a member. The same machinery lets somebody who forgot their password set a new one. It is our own design. `backend/invites` has both. Nothing of it talks to Proxmox or Kubernetes.

## What a person sees

**Who invites** finds it under “Users”, in the app and in the portal. They give an address, a role and, if they want, where the role holds. The list shows each invitation as open, expired, accepted or revoked, who sent it, until when it is valid, and what went wrong. An open or expired one can be sent again, which makes a new link and ends the old one. An open one can be revoked. A new link does not mend everything: when the role is gone, or the virtual datacenter where it holds, or the identity provider does not know the address, the page says that and leads to the revocation.

**Who is invited** opens the link and sees the tenant, the role, the address of the inviter and their own address. The page always shows both ways: “I am new here”, with a name and a password, and “I have an account”, which leads to the sign-in and back. Nothing happens before a click on “Join”, because mail scanners open links too. A new person then signs in with the password they just set. Somebody with an account stays in the tenant they work in, and gets to the list of their tenants, where a button switches. Everywhere else they are signed out, which the page says before. If somebody else may know their password, they first set one of their own.

## The link

- `https://<server>/portal/invite#<token>`. The token is 32 random bytes. The part after `#` never leaves the browser, so it is in no log of a server or a proxy and in no `Referer`.
- The page reads it, removes it from the address bar and sends it in a form. The portal keeps it for 30 minutes in a sealed cookie that no script can read (`Sessions.Seal`), so that it survives a sign-in at an identity provider. Without JavaScript there is a field to paste the link into. A page never shows the token again, and not a part of it when the link was cut either. When the token finds nothing, the cookie goes too, so that loading the page again does not count as one more guess.
- **A button counts only for the link that its page showed.** The cookie has the link that was opened last, in any tab, and any site can open one without a click. So each form carries a mark of its link, which is a hash and tells nothing of the secret. If the browser has another link by now, nothing is sent, and the page shows that one and says so. If it has none any more, because the page was open for too long, the page says that nothing was done.
- Only its SHA-256 is stored. The token is random and long, so it needs no slow hash.
- It works once, for 7 days. Who invites can choose 1 to 30.
- The host is that of `NEXTAUTH_URL`, never that of the request. Otherwise somebody could have the server mail a link to a server of their own. If the setting does not start with `https://`, nothing is mailed.

## Routes

| Route | Who | What |
|---|---|---|
| GET `/api/v1/invites` | `admin.users.view` | the invitations of the tenant, for the provider those of all |
| POST `/api/v1/invites` | see “Who may invite” | makes one and mails it. 201 |
| POST `/api/v1/invites/{id}/resend` | the same | a new token and a new end, with `days` if wanted. The caller becomes the inviter |
| DELETE `/api/v1/invites/{id}` | `admin.users` | revokes it |
| GET `/api/v1/invites/accept` | public | what the link is for. The token is in the header `X-Invite-Token` |
| POST `/api/v1/invites/accept` | public | accepts. The token is in the body |
| POST `/api/v1/auth/password/forgot` | public | asks for a link |
| GET `/api/v1/auth/password/reset` | public | for which address the link is. The token is in the header `X-Reset-Token` |
| POST `/api/v1/auth/password/reset` | public | sets the new password. The token is in the body |

POST takes `email`, `role`, and if wanted `scope` (`type` and `target`), `vdc`, `days` and `tenant`. It answers `{"data": {…}, "mail": "sent"}`. GET `accept` answers the names of the tenant and the role, the address of the invitation and that of the inviter, the end, and the ways to sign in: `password` for somebody new, and the `provider` that knows the address, with its id, its name and the address `/portal/sign-in/with/{provider}` on this server. It does not say whether there is an account. Every answer about an invitation has `Cache-Control: no-store`.

API tokens reach none of these routes. They have no entry in the allowlist, because the answer can hold a link that makes an account, and a token has `POST /api/v1/users` already.

GET lists up to 1,000, the open ones first, and says `truncated` when there are more. An open one that ran out can be sent again. A new POST for its address ends it as expired instead.

A second POST for an address with an open invitation gets 409 `ALREADY_INVITED` and its id. So a repeated request never makes two, and the route needs no `Idempotency-Key`. It must not have one, because `once` would keep the answer with the link for a day (see `docs/safe-retries.md`).

## Who may invite

- `admin.users` and `admin.rbac`, both over the whole tenant. The second, because an invitation gives a role, and that is what giving one needs today. Tenant Admin has both. There is no new permission.
- Into another tenant only the provider, who also needs `admin.tenants`, as for adding a member there. For anyone else the field `tenant` is refused.
- The role goes through `rbac.Check`: it must be available in the tenant, and nobody gives a permission they do not hold themselves on the same scope.
- **Never a protected role.** No link makes a super admin or a provider admin. Invite with a lesser role and raise it afterwards.
- Nobody invites themselves.

POST must not tell who has an account elsewhere. It runs `rbac.Check` without a user and answers the same for every address, with one exception: 409 `ALREADY_MEMBER` for a member of the tenant whom the caller sees in their list of users. A super admin is not in that list, so such an address is invited like any other, and refused only when it accepts.

## Where the role holds

Without a scope, the role applies as when it is given under “Users”: at the default places of the role, or in the whole tenant. A target without a type, with the type `global` or `inherit`, or beside `vdc`, gets 400. Otherwise a mistake in a form would give the role in the whole tenant.

- A connection, node, guest or storage must be on a connection of the tenant.
- `vdc` names a virtual datacenter of the tenant. It is stored as the pool behind it, as the group mapping of single sign-on does. `vdc.May` asks with this pool too, so the role also counts for the public addresses, balancers, DNS zones and databases of this virtual datacenter, and of no other. In a tenant with virtual datacenters, a pool must belong to one of them. One that is switched off counts as none.
- A Kubernetes cluster or project must be one of the tenant. The three roles for members of a project are refused without a project, because they would hold in every cluster.
- A tag, and a pool in a tenant with clusters of its own, is not checked, as today.
- Somebody who has the very same role there gets no second one. What they have until a date, or through their groups or the service desk, does not count, because it can go away.

All of this is checked when the invitation is made, and again when it is accepted.

## Accepting

The server looks up the token first. Then it asks whether the inviter could still send this very invitation now: `Kit.Acting` gives their rights of this moment, and the checks above run with them. The role must also give exactly what it gave then. For that the row keeps a fingerprint of its permissions and default scopes. A role that changed, also through an update of ProxCenter, needs “Send again”.

**A new person** sends a name of up to 200 characters and a password. In one transaction the invitation ends, the account is made with the address of the invitation, and it becomes a member with the role. Nobody is signed in by this.

**Somebody with an account** sends only the token, and must be signed in as that very address. Otherwise the answer is 401 `SIGN_IN` or 403 `OTHER_ACCOUNT`, which tells nothing that GET does not. The address is read from the table `users`, not from the cookie. They become a member and get the role in addition to those they have. This is refused with 409, a code and the reason, because they have shown who they are:

- The account belongs to the identity provider of another tenant (`OTHER_PROVIDER`). Whoever runs that one could sign in as this person, and so get into this tenant. The provider can still add the account by hand. The sign-in through LDAP has the same rule today.
- An account of the provider's service desk (`SERVICE_DESK_ACCOUNT`). The provider assigns those.
- A super admin or a provider admin (`PROTECTED_ACCOUNT`), whoever invited them. No link changes what such an account has.
- The inviter accepts their own invitation (`OWN_INVITE`).
- The tenant hides local sign-in, and the account signs in another way than through its identity provider (`SIGN_IN_THERE`). Somebody new who sends a password gets the same.
- Somebody else set the password of the account (`PASSWORD_NOT_OWN`). This refusal has a way out, which comes next.

## Whose password it is

Whoever has `admin.users` in a tenant makes accounts for any address, with a password of their own choice. They can also set a new one while the account is only in their tenant. If such an account joined a second tenant, that administrator could sign in as this person and would be in there too. So the table `own_passwords` says which passwords a person set themselves.

- A row has the user, a fingerprint of the password hash, the time, and whether it goes back to a letter (`mailed`). Three places write it, in the transaction that stores the password: accepting an invitation as a new person, the link for a new password, and `POST /api/v1/auth/password` (see `docs/portal.md`).
- **While letters go out, only a row that goes back to a letter counts.** An administrator who made the account knows its password, so they can change it with the old one. They can also accept a link that they passed on by hand. Only a link that was mailed shows that the person has the mailbox. `mailed` is true for the link for a new password and for an invitation that was mailed, and after a change with the old password if it was true for that one. So a person with a password from before is asked for one letter, once.
- Without a mail server there is no better proof, and every row that fits counts. The same holds for those who get no link by mail (see the table there).
- The routes under “Users” write none, because their rows in the database are recorded. After a change there the fingerprint no longer fits, also when people change their own password that way.
- A sign-in can store the same password again with a stronger hash. A row that fitted before gets the new fingerprint then.
- When no row counts, “Join” answers 409 `PASSWORD_NOT_OWN`, and the invitation stays open. `way` in the answer says how the person goes on. With `letter` the page offers the letter from “Forgotten passwords”. After the new password all old sessions are over, the person signs in, and “Join” works. When the cookie with the token has run out, they open the invitation once more.
- With `account` the page leads to “Account”, where they change the password with the old one.
- The account is locked while this is checked and the membership is written. So no administrator can set a password in between, and afterwards the account is shared, which `PATCH /api/v1/users/{id}` refuses to them.
- An account without a password here is not asked. But somebody may still be signed in with a password it had before the provider's identity provider or directory took it over. So taking an account over ends its sessions when it takes the password away, and joining ends all sessions but the one that joins, for every account. Both also take back the personal access to Kubernetes clusters, as every other way of signing somebody out does. The person signs in again elsewhere.
- An account that signs in through the provider's identity provider or directory, and has a password here as well, can use neither of the two ways. If no row counts, `way` is `provider`, and the provider adds it by hand.

## What the public routes tell

There is one refusal, with the same status 404 and the same words, for a token that is unknown, expired, used or revoked, for an inviter who lost the right, for a role that changed, for a disabled tenant, and for an address that has an account while nobody is signed in: “This link cannot be used. If you already have an account with this address, sign in and open the link again. Otherwise ask for a new one.” A reason about the inviter, the role or the tenant is in the audit log of the tenant and in the list for the inviter. A reason about the account of the person is only in the log of the provider, because the inviter may not learn it.

The password is hashed before the server looks for an account, so the time tells nothing either. Whoever holds a valid link can still find out: it lets them make an account or it does not. By mail that is the owner of the address. By hand it is somebody with `admin.users`, who learns the same from `POST /api/v1/users` today.

Only wrong tokens are counted. After 20 of them in 10 minutes a client gets 429 with `Retry-After` for each further one. **A right token always works, also over the limit**, so nobody can shut out others with wrong ones. The token is long enough to need no limit. The limit only keeps the server from useless work. The counts are in memory, as in `backend/apitoken/limit.go`, so nothing a stranger sends is written to the database for them. If the server does not know the addresses of its clients, all wrong tokens count as one, with a limit ten times as high. A body may have 64 KiB. Hashes wait for one of the four places of `signin.HashPassword`.

## Tenants with their own single sign-on

The identity provider of a tenant is never linked to an account by its address. A local account with an address of its domains would lock that person out of it for good. So:

| The tenant | The invitation |
|---|---|
| has none, or it is off | name and password, or an account |
| has one, and the address is in its domains | only through it, or with an account that exists |
| has one, the address is outside, and local sign-in is shown | name and password, or an account |
| has one, the address is outside, and local sign-in is hidden | refused when it is made |

An empty list of domains means all of them.

“Only through it” means that the page shows one button. The person signs in there, that sign-in makes the account as today, and “Join” adds the role. An identity provider that makes no accounts by itself (`auto_provision` off) lets nobody new in, so the answer to the inviter has a `warning`. When local sign-in is hidden, an account that signs in another way cannot join either.

The provider's own single sign-on links accounts by their address, so a local account locks nobody out there. An invitation into the provider's tenant works only through it when local sign-in is hidden, and otherwise with a password too. Its list of domains does not count, as today. While local sign-in is hidden, an account of the directory cannot join either.

## Without a mail server

Mail goes over the server that alerts use (`alerts.Mail`), which a super admin of the provider sets up. When there is none, no `https` address, or the server does not take the letter, the answer has `"mail": "off"` or `"failed"`, and `link`. Without any `NEXTAUTH_URL` the link is only its path. This is the only time the link shows. The inviter passes it on. The list says “by hand”. When the letter went out, the link does not show, so that the inviter cannot use it in place of the person. A tenant never sees the error of the mail server, because it can name the provider's network.

The row is stored before the letter goes out, so a link that arrives always works. If the server stops in between, the invitation is there without a letter, and “Send again” helps. Nothing is sent again by itself.

**Against abuse.** The letter is plain text. It names the tenant, the role, the address of the inviter and the day it ends, and nothing the inviter could write, not even their name. Under “Users” an administrator can make an account with nearly any text for an address, also with a link, and that account can invite. So the letter names only a plain address: up to 64 letters, digits, `.`, `_`, `+` and `-`, one `@` and the name of a host. Otherwise it says “An administrator”, and GET `accept` has an empty `inviter`. An administrator of a tenant can make roles and so write their names. The letter calls such a role “a role that Acme made”. A tenant can have 100 open invitations and send 50 letters an hour. One mailbox gets at most 5 of them, where `name+anything` counts as `name`, because many mail servers put both into the same box. More get 429 `TOO_OFTEN` with `Retry-After`, and change nothing. Letters are counted in memory, by the hour. What is passed on by hand does not count. Addresses are ASCII only, so no letter of another alphabet passes for one of them. They are kept in small letters, as in `users`.

## Forgotten passwords

1. The person types their address. The answer is 202 and always the same: “If this address has an account with a password here, a letter is on its way.” Without a mail server, or without `https`, it is 409 `NO_MAIL`, before the address is looked at. Something that is no address in plain letters gets 400.
2. The answer goes out first. Then a job in the background looks for the account and sends the letter. So the time tells nothing, and neither does a letter that fails.
3. The link is `/portal/password#<token>`, with a token like above. It works once, for 60 minutes. A new one ends the one before.
4. The page says for which address the link is, because somebody can have several letters, and any site can open a link of its own in their browser. Whoever has the letter knows the address already. A link that does not work gets the same answer here as when it is used, so nobody types a password for nothing.
5. The person sets a password. All their sessions end, with their kubectl access. A second letter says that the password was changed. They sign in as usual.

Who gets what:

| The address belongs to | Letter |
|---|---|
| nobody, a disabled account or a service account | none. The server would otherwise write to anyone somebody types |
| an enabled account with `auth_provider` `credentials` | the link |
| an account that an identity provider or a directory signs in | that it signs in there, and that no password can be set here |
| a super admin, a provider admin, an account of the service desk (`rbac.DeskAccount`), or a member of the provider's tenant with any right there that changes something | that this account is not reset by mail, and that a super admin can set the password |

Every right counts as one that changes something, except those that end in `.view`, `storage.content` and `admin.audit`. So a new right counts until somebody decides otherwise.

**Why this is safe enough.**

- It makes the mailbox as strong as the password, so it is limited to accounts whose password lives here, and leaves out those that reach many tenants. The person who runs a mail server must not get the whole platform, or the tenants of a service desk, with one letter.
- The second factor stays. A link changes the password and signs nobody in. With a second factor, the mailbox alone is not enough.
- Every link that does not work has the same answer, 404 “This link cannot be used. Ask for a new one.” The reason is in the log of the provider.
- The row holds a fingerprint of the password hash of then. When the password changes in any way, the link is dead, without other packages knowing about it. The account is checked again when the link is used: enabled, still local, and still none of the last row.
- One address gets at most 3 letters an hour, and one client can ask 10 times an hour. Over the limit the answer is still 202, and nothing is written down. The last link stays valid, so nobody can keep somebody else from resetting. Asking changes nothing about the account. Only addresses that have an account are counted, so a stranger does not fill the memory.
- When the server does not know the addresses of its clients, only the limit for each address holds. Then at most 100 requests an hour about addresses without an account leave a row. One limit for all clients together would let a stranger use it up, and nobody would get a letter or learn why. The page with the security policies warns when the number of proxies is 0, because the server then knows no address, also without a proxy in front.
- The answer `SAME_PASSWORD` says that a guess is the password of now. A wrong guess that the rule allows sets the password and ends the link. But many requests at once would all be compared before the first of them does. So at most 5 passwords in 10 minutes are compared for an account, and then the answer is 429 `TOO_OFTEN`, also for a right link. The link stays valid.
- A lock after wrong passwords ends with the reset, because the new password was not guessed at.
- API tokens of the person stay, as when an administrator sets a password. The second letter says so.

A person who has no access to their mail asks an administrator, who sets a password under “Users” as today.

## Passwords

Both routes ask for what the security policies say (`password_min_length`, capital and small letters, numbers, special characters), and for 8 characters at least. A refusal has the code `PASSWORD_RULE`, a sentence with everything that is missing, and `details.fieldErrors`. The routes for users only look at the 8 characters today, and that is recorded, so it stays there. The form asks for the password twice.

The link for a new password and `POST /api/v1/auth/password` refuse the password of now with 400 `SAME_PASSWORD`. Otherwise the password that an administrator set would count as the person's own.

## What is stored

`20261226040000_invites.sql` makes three tables. There is no column in the clear that lets anyone in.

- `invites`: `id`, `tenant_id`, `email`, `role_id`, `role_name`, `role_print`, `scope_type`, `scope_target`, `inviter_id`, `inviter_email`, `inviter_tenant`, `token_hash` (gone when it ends), `by_hand`, `created_at`, `sent_at`, `expires_at`, `ended_at`, `outcome`, `user_id`, `problem`. One open row for each tenant and address. It goes with its tenant.
- `password_resets`: `user_id`, `token_hash`, `password_print`, `created_at`, `expires_at`. One row for each user. It goes with its user.
- `own_passwords`: `user_id`, `password_print`, `set_at`, `mailed`. One row for each user. It goes with its user.

`password_print` is the SHA-256 of the stored hash, which has a salt of its own.

None of them is in `backend/configbackup/tables.go`. They are no configuration, and a restored file would open revoked invitations again. After an import a row in `own_passwords` counts only if it still fits. On a new server there is none, so each person is asked once for a new password when they join another tenant.

A job (lease `invites`) deletes invitations that ended or ran out 30 days ago, and links for passwords that ran out. Nothing depends on it, because every look compares the time.

## Audit log

`invite.create`, `invite.resend`, `invite.revoke` and `invite.accept` are in the log of the tenant, the last one with the new member as the actor and the inviter in the details. A refused acceptance is there or in the log of the provider, depending on the reason, as above. A token nobody knows leaves a row with the provider. `password_reset.request` with the kind of letter, `password_reset.mail` with what the mail server said, and `password_reset.done` are in the log of the provider. The public routes leave out the body of the request, so tokens and passwords are in no row, also when a page puts one into the wrong field. An answer 429 and a body that nobody can read leave no row, so that nobody fills the log. Neither does what a form gets wrong: `NAME`, `PASSWORD_RULE` and `SAME_PASSWORD`. For the same reason a refusal of the same link for the same reason is written into the log of the tenant once, and there are at most 20 rows about the accounts behind one invitation, or about one link for a password, in 10 minutes.

## When something goes wrong

- Two people accept at once, or somebody revokes at that moment: the first statement of the transaction ends the invitation, and only one can do that. If anything after it fails, all of it is undone and the invitation is open again.
- Somebody made an account with the address in the meantime: the answer is the common refusal, and the person signs in and accepts.
- The inviter left: their invitations refuse. Another administrator sends them again.
- The server stops before the letter with a new password link went out: the person asks again.
- A server that stands by answers none of this. The counts start at zero after a takeover.

## Limits

- An account whose only tenant was deleted or disabled cannot sign in, so it cannot accept. The provider adds it by hand.
- Whoever carries the mail can read the link. With security “none” in the setup of the mail server it is also open on the way there.
- Not proven without a real mail server: that letters arrive and are not taken for spam. Not proven without a real identity provider: the way back to the invitation.
- An administrator who makes accounts for `name+1`, `name+2` and so on can have letters about a password sent to each of them, 3 an hour for each account. They do not count as one mailbox, because then somebody could use up the letters of another person.
- An invitation that was passed on by hand does not prove that the person owns the address. An account made under “Users” does not either.
- Without a mail server, a row in `own_passwords` proves only that somebody with the link or the old password chose the new one. An administrator who accepts a link that was passed on by hand, or signs in with the password they gave and changes it under “Account”, leaves a row too. If they then pass that password on and the person keeps it, joining another tenant does not notice. The same holds with a mail server for those who get no link by mail: they change things for the provider, and got into its tenant by hand.

Left out on purpose: a message from the inviter, invitations for several addresses at once, roles that end at a date, a button to decline, resetting a second factor by mail, and changing the address of an account.

## Build order

No recorded route changes, so no scenario needs `Step.Intended`. There is no new permission, no scope for API tokens and no key for retries. From the groundwork in `docs/self-service.md` this needs `Kit.Ask` for the pages in step 13. `vdc.May` was not there when step 5 was built, so its test asks the grants what `vdc.May` asks them: a permission on the connection together with the pool. `POST /api/v1/auth/password` came together with these routes (`backend/signin/change.go`), and `TestChangeOwnPassword` checks that it writes its row. `TestPasswordChangesDuringChange` has an administrator who sets a password at the same moment, and theirs stays.

Steps 1 to 14 are built.

1. `backend/rbac/give.go`: the fingerprint of a role, reading a scope with the checks above, and giving a role once. `TestFingerprint` changes with a permission and a default scope. `TestGive` gives twice and finds one row.
2. `backend/signin/wayin.go`: which ways in a tenant has for an address. `TestWayIn` has the lines of the table on single sign-on.
3. The tables, POST, GET and DELETE. `TestInvite`: Tenant Admin may. Tenant Operator, somebody with only `admin.users`, somebody with a grant on one connection, and another tenant may not. No protected role, and no permission the inviter lacks. `TestInviteTellsNothing` compares the answers for a free address, one with an account elsewhere, and one of a super admin. `TestLongList` has more than 1,000, and the open one is first.
4. Mail and by hand. `TestInviteMail` reads the letter from `apitest.MailServer` and finds no text of the inviter, also when their address is one. `TestInviteByHand`: no server, no `https`, and a server that refuses, whose address no tenant sees. A changed `Host` header changes no link.
5. `TestPasswordRule`, and `TestOwnPassword` in `backend/signin`: the row fits after it was written and after a sign-in that renews an old hash. It does not after a change under “Users”, by an administrator or by the person. An account made there has none. Then a new person. `TestAcceptNew`, which also finds the row, and a role for one virtual datacenter that holds in that one and in no other. `TestAcceptOnlyThere` with an identity provider that knows the address. `TestAcceptOnce`, which uses `apitest.Behind` for two at once and for a revocation at the same moment.
6. An account. `TestAcceptSignedIn`: the right address joins and keeps its tenant. Another address, an account of another tenant's identity provider and a service desk account do not. `TestJoinEndsSessions`: a session from before the account was taken over gets 401 after the join, and the one that joined goes on. `TestTakeOverEndsSessions` in `backend/signin` has both ways of taking an account over. An account whose password an administrator set gets `PASSWORD_NOT_OWN`, the invitation stays open, and it joins once the row fits. An administrator who sets a password at the same moment (`apitest.Behind`) gets into no second tenant.
7. `TestAcceptRefuses`: every reason above, each with the same bytes, and each reason in the right log and nowhere else. `TestLinkGuessing`: 429 after 20, also for passwords, and no row. A right token works over the limit, also when no address of a client is known. `TestAcceptTakesItsTime` compares a refusal with the time of one hash.
8. `TestInviteRequests` sends whole requests: no token in `audit_logs` or in the log of the server, `no-store`, no API token, nothing from another site, and no row for a form with mistakes.
9. Forgotten passwords. `TestForgotTellsNothing`, `TestForgotLetters` with the table above and each kind of account in its last row, and a member of the provider's tenant who may only look, who gets the link. `TestForgotLimits`: when no address of a client is known, a stranger who asks for many addresses stops the letter of nobody else.
10. `TestReset`: the link says whose password it sets, sessions and kubectl access end, the second factor stays, and the link is dead after its use, after an hour, after another change of the password, and for an account that was disabled or since belongs to one of the kinds in the last row. An account that got `PASSWORD_NOT_OWN` joins after it. `TestPasswordNeedsLetter` has an administrator who changes the password with the old one or accepts a link by hand, with a mail server and without one, and all three ways out. A dead link leaves 20 rows and no more. `TestResetOnce` for two at once. `TestResetGuesses` guesses while other guesses still wait.
11. `TestOldInvites`: only what is old goes, and only with the lease.
12. `backend/server/invites.go`, `docs/routes.md`, `docs/security-fixes.md`, `docs/final-test.md` and `CLAUDE.md`. `go test ./harness -run 'TestHarness/go_matches'` passes without a change.
13. The pages in `backend/portal`: `TestInvitePage` and `TestPasswordPage` check that the token is in no address, that the pages send `Referrer-Policy: same-origin` as all pages of the portal, and that `Kit.Ask` passes on the address of the client, so that not everybody shares one limit. With `no-referrer` a browser would send `Origin: null` with a form, and over plain HTTP the server would refuse it. `TestInvitePage` also signs in through an identity provider, and `TestInviteAfterPassword` goes to a new password and back to the invitation, with a letter and without a mail server. Both open two links in one browser and press the button of the first page, and wait until the cookie has run out. `TestLinkIsKept` says for how long a link is kept, and that a route that fails for a moment takes none away. Whoever invites has `TestInvitationsPage` and `TestInvitationsByMail`. The part of the script behind the `#` was tried in Chromium: the token was in no request but the form, and in no `Referer`. So were two links in two tabs, with and without script.
14. The page “Users” of the app has “Invitations”: `TestInvites` in `desktop/client` against the real server, and `TestInvitesPage` in `desktop/app`. A link that nobody mailed shows once, to copy, on whatever page the person is by then (`TestInviteLinkIsNotLost`). Who has signed out or gone to another tenant meanwhile reads that the invitation is made and that “Send again” makes a new link. “Forgot password?” opens `/portal/password` of the server in the browser (`TestForgotPassword`), and does not show while somebody signs in with the directory. `TestUnknownClients` in `desktop/app`: the page with the security policies warns when the number of proxies is 0, and says that 1 is right without a proxy.
