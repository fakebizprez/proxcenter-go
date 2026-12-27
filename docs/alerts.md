# Alerts: rules and messages

ProxCenter stored alert rules, but only its closed service applied them. This is our own design. It uses the tables that are there: `alert_rules`, `frontend_alerts` and `alert_silences`.

## Rules

- One Go server checks all rules every minute. It holds the lease `alert-rules`.
- A rule compares one number of a node or a guest with a limit: processor, memory or disk in percent, or uptime in days. `node_offline` and `vm_stopped` are 1 when that is so and 0 when it is not.
- `duration` is how many minutes a rule must hold without a break before it makes an alert. The server keeps this time in memory, so it starts again after a restart.
- `scopeTarget` is the id of a connection, `connection/node`, or `connection/vmid`. A guest keeps its rule when it moves. A rule for one node looks at the node itself and not at its guests, except `vm_stopped`, which looks at the guests on it.
- Templates never count. Processor, memory, disk and uptime count only while the node or guest runs. A virtual machine without a disk number is left out.
- A tenant with virtual datacenters has rules for its own guests only. It gets nothing about nodes, whose load would tell it about others.
- When a cluster does not answer, its alerts stay as they are. The rule `node_offline` then makes one alert about the cluster, after two failed checks at least.

## Alerts

- An alert has the fingerprint `rule:<rule>:<connection>:<kind>:<id>`, so each rule has one alert for each node or guest. A silence uses the same text.
- An alert ends by itself when its rule no longer holds, is switched off or is deleted.
- An alert that ended opens again when the rule holds again. For five minutes it stays closed, so that a number close to the limit does not send many messages.
- An acknowledged alert stays acknowledged until it ends.
- Other parts of the server open alerts of their own at the same check, and end them. One says that somebody else is changing the network of a cluster, so that changes of tenants are paused (`docs/network-guard.md`). Others are about the databases of tenants, and their tenants get those too (`docs/databases.md`). Such a part can also say that it cannot tell at the moment, such as right after a restart. Then nothing opens, and an open alert stays as it is.

## Messages

- The provider can have alerts sent by e-mail and to web addresses. Only a super admin of the provider sets this up. Invitations and letters for a new password go over the same mail server, also when alerts are not mailed (see `docs/invites.md`).
- A message goes out when an alert opens, and if wanted when it ends. Everything of one check goes into one message. A silenced alert sends nothing.
- A message that fails is tried again at the next check, for an hour. After that it is dropped, and the log says so.
- Passwords are stored encrypted and never shown again.
