package harness

import (
	"fmt"
	"strings"
	"testing"
)

func init() {
	scenarios["alerts"] = alList()
	scenarios["alert-changes"] = alChanges()
	scenarios["alert-sync"] = alSync()
	scenarios["alert-silences"] = alSilences()
	scenarios["alert-rules"] = alRules()
	scenarios["alert-rule-forms"] = alRuleForms()
}

const (
	alAlerts  = "/api/v1/alerts"
	alBatch   = alAlerts + "/batch"
	alSyncing = alAlerts + "/sync"
	alSilence = alAlerts + "/silence"
	alRule    = "/api/v1/alert-rules"
)

const (
	alCopies = "Node has a copy of the inventory for each tenant and view, Go has one for each cluster. Each reads what it does not have yet."
	alGlobal = "Node takes a grant on any one object for the right to change what belongs to the whole tenant. See the first gap in docs/security-fixes.md."
	alLifted = "In Node, someone limited to some machines can lift any silence of the tenant. See docs/security-fixes.md."
	alClock  = "It names the time of the request."
	alUnsure = "Node asks the orchestrator for the alert and fails without one. Go has no such alerts, so there is none to silence."
	alNamed  = "Node stores the id of any connection. Go checks that the tenant has it. See rule 3 in docs/security-fixes.md."
)

var alNothing = []string{"status", alUnsure, "body.error", alUnsure, "database.audit_logs.added.0.error_message", alUnsure, "database.audit_logs.added.0.details.httpStatus", alUnsure}

// alRows are alerts about every kind of object. The first number of an id is
// the age in days.
var alRows = tnSQL(`INSERT INTO frontend_alerts (id, tenant_id, fingerprint, severity, message, source, source_type, entity_type, entity_id, entity_name, metric, current_value, threshold, status, occurrences,
		first_seen_at, last_seen_at, acknowledged_at, acknowledged_by, resolved_at, created_at, updated_at)
	SELECT v.id, v.tenant, 'print-' || v.id, v.severity, 'About ' || v.id, v.source, 'pve', v.kind, v.entity, v.name, v.metric, v.value, 80.5, v.status, v.age,
		timestamp '2024-01-01 10:00', timestamp '2024-03-01 10:00' - v.age * interval '1 day', CASE v.status WHEN 'acknowledged' THEN timestamp '2024-02-01' END, CASE v.status WHEN 'acknowledged' THEN 'Admin' END,
		CASE v.status WHEN 'resolved' THEN timestamp '2024-02-01' - v.age * interval '1 day' END, '2024-01-01', '2024-01-01'
	FROM (VALUES
		('a-node1', 'default', 'crit', 'lab', 'node', 'pve1', 'pve1', 'cpu', 91.25, 'active', 1),
		('a-node2', 'default', 'warn', 'lab', 'Node', 'PVE2', NULL, 'ram', 85, 'active', 2),
		('a-named', 'default', 'warn', '', 'node', NULL, 'pve2', 'ram', 85, 'acknowledged', 3),
		('a-other', 'default', 'crit', 'elsewhere', 'node', 'pve1', 'pve1', 'cpu', 99, 'active', 4),
		('a-cluster', 'default', 'crit', 'lab', 'cluster', '{{conn}}', 'lab', 'quorum', NULL, 'active', 5),
		('a-byname', 'default', 'info', 'x', 'cluster', NULL, 'LAB', NULL, NULL, 'resolved', 6),
		('a-guest', 'default', 'crit', 'lab', 'vm', '100', 'web', 'cpu', 95, 'active', 7),
		('a-ct', 'default', 'info', 'lab', 'lxc', NULL, 'DNS', NULL, NULL, 'resolved', 8),
		('a-server', 'default', 'warn', 'backups', 'server', 'c-pbs', 'backups', 'storage', 88, 'active', 9),
		('a-nothing', 'default', 'odd', 'lab', NULL, NULL, NULL, NULL, NULL, 'silenced', 10),
		('m-node1', 'mia', 'crit', 'theirs', 'node', 'pve1', 'pve1', 'cpu', 91, 'active', 1),
		('t-guest', 'acme', 'crit', 'lab', 'vm', '100', 'web', 'cpu', 95, 'active', 1),
		('t-foreign', 'acme', 'warn', 'lab', 'vm', '101', 'db', 'cpu', 95, 'active', 2),
		('t-old', 'acme', 'warn', 'lab', 'qemu', '100', 'web', 'ram', 95, 'resolved', 3)
	) v (id, tenant, severity, source, kind, entity, name, metric, value, status, age)`)

var alStage = guAll(ivCluster, tnSQL(ivPeople...), tnSQL(`DELETE FROM "Connection" WHERE id = 'c-two'`, `INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn3', 'v-acme', 'pve3')`), alRows)

func alList() []Step {
	of := func(name, query string) Step { return tnGet(name, "admin", alAlerts+"?"+query, 200) }
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		tnGet("list", "admin", alAlerts, 200).tnBefore(alStage),
		of("active ones", "status=active"), of("critical ones", "severity=crit"), of("of one source", "source=lab"),
		of("all filters", "status=resolved&severity=info&source=lab"), of("empty filters", "status=&severity=&source="), of("no such status", "status=nope"),
		of("two", "limit=2"), of("none", "limit=0"), of("a negative limit", "limit=-2"), of("more than allowed", "limit=9999"), of("a limit with a tail", "limit=3x"),
		tnGet("a limit that is no number", "admin", alAlerts+"?limit=x", 500).tnBut("body.error", tnHidden),
		tnGet("list as a visitor", "", alAlerts, 401),
		tnGet("list without the permission", "nobody", alAlerts, 403),
		tnGet("list with another permission", "viewer", alAlerts, 403),
		tnGet("list with a grant on another connection", "elsewhere", alAlerts, 200).tnBut(onlyReads, alCopies),
		tnGet("list with a grant on the connection", "scoped", alAlerts, 200).tnBut(onlyReads, alCopies),
		tnGet("a page with a grant on the connection", "scoped", alAlerts+"?status=active&limit=2", 200),
		tnGet("list with a grant on a node", "scoped", alAlerts, 200).tnBefore(ivScope("node", "{{conn}}:pve2")),
		tnGet("list with a grant on a guest", "scoped", alAlerts, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("list with a grant on a tag", "scoped", alAlerts, 200).tnBefore(ivScope("tag", "infra")).tnBut(onlyReads, alCopies),
		tnGet("list with a grant on a pool", "member", alAlerts, 200),
		tnGet("list as an IaaS tenant", "acme", alAlerts, 200).tnBut(onlyReads, alCopies),
		tnGet("list as an MSP tenant", "mia", alAlerts, 200),
		tnLost("the database is lost", "admin", alAlerts).tnBut("body.error", tnHidden),
	)
}

func alChanges() []Step {
	alert := obj{"severity": "crit", "message": "Too hot", "source": "lab", "entityType": "node", "entityId": "pve1", "entityName": "pve1", "metric": "heat", "currentValue": 91.5, "threshold": 80}
	add := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", alAlerts, body, status)
	}
	mark := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", alAlerts, body, status)
	}
	drop := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "DELETE", alBatch, body, status)
	}
	purge := func(name, as, query string, status int) Step {
		s := tnSend(name, as, "DELETE", alAlerts+query, nil, status)
		if status == 200 {
			s = s.tnBut("body.data.message", alClock)
		}
		return s
	}
	ids := func(action string, ids ...string) obj { return obj{"ids": ids, "action": action} }
	many := strings.Split(strings.Repeat("x,", 501), ",")[:501]
	return cnJoin(cnStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		add("add", "admin", alert, 200).tnBefore(alStage),
		add("add again", "admin", obj{"severity": "crit", "message": "Hotter", "source": "lab", "entityType": "node", "entityId": "pve1", "metric": "heat", "sourceType": "pbs"}, 200),
		add("add with little", "admin", obj{"severity": "x", "message": "m", "source": "s", "entityType": nil, "threshold": nil, "extra": 1}, 200),
		add("add nothing", "admin", obj{}, 400),
		add("add the wrong types", "admin", obj{"severity": "", "message": 5, "source": nil, "sourceType": nil, "entityType": 1, "entityId": 100, "metric": list{}, "currentValue": "9", "threshold": true}, 400),
		add("add a list", "admin", list{}, 400),
		tnRaw("add broken JSON", "admin", "POST", alAlerts, `{"severity":`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		add("add as a visitor", "", alert, 401),
		add("add without the permission", "nobody", alert, 403),
		add("add with a grant on the connection", "scoped", alert, 403),
		add("add as an IaaS tenant", "acme", alert, 403),
		add("add as an MSP tenant", "mia", alert, 200),

		mark("acknowledge", "admin", ids("acknowledge", "a-node1", "a-guest", "nope", "m-node1"), 200),
		mark("acknowledge in someone's name", "admin", obj{"ids": list{"a-node2"}, "action": "acknowledge", "userId": "Mallory"}, 200),
		mark("acknowledge with the own address", "admin", obj{"ids": list{"a-node2"}, "action": "acknowledge", "userId": "admin@example.test"}, 200),
		mark("resolve", "admin", ids("resolve", "a-node1", "a-cluster"), 200),
		mark("reopen", "admin", ids("reopen", "a-node1", "a-node2"), 200),
		mark("mark none", "admin", ids("resolve"), 400),
		mark("mark too many", "admin", obj{"ids": many, "action": "resolve"}, 400),
		mark("an unknown action", "admin", ids("delete", "a-node1"), 400),
		mark("the wrong types", "admin", obj{"ids": list{1, "", nil}, "action": 5, "userId": 5}, 400),
		mark("ids that are no list", "admin", obj{"ids": "a-node1", "action": "resolve"}, 400),
		tnRaw("mark with broken JSON", "admin", "PATCH", alAlerts, `x`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		mark("mark as a visitor", "", ids("resolve", "a-node1"), 401),
		mark("mark without the permission", "nobody", ids("resolve", "a-node1"), 403),
		mark("mark with a grant on another connection", "elsewhere", ids("resolve", "a-node1"), 200).tnBut(onlyReads, alCopies),
		mark("mark with a grant on a node", "scoped", ids("resolve", "a-node1", "a-node2", "a-guest", "a-server", "nope"), 200).tnBefore(ivScope("node", "{{conn}}:pve2")).tnBut(onlyReads, alCopies),
		mark("mark as an IaaS tenant", "acme", ids("acknowledge", "t-guest", "t-foreign", "a-guest"), 200).tnBut(onlyReads, alCopies),
		mark("mark as an MSP tenant", "mia", ids("acknowledge", "m-node1", "a-guest"), 200),

		purge("purge a day", "admin", "?olderThanDays=0", 400), purge("purge with a sign", "admin", "?olderThanDays=-5", 400), purge("purge with nothing", "admin", "?olderThanDays=", 400), purge("purge too long ago", "admin", "?olderThanDays=36501", 400),
		purge("purge as a visitor", "", "", 401), purge("purge without the permission", "nobody", "", 403),
		purge("purge with a grant on a node", "scoped", "", 200),
		purge("purge as an IaaS tenant", "acme", "?olderThanDays=36500", 200), purge("purge what the tenant sees", "acme", "", 200),
		purge("purge what is not that old", "admin", "?olderThanDays=36500", 200), purge("purge", "admin", "?olderThanDays=30", 200),

		drop("delete", "admin", obj{"ids": list{"a-other", "nope", "m-node1"}}, 200),
		drop("delete none", "admin", obj{"ids": list{}}, 400), drop("delete too many", "admin", obj{"ids": many}, 400), drop("delete a number", "admin", obj{"ids": list{5}}, 400),
		tnRaw("delete with broken JSON", "admin", "DELETE", alBatch, `{`, 400),
		drop("delete as a visitor", "", obj{"ids": list{"a-node1"}}, 401), drop("delete without the permission", "nobody", obj{"ids": list{"a-node1"}}, 403),
		drop("delete with a grant on a node", "scoped", obj{"ids": list{"a-node1", "a-node2", "a-server"}}, 200),
		drop("delete as an IaaS tenant", "acme", obj{"ids": list{"t-guest", "t-foreign", "a-guest"}}, 200),
		Step{Name: "the database is lost", As: "admin", Method: "DELETE", Path: alBatch, JSON: obj{"ids": list{"a-node1"}}, NoDatabase: true}.tnBut("body.error", tnHidden),
	)
}

func alSync() []Step {
	send := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", alSyncing, body, status)
	}
	one := func(entity string, value any) obj {
		return obj{"severity": "crit", "message": "About " + entity, "source": "lab", "entityType": "node", "entityId": entity, "metric": "cpu", "currentValue": value, "threshold": 80}
	}
	all := obj{"alerts": list{one("pve1", 91), one("pve2", 85.5)}}
	const old = `UPDATE frontend_alerts SET last_seen_at = '2024-01-01' WHERE tenant_id = 'default'`
	times := func(s Step) Step {
		return s.tnBefore(tnSQL(old))
	}
	return cnJoin(cnStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		send("synchronize", "admin", all, 200).tnBefore(alStage),
		send("synchronize again", "admin", obj{"alerts": list{one("pve1", 92), one("pve1", nil)}}, 200),
		send("without a value", "admin", obj{"alerts": list{obj{"severity": "crit", "message": "m", "source": "lab", "entityType": "node", "entityId": "pve1", "metric": "cpu"}}}, 200),
		times(send("the others end", "admin", obj{"alerts": list{one("pve1", 93)}}, 200)),
		send("one that ended a moment ago", "admin", all, 200),
		send("one that ended long ago", "admin", all, 200).tnBefore(tnSQL(`UPDATE frontend_alerts SET resolved_at = '2024-01-01' WHERE status = 'resolved'`)),
		send("one that is acknowledged or silenced", "admin", all, 200).tnBefore(tnSQL(`UPDATE frontend_alerts SET status = 'acknowledged' WHERE entity_id = 'pve1'`, `UPDATE frontend_alerts SET status = 'silenced' WHERE entity_id = 'pve2'`)),
		times(send("nothing is wrong", "admin", obj{"alerts": list{}}, 200)),
		send("no list", "admin", obj{}, 400),
		send("the wrong types", "admin", obj{"alerts": list{obj{"severity": "", "message": 5}, "x", obj{"severity": "a", "message": "b", "source": "c", "currentValue": "9"}}}, 400),
		tnRaw("broken JSON", "admin", "POST", alSyncing, `[`, 500).tnBut("body.error", tnHidden),
		send("as a visitor", "", all, 401),
		send("without the permission", "nobody", all, 403),
		send("with a grant on another connection", "elsewhere", all, 403),
		send("with a grant on the connection", "scoped", all, 403),
		send("as an IaaS tenant", "acme", all, 403),
		send("as an MSP tenant", "mia", all, 200),
		Step{Name: "the database is lost", As: "admin", Method: "POST", Path: alSyncing, JSON: all, NoDatabase: true}.tnBut("body.error", tnHidden),
	)
}

func alSilences() []Step {
	mute := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", alSilence, body, status)
	}
	lift := func(name, as, query string, status int) Step {
		return tnSend(name, as, "DELETE", alSilence+query, nil, status)
	}
	print := func(id, duration string) obj { return obj{"fingerprint": id, "duration": duration} }
	steps := cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		mute("mute for good", "admin", obj{"fingerprint": "f1", "duration": "indefinite", "reason": "known"}, 200).tnBefore(alStage))
	for _, d := range []string{"1h", "6h", "24h", "7d"} {
		steps = append(steps, mute("mute for "+d, "admin", print("f-"+d, d), 200), tnGet("the end after "+d, "admin", alSilence, 200).tnBefore(alEnds(d)))
	}
	return cnJoin(steps,
		mute("mute again", "admin", obj{"fingerprint": "f1", "duration": "1h", "reason": ""}, 200),
		mute("mute nothing", "admin", obj{}, 400),
		mute("the wrong types", "admin", obj{"fingerprint": "", "duration": "2h", "reason": 5}, 400),
		tnRaw("broken JSON", "admin", "POST", alSilence, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		mute("mute as a visitor", "", print("f1", "1h"), 401),
		mute("mute without the permission", "nobody", print("f1", "1h"), 403),
		mute("mute with a grant on the connection", "scoped", print("f1", "1h"), 500).tnBut(alNothing...),
		mute("mute as an IaaS tenant", "acme", print("f1", "1h"), 500).tnBut(append([]string{"proxmox", "Go asks no cluster, because no alert can be the one."}, alNothing...)...),
		mute("mute as an MSP tenant", "mia", print("f1", "1h"), 200),
		tnGet("list", "admin", alSilence, 200), tnGet("list as an MSP tenant", "mia", alSilence, 200),
		tnGet("list as a visitor", "", alSilence, 401), tnGet("list without the permission", "nobody", alSilence, 403),
		tnGet("list with another permission", "viewer", alSilence, 403), tnGet("list with a grant on the connection", "scoped", alSilence, 200).tnBut("status", alGlobal, "body", "Follows from the status."),
		lift("lift nothing", "admin", "", 400), lift("lift an unknown one", "admin", "?fingerprint=nope", 200),
		lift("lift as a visitor", "", "?fingerprint=f1", 401), lift("lift without the permission", "nobody", "?fingerprint=f1", 403),
		lift("lift one of another tenant", "mia", "?fingerprint=f-1h", 200),
		lift("lift with a grant on the connection", "scoped", "?fingerprint=f1", 200).tnBut(alRefused(alLifted)...),
		lift("lift as an IaaS tenant", "acme", "?fingerprint=f1", 200).tnBut(alRefused(alLifted)...),
		lift("lift", "admin", "?fingerprint=f-7d", 200),
		tnLost("the database is lost", "admin", alSilence).tnBut("body.error", tnHidden),
	)
}

// alEnds replaces the end of a silence that is as long as asked by a text, so
// that the length is compared.
func alEnds(duration string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		hours := map[string]int{"1h": 1, "6h": 6, "24h": 24, "7d": 168}[duration]
		sql(fmt.Sprintf(`UPDATE alert_silences SET silenced_until = '2024-01-01' WHERE fingerprint = 'f-%s' AND silenced_until = silenced_at + interval '%d hours'`, duration, hours))(t, s)
	}
}

func alForm(change ...any) obj {
	o := obj{"name": " Hot ", "description": " Too hot ", "metric": "cpu", "operator": "gt", "threshold": 80.5, "duration": 60, "severity": "warning", "scopeType": "node", "scopeTarget": " pve1 "}
	for i := 0; i < len(change); i += 2 {
		o[change[i].(string)] = change[i+1]
	}
	return o
}

var alRuleRows = tnSQL(
	`INSERT INTO alert_rules (id, tenant_id, name, metric, operator, threshold, severity, created_at, updated_at) VALUES ('r-1', 'default', 'First', 'disk', 'lt', 5, 'info', '2024-01-01', '2024-01-02'),
		('r-odd', 'default', 'Odd', 'toString', 'nope', 5, 'info', '2024-01-02', '2024-01-02'), ('r-mia', 'mia', 'Theirs', 'cpu', 'gt', 1, 'info', '2024-01-01', '2024-01-02')`,
	`INSERT INTO alert_instances (id, tenant_id, rule_id, entity_type, entity_id, metric, threshold, severity, message, triggered_at) VALUES ('i-1', 'default', 'r-1', 'node', 'pve1', 'cpu', 5, 'info', 'm', '2024-01-01')`)

func alRuleForms() []Step {
	rule := alForm
	add := func(name string, body any, status int) Step {
		return tnSend("add "+name, "admin", "POST", alRule, body, status)
	}
	put := func(name string, body any, status int) Step {
		return tnSend("change "+name, "admin", "PUT", alRule+"/r-1", body, status)
	}
	steps := cnJoin(tnStage(),
		add("one", rule(), 201).tnSave("rule", "data.id").tnBefore(alRuleRows))
	for _, c := range []struct {
		name   string
		body   any
		status int
	}{
		{"with little", obj{"name": "n", "metric": "uptime", "operator": "eq", "threshold": "5", "severity": "info"}, 201},
		{"that is off", rule("enabled", false, "duration", "30", "description", nil, "scopeType", "", "scopeTarget", ""), 201},
		{"with an odd switch", rule("enabled", "no", "duration", "x", "threshold", true), 201},
		{"with an empty threshold", rule("threshold", ""), 201},
		{"with half a second", rule("duration", 1.5), 201}, {"with a duration that is too long", rule("duration", 1e10), 500},
		{"without a name", rule("name", "  "), 400}, {"with a number as name", rule("name", 5), 500}, {"with an unknown metric", rule("metric", "nope"), 400}, {"with an unknown operator", rule("operator", "="), 400},
		{"without a threshold", rule("threshold", nil), 400}, {"with a text as threshold", rule("threshold", "x"), 400}, {"with an unknown severity", rule("severity", "crit"), 400},
		{"with a number as description", rule("description", 5), 500}, {"with an odd scope", rule("scopeType", "any", "scopeTarget", 5), 500}, {"with a list", list{}, 400}, {"with null", nil, 500},
	} {
		a, p := add(c.name, c.body, c.status), put(c.name, c.body, map[int]int{201: 200, 400: 400, 500: 500}[c.status])
		if c.body == nil {
			a.Raw, p.Raw = "null", "null"
		}
		if c.status == 500 {
			hidden := []string{"body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden}
			a, p = a.tnBut(hidden...), p.tnBut(hidden...)
		}
		steps = append(steps, a, p)
	}
	return append(steps, tnGet("list", "admin", alRule, 200))
}

func alRules() []Step {
	const mine = alRule + "/{{rule}}"
	rule := alForm
	flip := func(name, as, path string, body any, status int) Step {
		return tnSend(name, as, "PATCH", path, body, status)
	}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		tnSend("add", "admin", "POST", alRule, rule(), 201).tnSave("rule", "data.id").tnBefore(alRuleRows),
		tnGet("list", "admin", alRule, 200), tnGet("list as a visitor", "", alRule, 401), tnGet("list without the permission", "nobody", alRule, 403),
		tnGet("list with a grant on another connection", "elsewhere", alRule, 200).tnBut("status", alGlobal, "body", "Follows from the status."), tnGet("list as an MSP tenant", "mia", alRule, 200), tnGet("list as an IaaS tenant", "acme", alRule, 200),
		tnGet("read", "admin", mine, 200), tnGet("read an unknown one", "admin", alRule+"/nope", 404), tnGet("read one of another tenant", "mia", mine, 404),
		tnGet("read as a visitor", "", mine, 401), tnGet("read without the permission", "nobody", mine, 403),
		flip("switch off", "admin", mine, obj{"enabled": false}, 200), flip("switch on", "admin", mine, obj{"enabled": "yes"}, 200), flip("switch without saying how", "admin", mine, obj{}, 200),
		tnRaw("switch with broken JSON", "admin", "PATCH", mine, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		flip("switch an unknown one", "admin", alRule+"/nope", obj{"enabled": true}, 404), flip("switch one of another tenant", "mia", mine, obj{"enabled": true}, 404), flip("switch as a visitor", "", mine, obj{"enabled": true}, 401),
		flip("switch without the permission", "nobody", mine, obj{"enabled": true}, 403), flip("switch with a grant on the connection", "scoped", mine, obj{"enabled": true}, 200).tnBut(alRefused(alGlobal)...),
		tnSend("add as a visitor", "", "POST", alRule, rule(), 401), tnSend("add without the permission", "nobody", "POST", alRule, rule(), 403),
		tnSend("add with a grant on the connection", "scoped", "POST", alRule, rule(), 201).tnBut(alRefused(alGlobal)...), tnSend("add as an MSP tenant", "mia", "POST", alRule, rule(), 201),
		tnSend("add for a connection", "admin", "POST", alRule, rule("scopeType", "connection", "scopeTarget", "{{conn}}"), 201),
		tnSend("add for a connection of another tenant", "mia", "POST", alRule, rule("scopeType", "connection", "scopeTarget", "{{conn}}"), 201).tnBut(alRefused(alNamed)...),
		tnSend("change an unknown one", "admin", "PUT", alRule+"/nope", rule(), 404), tnSend("change one of another tenant", "mia", "PUT", mine, rule(), 404),
		tnSend("change as a visitor", "", "PUT", mine, rule(), 401), tnSend("change without the permission", "nobody", "PUT", mine, rule(), 403),
		tnSend("change with a grant on the connection", "scoped", "PUT", mine, rule("name", "Mine"), 200).tnBut(alRefused(alGlobal)...),
		tnSend("delete one of another tenant", "mia", "DELETE", mine, nil, 404), tnSend("delete as a visitor", "", "DELETE", mine, nil, 401), tnSend("delete without the permission", "nobody", "DELETE", mine, nil, 403),
		tnSend("delete with a grant on the connection", "scoped", "DELETE", mine, nil, 200).tnBut(alRefused(alGlobal)...),
		tnSend("delete", "admin", "DELETE", alRule+"/r-1", nil, 200), tnSend("delete again", "admin", "DELETE", alRule+"/r-1", nil, 404),
		tnLost("the database is lost", "admin", alRule).tnBut("body.error", tnHidden),
	)
}

// alRefused marks everything a refused change does not do.
func alRefused(reason string) []string {
	return []string{"status", reason, "body", "Follows from the status.", "database", "Follows from the status."}
}
