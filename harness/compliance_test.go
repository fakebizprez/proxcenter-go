package harness

func init() {
	scenarios["compliance-policies"] = cpPolicies()
	scenarios["compliance-lockouts"] = cpLockouts()
	scenarios["compliance-profiles"] = cpProfiles()
	scenarios["compliance-active"] = cpActive()
}

const (
	cpRoot     = "/api/v1/compliance"
	cpPolicy   = cpRoot + "/policies"
	cpLockout  = cpRoot + "/login-lockouts"
	cpProfile  = cpRoot + "/profiles"
	cpSaved    = cpProfile + "/{{profile}}"
	cpActivate = cpSaved + "/activate"
)

const (
	cpUnchecked = "Node stores the id of any connection. Go checks that the tenant has it. See docs/security-fixes.md."
	cpAuthor    = "Node stores the author that the body names. Go takes it from the session. See docs/security-fixes.md."
	cpLocks     = "Node shows and lifts the lockouts of every tenant. Go keeps to the users of the caller's tenant, and leaves addresses to the provider. See docs/security-fixes.md."
)

// cpFailed marks the text of an error that Go words itself.
func (s Step) cpFailed() Step {
	return s.tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden)
}

// cpCounted is cpFailed where the text of Node holds an id, which shifts the
// count of the ids after it.
func (s Step) cpCounted() Step {
	return s.cpFailed().cnAlso("database.audit_logs.added.0.id", "Node's error text shows the id of the row it could not store, so the id of the audit row is the second one.")
}

func cpPolicies() []Step {
	put := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PUT", cpPolicy, body, status)
	}
	one := func(name, field string, value any, status int) Step {
		return put(name, "admin", obj{field: value}, status)
	}
	return cnJoin(cnStage("nobody", "elsewhere", "acme", "mia"),
		tnGet("read", "admin", cpPolicy, 200),
		tnGet("read as a visitor", "", cpPolicy, 401),
		tnGet("read without the permission", "nobody", cpPolicy, 403),
		tnGet("read with a grant on another connection", "elsewhere", cpPolicy, 403),
		tnGet("read as an IaaS tenant", "acme", cpPolicy, 200),
		tnGet("read with settings that are wrong", "admin", cpPolicy, 200).tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('compliance.collection', 'default', '{"cacheMinutes": 7, "guestConcurrency": 2}')`)),
		put("change all", "admin", obj{"password_min_length": 12, "password_require_uppercase": true, "password_require_lowercase": true, "password_require_numbers": true, "password_require_special": true,
			"session_timeout_minutes": 600, "session_max_concurrent": 3, "login_max_failed_attempts": 7, "login_lockout_duration_minutes": 20, "login_ip_max_failed_attempts": 9, "login_trusted_proxies": 2,
			"audit_retention_days": 60, "audit_auto_cleanup": true, "require_2fa_for_super_admin": false, "compliance_cache_minutes": 15, "compliance_guest_concurrency": 6}, 200),
		tnGet("read the changes", "admin", cpPolicy, 200),
		put("the page's own form", "admin", obj{"id": "other", "updated_by": "someone", "updated_at": "2020-01-01", "tenant_id": "acme", "password_min_length": 10}, 200),
		one("a negative number", "password_min_length", -1, 200),
		one("a text", "password_min_length", "9", 200),
		one("nothing", "password_min_length", nil, 200),
		one("a fraction", "password_min_length", 8.5, 200),
		one("too large", "session_timeout_minutes", 1e10, 500).cpFailed(),
		one("a switch for a number", "password_min_length", true, 500).cpFailed(),
		one("a number for a switch", "password_require_numbers", 1, 500).cpFailed(),
		put("an empty form", "admin", obj{}, 200),
		put("a list", "admin", list{}, 200).tnBut("database.audit_logs.added.0.details", "Node logs the empty list. Go logs fields, and a list has none."),
		put("no body", "admin", nil, 500).cpFailed(),
		tnRaw("JSON null", "admin", "PUT", cpPolicy, `null`, 500).cpFailed(),
		tnRaw("a JSON text", "admin", "PUT", cpPolicy, `"x"`, 500).cpFailed(),
		tnRaw("broken JSON", "admin", "PUT", cpPolicy, `{"a":`, 500).cpFailed(),
		one("a short retention", "audit_retention_days", 29, 400), one("the shortest retention", "audit_retention_days", 30, 200),
		one("a retention with a fraction", "audit_retention_days", 45.5, 400), one("a retention as text", "audit_retention_days", "90", 400), one("no retention", "audit_retention_days", nil, 400),
		one("a wrong cache time", "compliance_cache_minutes", 10, 400), one("a cache time as text", "compliance_cache_minutes", "5", 400), one("no cache", "compliance_cache_minutes", 0, 200),
		one("no guests at once", "compliance_guest_concurrency", 0, 400), one("too many guests at once", "compliance_guest_concurrency", 11, 400), one("half a guest", "compliance_guest_concurrency", 2.5, 400),
		put("a wrong setting next to a right one", "admin", obj{"password_min_length": 20, "compliance_guest_concurrency": 99}, 400),
		one("require a second factor without having one", "require_2fa_for_super_admin", true, 409),
		one("require a second factor", "require_2fa_for_super_admin", true, 200).tnBefore(tnSQL(`UPDATE users SET totp_enabled = true WHERE email = 'admin@example.test'`)),
		one("require it once more", "require_2fa_for_super_admin", true, 200),
		one("require it no more", "require_2fa_for_super_admin", false, 200),
		put("change as a visitor", "", obj{"password_min_length": 9}, 401),
		put("change without the permission", "nobody", obj{"password_min_length": 9}, 403),
		put("change with a grant on another connection", "elsewhere", obj{"password_min_length": 9}, 403),
		put("change as an IaaS tenant", "acme", obj{"password_min_length": 9, "compliance_cache_minutes": 30}, 200),
		put("change as an MSP tenant", "mia", obj{"password_min_length": 9}, 200),
		tnGet("read when there are none", "admin", cpPolicy, 500).tnBefore(tnSQL(`UPDATE security_policies SET id = 'aside'`)),
		one("change when there are none", "password_min_length", 9, 500),
		tnLost("the database is lost", "admin", cpPolicy).tnBut("body.error", tnHidden),
	)
}

// cpLocked are lockouts of users of the provider, of acme and of nobody.
var cpLocked = tnSQL(`INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at, locked_until) VALUES
	('account', 'nobody@example.test', 5, '2024-01-01', '2024-01-01 10:00', '2099-01-05'), ('account', 'acme@example.test', 6, '2024-01-01', '2024-01-02', '2099-01-04'),
	('account', 'typed-wrong', 5, '2024-01-01', '2024-01-02', '2099-01-03'), ('account', 'over@example.test', 5, '2024-01-01', '2024-01-02', '2024-01-03'), ('account', 'counting@example.test', 1, '2024-01-01', '2024-01-02', NULL),
	('ip', '192.0.2.1', 20, '2024-01-01', '2024-01-02', '2099-01-02'), ('totp', 'acme', 9, '2024-01-01', '2024-01-02', '2099-01-01'),
	('totp', 'nobody', 9, '2024-01-01', '2024-01-02', '2098-12-31'), ('totp', 'gone', 9, '2024-01-01', '2024-01-02', '2098-12-30'), ('account', 'mia@example.test', 5, '2024-01-01', '2024-01-02', '2098-12-29')`)

func cpLockouts() []Step {
	lift := func(name, as, query string, status int) Step {
		return tnSend(name, as, "DELETE", cpLockout+query, nil, status)
	}
	kept := []string{"status", cpLocks, "body", cpLocks, "database", cpLocks}
	return cnJoin(cnStage("elsewhere", "acme", "mia", "nobody"),
		tnGet("none", "admin", cpLockout, 200),
		tnGet("list", "admin", cpLockout, 200).tnBefore(cpLocked),
		tnGet("list as a visitor", "", cpLockout, 401),
		tnGet("list without the permission", "nobody", cpLockout, 403),
		tnGet("list with a grant on another connection", "elsewhere", cpLockout, 403),
		tnGet("list as an IaaS tenant", "acme", cpLockout, 200).tnBut("body.data", cpLocks),
		tnGet("list as an MSP tenant", "mia", cpLockout, 200).tnBut("body.data", cpLocks),
		lift("lift nothing", "admin", "", 400), lift("lift without a key", "admin", "?kind=ip", 400), lift("lift an unknown kind", "admin", "?kind=user&key=x", 400), lift("lift a built-in name", "admin", "?kind=toString&key=x", 400),
		lift("lift one that is not there", "admin", "?kind=account&key=nope", 404),
		lift("lift as a visitor", "", "?kind=ip&key=192.0.2.1", 401), lift("lift without the permission", "nobody", "?kind=ip&key=192.0.2.1", 403),
		lift("lift with a grant on another connection", "elsewhere", "?kind=account&key=typed-wrong", 403),
		lift("lift one of the provider as an IaaS tenant", "acme", "?kind=account&key=nobody%40example.test", 200).tnBut(kept...),
		lift("lift a second factor of the provider as an IaaS tenant", "acme", "?kind=totp&key=nobody", 200).tnBut(kept...),
		lift("lift an address as an IaaS tenant", "acme", "?kind=ip&key=192.0.2.1", 200).tnBut(kept...),
		lift("lift the own as an IaaS tenant", "acme", "?kind=account&key=acme%40example.test", 200),
		lift("lift an own second factor as an IaaS tenant", "acme", "?kind=totp&key=acme", 200),
		lift("lift an account", "admin", "?kind=account&key=counting%40example.test", 200),
		lift("lift one of another tenant as the provider", "admin", "?kind=account&key=mia%40example.test", 200),
		lift("lift the second factor of a deleted user", "admin", "?kind=totp&key=gone", 200),
		tnGet("list what is left", "admin", cpLockout, 200).tnBut("body.data", cpLocks),
		tnLost("the database is lost", "admin", cpLockout).tnBut("body.error", tnHidden),
	)
}

func cpProfiles() []Step {
	add := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", cpProfile, body, status)
	}
	put := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PUT", cpSaved, body, status)
	}
	drop := func(name, as string, status int) Step { return tnSend(name, as, "DELETE", cpSaved, nil, status) }
	by := []string{"body.data.created_by", cpAuthor, "database.compliance_profiles.added.0.created_by", cpAuthor}
	check := obj{"check_id": "cluster_fw_enabled", "enabled": true, "weight": 1.5, "control_ref": "A.1", "category": "cluster"}
	return cnJoin(cnStage("nobody", "elsewhere", "acme", "mia"),
		tnGet("none", "admin", cpProfile, 200),
		add("add", "admin", obj{"name": "Strict", "description": "For production", "connection_id": "{{conn}}"}, 201).tnSave("profile", "data.id").tnBut(by...),
		add("add in someone's name", "admin", obj{"name": "Named", "created_by": "Mallory"}, 201).tnBut(by...),
		add("add with empty fields", "admin", obj{"name": "Empty", "description": "", "connection_id": "", "is_active": true, "framework_id": "x"}, 201).tnBut(by...),
		add("add for an unknown connection", "admin", obj{"name": "Lost", "connection_id": "nope"}, 201).tnBut("status", cpUnchecked, "body", cpUnchecked, "database", cpUnchecked),
		add("add for a connection of the provider as an IaaS tenant", "acme", obj{"name": "Theirs", "connection_id": "{{conn}}"}, 201).tnBut("status", cpUnchecked, "body", cpUnchecked, "database", cpUnchecked),
		add("add without a name", "admin", obj{"description": "x"}, 400), add("add with an empty name", "admin", obj{"name": ""}, 400),
		add("add with a number as name", "admin", obj{"name": 5}, 500).cpCounted(), add("add with a number as description", "admin", obj{"name": "x", "description": 5}, 500).cpCounted(),
		add("add a list", "admin", list{}, 400),
		tnRaw("add with broken JSON", "admin", "POST", cpProfile, `{`, 500).cpFailed(),
		tnRaw("add null", "admin", "POST", cpProfile, `null`, 500).cpFailed(),
		add("add as a visitor", "", obj{"name": "x"}, 401), add("add without the permission", "nobody", obj{"name": "x"}, 403),
		add("add with a grant on another connection", "elsewhere", obj{"name": "x"}, 403),
		add("add as an MSP tenant", "mia", obj{"name": "Mia's"}, 201).tnBut(by...),
		tnGet("read", "admin", cpSaved, 200).tnBefore(tnSQL(`UPDATE compliance_profiles SET created_by = 'someone'`)),
		tnGet("read an unknown one", "admin", cpProfile+"/nope", 404), tnGet("read as a visitor", "", cpSaved, 401), tnGet("read without the permission", "nobody", cpSaved, 403),
		tnGet("read with a grant on another connection", "elsewhere", cpSaved, 403),
		tnGet("read one of another tenant", "mia", cpSaved, 404),
		put("rename", "admin", obj{"name": "Stricter", "description": nil}, 200),
		put("change nothing", "admin", obj{}, 200),
		put("an empty name", "admin", obj{"name": "", "description": ""}, 200),
		put("no name", "admin", obj{"name": nil}, 500).cpFailed(), put("a number as name", "admin", obj{"name": 5}, 500).cpFailed(),
		put("set the checks", "admin", obj{"checks": list{check}}, 200),
		put("set other checks", "admin", obj{"name": "Strict", "checks": list{obj{"check_id": "node_firewalls", "enabled": 0, "weight": 1, "control_ref": "", "profile_id": "x"}}}, 200),
		put("a check without an id", "admin", obj{"checks": list{obj{"enabled": true, "weight": 1}}}, 500).cpCounted(),
		put("a check without a weight", "admin", obj{"checks": list{obj{"check_id": "x", "enabled": true}}}, 200),
		put("a check with a text as weight", "admin", obj{"checks": list{obj{"check_id": "x", "enabled": true, "weight": "1"}}}, 500).cpCounted(),
		put("a check that is null", "admin", obj{"checks": list{nil}}, 500).cpFailed(),
		put("remove the checks", "admin", obj{"checks": list{}}, 200),
		put("checks that are no list", "admin", obj{"checks": "x"}, 200),
		tnRaw("change with broken JSON", "admin", "PUT", cpSaved, `{`, 500).cpFailed(),
		tnSend("change an unknown one", "admin", "PUT", cpProfile+"/nope", obj{"name": "x"}, 404),
		put("change as a visitor", "", obj{"name": "x"}, 401), put("change without the permission", "nobody", obj{"name": "x"}, 403),
		put("change with a grant on another connection", "elsewhere", obj{"name": "x"}, 403),
		put("change one of another tenant", "mia", obj{"name": "x"}, 404),
		drop("delete as a visitor", "", 401), drop("delete without the permission", "nobody", 403), drop("delete one of another tenant", "mia", 404),
		drop("delete", "admin", 200), drop("delete again", "admin", 404),
		tnLost("the database is lost", "admin", cpProfile).tnBut("body.error", tnHidden),
	)
}

var cpProfileRows = tnSQL(`INSERT INTO compliance_profiles (id, tenant_id, name, is_active, connection_id, created_at, updated_at) VALUES
	('p-all', 'default', 'All', true, NULL, '2024-01-01', '2024-01-01'), ('p-lab', 'default', 'Lab', false, '{{conn}}', '2024-01-02', '2024-01-02'),
	('p-other', 'default', 'Other', true, 'c-gone', '2024-01-03', '2024-01-03'), ('p-mia', 'mia', 'Mia', true, NULL, '2024-01-04', '2024-01-04')`)

func cpActive() []Step {
	use := func(name, as, profile string, body any, status int) Step {
		return tnSend(name, as, "POST", cpProfile+"/"+profile+"/activate", body, status)
	}
	foreign := []string{"status", cpUnchecked, "body", cpUnchecked, "database", cpUnchecked}
	return cnJoin(cnStage("nobody", "elsewhere", "acme", "mia"),
		tnGet("list", "admin", cpProfile, 200).tnBefore(cpProfileRows),
		tnGet("list of a connection", "admin", cpProfile+"?connectionId={{conn}}", 200), tnGet("list of no connection", "admin", cpProfile+"?connectionId=", 200),
		tnGet("list of an unknown connection", "admin", cpProfile+"?connectionId=nope", 200),
		tnGet("list as a visitor", "", cpProfile, 401), tnGet("list without the permission", "nobody", cpProfile, 403),
		tnGet("list with a grant on another connection", "elsewhere", cpProfile, 403),
		tnGet("list as an IaaS tenant", "acme", cpProfile, 200), tnGet("list as an MSP tenant", "mia", cpProfile, 200),
		use("use one on a connection", "admin", "p-lab", obj{"connection_id": "{{conn}}"}, 200),
		use("use one everywhere", "admin", "p-all", obj{}, 200),
		use("use one without a body", "admin", "p-lab", nil, 200),
		tnRaw("use one with broken JSON", "admin", "POST", cpProfile+"/p-other/activate", `{`, 200),
		use("use one on an unknown connection", "admin", "p-lab", obj{"connection_id": "nope"}, 200).tnBut(foreign...),
		use("use one on a connection that is a number", "admin", "p-lab", obj{"connection_id": 5}, 500).cpFailed(),
		tnRaw("use one with null", "admin", "POST", cpProfile+"/p-lab/activate", `null`, 500).cpFailed(),
		use("use an unknown one", "admin", "nope", obj{}, 404), use("use one of another tenant", "admin", "p-mia", obj{}, 404),
		use("use none on a connection", "admin", "none", obj{"connection_id": "{{conn}}"}, 200).tnBefore(tnSQL(`UPDATE compliance_profiles SET is_active = true WHERE tenant_id = 'default'`)), use("use none on an unknown connection", "admin", "none", obj{"connection_id": "nope"}, 200).tnBut(foreign...),
		use("use one again", "admin", "p-other", obj{}, 200),
		use("use none", "admin", "none", obj{}, 200),
		use("use one as a visitor", "", "p-lab", obj{}, 401), use("use one without the permission", "nobody", "p-lab", obj{}, 403),
		use("use one with a grant on another connection", "elsewhere", "p-lab", obj{}, 403),
		use("use none with a grant on another connection", "elsewhere", "none", obj{}, 403),
		use("use none as an MSP tenant", "mia", "none", obj{}, 200),
		use("use none on a connection of the provider", "mia", "none", obj{"connection_id": "{{conn}}"}, 200).tnBut(foreign...),
	)
}
