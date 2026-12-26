package apitoken

// PostgreSQL databases, see docs/databases.md. The scope that writes also shows
// their passwords.
var databaseScopes = []scope{
	{"databases:read", "", reads, "database.view"},
	{"databases:write", "", changes, "database.view database.manage"},
}

func init() {
	const all, one = "/api/v1/vdcs/{id}/databases", "/api/v1/vdcs/{id}/databases/{database}"
	may := func(id, method, pattern string, scopes ...string) entry {
		return entry{id: id, method: method, pattern: pattern, scopes: scopes, perimeter: byHandler}
	}
	add(
		may("vdc-databases", "GET", all, "databases:read", "databases:write"),
		may("vdc-database-create", "POST", all, "databases:write"),
		may("vdc-database-get", "GET", one, "databases:read", "databases:write"),
		may("vdc-database-update", "PATCH", one, "databases:write"),
		may("vdc-database-delete", "DELETE", one, "databases:write"),
		may("vdc-database-continue", "POST", one+"/continue", "databases:write"),
		may("vdc-database-backups", "GET", one+"/backups", "databases:read", "databases:write"),
		may("vdc-database-backup-create", "POST", one+"/backups", "databases:write"),
		may("vdc-database-backups-delete", "DELETE", one+"/backups", "databases:write"),
		may("vdc-database-password-show", "POST", one+"/password/show", "databases:write"),
		may("vdc-database-password-reset", "POST", one+"/password/reset", "databases:write"),
	)
}
