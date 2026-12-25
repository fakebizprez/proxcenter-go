package apitoken

// PostgreSQL databases, see docs/databases.md. The scope that writes also shows
// their passwords.
var databaseScopes = []scope{
	{"databases:read", "", reads, "database.view"},
	{"databases:write", "", changes, "database.view database.manage"},
}
