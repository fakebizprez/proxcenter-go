package apitoken

// DNS zones and their records, see docs/tenant-dns.md.
var dnsScopes = []scope{
	{"dns:read", "", reads, "dns.view"},
	{"dns:write", "", changes, "dns.view dns.manage"},
}
