package apitoken

// DNS zones and their records, see docs/tenant-dns.md.
var dnsScopes = []scope{
	{"dns:read", "", reads, "dns.view"},
	{"dns:write", "", changes, "dns.view dns.manage"},
}

func init() {
	const (
		zones = "/api/v1/vdcs/{id}/dns/zones"
		one   = zones + "/{zoneId}"
		set   = one + "/records/{type}/{name}"
		of    = "/api/v1/vdcs/{id}/dns/reverse/{address}"
	)
	// Whoever changes a set has to read it first.
	readers, writers := []string{"dns:read", "dns:write"}, []string{"dns:write"}
	add(
		entry{id: "dns-zones", method: "GET", pattern: zones, scopes: readers, perimeter: byHandler},
		entry{id: "dns-zone-create", method: "POST", pattern: zones, scopes: writers, perimeter: byHandler},
		entry{id: "dns-zone", method: "GET", pattern: one, scopes: readers, perimeter: byHandler},
		entry{id: "dns-zone-delete", method: "DELETE", pattern: one, scopes: writers, perimeter: byHandler},
		entry{id: "dns-zone-prove", method: "POST", pattern: one + "/prove", scopes: writers, perimeter: byHandler},
		entry{id: "dns-zone-look", method: "POST", pattern: one + "/look", scopes: writers, perimeter: byHandler},
		entry{id: "dns-zone-file", method: "GET", pattern: one + "/file", scopes: readers, perimeter: byHandler},
		entry{id: "dns-records", method: "GET", pattern: one + "/records", scopes: readers, perimeter: byHandler},
		entry{id: "dns-record", method: "GET", pattern: set, scopes: readers, perimeter: byHandler},
		entry{id: "dns-record-set", method: "PUT", pattern: set, scopes: writers, perimeter: byHandler},
		entry{id: "dns-record-delete", method: "DELETE", pattern: set, scopes: writers, perimeter: byHandler},
		entry{id: "dns-reverse", method: "GET", pattern: of, scopes: readers, perimeter: byHandler},
		entry{id: "dns-reverse-set", method: "PUT", pattern: of, scopes: writers, perimeter: byHandler},
		entry{id: "dns-reverse-delete", method: "DELETE", pattern: of, scopes: writers, perimeter: byHandler},
	)
}
