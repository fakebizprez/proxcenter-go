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
	)
	// Whoever changes a set has to read it first.
	readers, writers := []string{"dns:read", "dns:write"}, []string{"dns:write"}
	add(
		entry{id: "dns-zones", method: "GET", pattern: zones, scopes: readers, perimeter: byHandler},
		entry{id: "dns-zone-create", method: "POST", pattern: zones, scopes: writers, perimeter: byHandler},
		entry{id: "dns-zone", method: "GET", pattern: one, scopes: readers, perimeter: byHandler},
		entry{id: "dns-zone-prove", method: "POST", pattern: one + "/prove", scopes: writers, perimeter: byHandler},
		entry{id: "dns-zone-look", method: "POST", pattern: one + "/look", scopes: writers, perimeter: byHandler},
	)
}
