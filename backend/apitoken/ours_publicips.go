package apitoken

// Public addresses, see docs/public-addresses.md. To put one on a guest or to
// take it off, a token needs vms:write too.
var publicIPScopes = []scope{
	{"publicips:read", "", reads, "publicip.view"},
	{"publicips:write", "", changes, "publicip.view publicip.manage"},
}

func init() {
	const (
		all = "/api/v1/vdcs/{id}/public-ips"
		one = all + "/{ipId}"
	)
	// Whoever changes an address has to read it first.
	readers, writers, onGuest := []string{"publicips:read", "publicips:write"}, []string{"publicips:write"}, []string{"vm.config.nic"}
	add(
		entry{id: "vdc-public-ips", method: "GET", pattern: all, scopes: readers, perimeter: byHandler},
		entry{id: "vdc-public-ip-take", method: "POST", pattern: all, scopes: writers, perimeter: byHandler},
		entry{id: "vdc-public-ip-get", method: "GET", pattern: one, scopes: readers, perimeter: byHandler},
		entry{id: "vdc-public-ip-update", method: "PUT", pattern: one, scopes: writers, perimeter: byHandler},
		entry{id: "vdc-public-ip-release", method: "DELETE", pattern: one, scopes: writers, perimeter: byHandler},
		entry{id: "vdc-public-ip-plan", method: "GET", pattern: one + "/plan", scopes: writers, perimeter: byHandler, otherPermissions: onGuest},
		entry{id: "vdc-public-ip-attach", method: "POST", pattern: one + "/attach", scopes: writers, perimeter: byHandler, otherPermissions: onGuest},
		entry{id: "vdc-public-ip-detach", method: "POST", pattern: one + "/detach", scopes: writers, perimeter: byHandler, otherPermissions: onGuest},
	)
}
