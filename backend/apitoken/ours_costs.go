package apitoken

// What virtual datacenters cost, see docs/tenant-costs.md. Setting a budget is
// not for tokens.
var costScopes = []scope{
	{"costs:read", "", reads, "costs.view"},
}

func init() {
	add(
		entry{id: "vdc-costs", method: "GET", pattern: "/api/v1/vdcs/{id}/costs", scopes: []string{"costs:read"}, perimeter: byHandler},
		entry{id: "vdc-costs-export", method: "GET", pattern: "/api/v1/vdcs/{id}/costs/export", scopes: []string{"costs:read"}, perimeter: byHandler},
	)
}
