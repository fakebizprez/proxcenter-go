package apitoken

// What virtual datacenters cost, see docs/tenant-costs.md. Setting a budget is
// not for tokens.
var costScopes = []scope{
	{"costs:read", "", reads, "costs.view"},
}
