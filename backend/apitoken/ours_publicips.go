package apitoken

// Public addresses, see docs/public-addresses.md. To put one on a guest or to
// take it off, a token needs vms:write too.
var publicIPScopes = []scope{
	{"publicips:read", "", reads, "publicip.view"},
	{"publicips:write", "", changes, "publicip.view publicip.manage"},
}
