package apitoken

// The walls of a guest, see docs/guest-walls.md. The scopes that read a guest
// show them too.
var wallScopes = []scope{
	{"walls:write", "", changes, "vm.view vm.walls"},
}
