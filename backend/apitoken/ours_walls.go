package apitoken

// The walls of a guest, see docs/guest-walls.md. The scopes that read a guest
// show them too.
var wallScopes = []scope{
	{"walls:write", "", changes, "vm.view vm.walls"},
}

func init() {
	const path = "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/walls"
	add(entry{id: "vm-walls-get", method: "GET", pattern: path, scopes: append([]string{"walls:write"}, vmReaders...), connection: "id", guest: &movedGuest},
		entry{id: "vm-walls-update", method: "PUT", pattern: path, scopes: []string{"walls:write"}, connection: "id", guest: &movedGuest})
}
