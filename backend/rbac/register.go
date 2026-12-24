package rbac

import (
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// Register adds the routes.
func Register(k *api.Kit) {
	of := func(kind, param string) *audit.Route {
		return &audit.Route{Category: "security", ResourceType: kind, ResourceParam: param}
	}
	const base = "/api/v1/rbac"
	k.Path(base+"/permissions", map[string]api.Route{"GET": {Do: listPermissions, Token: "rbac-permissions-list"}})
	k.Path(base+"/effective", map[string]api.Route{"GET": {Do: effective}})
	k.Path(base+"/roles", map[string]api.Route{
		"GET":  {Do: listRoles, Token: "rbac-roles-list"},
		"POST": {Do: addRole, Audit: of("role", "")},
	})
	k.Path(base+"/roles/{id}", map[string]api.Route{
		"GET":    {Do: readRole, Token: "rbac-role-get"},
		"PATCH":  {Do: changeRole, Audit: of("role", "id")},
		"DELETE": {Do: removeRole, Audit: of("role", "id")},
	})
	k.Path(base+"/assignments", map[string]api.Route{
		"GET":  {Do: listAssignments, Token: "rbac-assignments-list"},
		"POST": {Do: assign, Token: "rbac-assignment-create", Audit: of("assignment", "")},
	})
	k.Path(base+"/assignments/{id}", map[string]api.Route{
		"GET":    {Do: readAssignment, Token: "rbac-assignment-get"},
		"PATCH":  {Do: changeAssignment, Token: "rbac-assignment-update", Audit: of("assignment", "id")},
		"DELETE": {Do: revokeAssignment, Token: "rbac-assignment-delete", Audit: of("assignment", "id")},
	})
	k.Path(base+"/service-desk-assignments", map[string]api.Route{
		"GET":  {Do: listDesk},
		"POST": {Do: addDesk, Audit: of("rbac_service_desk_assignment", "")},
	})
	k.Path(base+"/service-desk-assignments/{id}", map[string]api.Route{
		"PATCH":  {Do: changeDesk, Audit: of("rbac_service_desk_assignment", "id")},
		"DELETE": {Do: removeDesk, Audit: of("rbac_service_desk_assignment", "id")},
	})
}
