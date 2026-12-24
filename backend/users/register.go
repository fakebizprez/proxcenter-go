package users

import (
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// Register adds the routes.
func Register(k *api.Kit) {
	ofUser := &audit.Route{Category: "users", ResourceType: "user", ResourceParam: "id"}

	k.Path("/api/v1/users", map[string]api.Route{
		"GET":  {Do: list, Token: "users-list"},
		"POST": {Do: create, Token: "user-create", Audit: &audit.Route{Category: "users", ResourceType: "user"}},
	})
	k.Path("/api/v1/users/{id}", map[string]api.Route{
		"GET":    {Do: read, Token: "user-get"},
		"PATCH":  {Do: change, Token: "user-update", Audit: ofUser},
		"DELETE": {Do: remove, Token: "user-delete", Audit: ofUser},
	})
	k.Path("/api/v1/users/{id}/api-tokens", map[string]api.Route{"GET": {Do: tokens}})

	k.Path("/api/v1/admin/sessions", map[string]api.Route{
		"GET":    {Do: listSessions},
		"DELETE": {Do: revokeEverySession, Audit: &audit.Route{Category: "admin", ResourceType: "session"}},
	})
	k.Path("/api/v1/admin/sessions/{sid}", map[string]api.Route{
		"DELETE": {Do: revokeSession, Audit: &audit.Route{Category: "admin", ResourceType: "session", ResourceParam: "sid"}},
	})
	k.Path("/api/v1/admin/users/{id}/sessions", map[string]api.Route{"DELETE": {Do: revokeUserSessions, Audit: ofUser}})
	k.Path("/api/v1/admin/users/{id}/2fa/require", map[string]api.Route{"POST": {Do: requireTOTP(true), Audit: ofUser}})
	k.Path("/api/v1/admin/users/{id}/2fa/clear-requirement", map[string]api.Route{"POST": {Do: requireTOTP(false), Audit: ofUser}})
	k.Path("/api/v1/admin/users/{id}/2fa/disable", map[string]api.Route{"POST": {Do: disableTOTP, Audit: ofUser}})
}
