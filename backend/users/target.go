// Package users has the routes that manage accounts: the users themselves,
// their sessions and their second factor.
package users

import (
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
)

var errNoUser = api.Refuse(http.StatusNotFound, "User not found")

// superAdmin refuses everyone but a super admin.
func superAdmin(c *api.Call) error {
	super, err := rbac.Super(c)
	if err != nil {
		return err
	}
	if !super {
		return api.Refuse(http.StatusForbidden, "Forbidden")
	}
	return nil
}
