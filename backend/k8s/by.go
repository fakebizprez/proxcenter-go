package k8s

import (
	"cmp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// By is the name of the caller that is kept with a setting of a cluster.
func By(c *api.Call) string {
	if c.Caller.Email == "" && c.Caller.TokenID != "" {
		return "API token " + c.Caller.TokenID
	}
	return cmp.Or(c.Caller.Email, "unknown")
}
