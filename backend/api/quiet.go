package api

import (
	"errors"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Quiet keeps the words of a cluster from a tenant. An error of Proxmox can name a node, and
// one of the connection has its address. They go into the log of the server, and the tenant
// reads that the cluster does not answer. The provider reads them as they are.
func (c *Call) Quiet(err error) error {
	var said *proxmox.StatusError
	var lost *proxmox.ConnError
	var ours *Refusal
	if c.Caller.Tenant == authz.DefaultTenant || errors.As(err, &ours) || !errors.As(err, &said) && !errors.As(err, &lost) {
		return err
	}
	c.Log.Error("a cluster failed a request", "method", c.R.Method, "path", c.R.URL.Path, "error", err)
	return &Refusal{http.StatusServiceUnavailable, map[string]any{"error": "The cluster does not answer at the moment, so nothing was changed. Try again later.", "code": "CLUSTER_AWAY"}}
}
