package client

import (
	"context"
	"net/http"
)

// Power actions of a guest.
const (
	Start    = "start"
	Shutdown = "shutdown"
	Reboot   = "reboot"
	Stop     = "stop" // at once, like pulling the plug
	Reset    = "reset"
)

// Power asks a cluster to start or stop a guest. It returns when Proxmox has
// taken the task, not when that is done.
func (c *Client) Power(ctx context.Context, r Ref, action string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, r.path()+"/"+action, nil)
	return err
}

// Look asks the server to look at the clusters now, so that the live streams
// show a change soon.
func (c *Client) Look(ctx context.Context) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/inventory/poll", nil)
	return err
}
