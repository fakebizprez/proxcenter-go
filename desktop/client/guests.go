package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

// Power actions of a guest.
const (
	Start    = "start"
	Shutdown = "shutdown"
	Reboot   = "reboot"
	Stop     = "stop" // at once, like pulling the plug
	Reset    = "reset"
)

func guestPath(cluster string, g Guest) string {
	return "/api/v1/connections/" + url.PathEscape(cluster) + "/guests/" + url.PathEscape(g.Kind) + "/" + url.PathEscape(g.Node) + "/" + strconv.Itoa(g.VMID)
}

// Power asks a cluster to start or stop a guest. It returns when Proxmox has
// taken the task, not when that is done.
func (c *Client) Power(ctx context.Context, cluster string, g Guest, action string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, guestPath(cluster, g)+"/"+action, nil)
	return err
}

// Look asks the server to look at the clusters now, so that the live streams
// show a change soon.
func (c *Client) Look(ctx context.Context) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/inventory/poll", nil)
	return err
}
