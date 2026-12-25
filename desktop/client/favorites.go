package client

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
)

// Favorite is a guest that the user has marked.
type Favorite struct {
	Key     string `json:"vm_key"`
	Cluster string `json:"connection_id"`
	Kind    string `json:"vm_type"`
	VMID    string `json:"vmid"`
}

// Is reports whether it marks a guest. The node does not count, because a guest
// may have moved since.
func (f Favorite) Is(r Ref) bool {
	return f.Cluster == r.Cluster && f.Kind == r.Kind && f.VMID == strconv.Itoa(r.VMID)
}

const favorites = "/api/v1/favorites"

// Favorites lists the guests the user has marked.
func (c *Client) Favorites(ctx context.Context) ([]Favorite, error) {
	return read[[]Favorite](ctx, c, favorites)
}

// Mark makes a guest a favorite of the user, under a name.
func (c *Client) Mark(ctx context.Context, r Ref, name string) error {
	return c.tell(ctx, http.MethodPost, favorites, map[string]string{"connectionId": r.Cluster, "node": r.Node, "vmType": r.Kind, "vmid": fmt.Sprint(r.VMID), "vmName": name})
}

// Unmark takes marks away.
func (c *Client) Unmark(ctx context.Context, all []Favorite) error {
	for _, f := range all {
		if err := c.tell(ctx, http.MethodDelete, asking(favorites, "vmKey", f.Key), nil); err != nil {
			return err
		}
	}
	return nil
}
