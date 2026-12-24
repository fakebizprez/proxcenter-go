package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// Backup is one backup of a guest, on a Backup Server or on a storage.
type Backup struct {
	ID        string  `json:"id"`
	Server    string  `json:"pbsName"`
	Datastore string  `json:"datastore"`
	Namespace string  `json:"namespace"`
	Node      string  `json:"node"`
	Storage   string  `json:"storage"`
	Time      float64 `json:"backupTime"` // seconds since 1970
	Size      float64 `json:"size"`
	Verified  bool    `json:"verified"`
	Protected bool    `json:"protected"`
	Comment   string  `json:"comment"`
}

// Place says where a backup is.
func (b Backup) Place() string {
	if b.Storage != "" {
		return b.Storage + " on " + b.Node
	}
	place := b.Server + ", " + b.Datastore
	if b.Namespace != "" {
		place += "/" + b.Namespace
	}
	return place
}

// Backups lists the backups of a guest, newest first, and what could not be read.
func (c *Client) Backups(ctx context.Context, r Ref) (all []Backup, warnings []string, err error) {
	kind := "vm"
	if r.Kind == "lxc" {
		kind = "ct"
	}
	q := url.Values{"connectionId": {r.Cluster}, "type": {kind}, "node": {r.Node}, "scanVzdump": {"1"}}
	a, err := read[struct {
		Backups  []Backup `json:"backups"`
		Warnings []string `json:"warnings"`
	}](ctx, c, fmt.Sprintf("/api/v1/guests/%d/backups?%s", r.VMID, q.Encode()))
	return a.Backups, a.Warnings, err
}

// BackUp starts a backup of a guest to a storage. It keeps running.
func (c *Client) BackUp(ctx context.Context, r Ref, storage string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, fmt.Sprintf("/api/v1/connections/%s/nodes/%s/vzdump", url.PathEscape(r.Cluster), url.PathEscape(r.Node)),
		map[string]any{"vmid": r.VMID, "storage": storage})
	return err
}

// TakesBackups reports whether a guest can be backed up to a storage.
func (v Storage) TakesBackups(r Ref) bool {
	holds, near := false, v.Shared || v.Node == r.Node
	for _, what := range v.Content {
		holds = holds || what == "backup"
	}
	for _, node := range v.Nodes {
		near = near || node == r.Node
	}
	return v.Cluster == r.Cluster && holds && near
}
