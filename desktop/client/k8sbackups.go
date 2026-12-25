package client

import (
	"context"
	"net/http"
)

// VeleroBackup is a copy of what is in some namespaces.
type VeleroBackup struct {
	Name       string   `json:"name"`
	Phase      string   `json:"phase"`
	Namespaces []string `json:"namespaces"` // none is all
	Started    Moment   `json:"startedAt"`
	Expires    Moment   `json:"expiresAt"`
	Errors     int      `json:"errors"`
	Warnings   int      `json:"warnings"`
	Done       int      `json:"itemsDone"`
	Total      int      `json:"itemsTotal"`
	Schedule   string   `json:"schedule"`
}

// VeleroSchedule makes backups again and again.
type VeleroSchedule struct {
	Name       string   `json:"name"`
	Cron       string   `json:"cron"`
	Namespaces []string `json:"namespaces"`
	Hours      int      `json:"ttlHours"` // it keeps a backup so long
	Paused     bool     `json:"paused"`
	Last       Moment   `json:"lastBackup"`
}

// VeleroRestore brings a backup back.
type VeleroRestore struct {
	Name       string            `json:"name"`
	Backup     string            `json:"backup"`
	Phase      string            `json:"phase"`
	Namespaces []string          `json:"namespaces"`
	Mapping    map[string]string `json:"mapping"`
	Started    Moment            `json:"startedAt"`
	Errors     int               `json:"errors"`
	Warnings   int               `json:"warnings"`
}

// Velero is the program that backs up the applications of a cluster.
type Velero struct {
	Present  string `json:"present"` // absent, proxcenter or foreign
	Ready    bool   `json:"ready"`
	Version  string `json:"version"`
	Location *struct {
		Phase   string `json:"phase"`
		Message string `json:"message"`
	} `json:"location"`
	Backups    []VeleroBackup   `json:"backups"`
	Schedules  []VeleroSchedule `json:"schedules"`
	Restores   []VeleroRestore  `json:"restores"`
	Namespaces []string         `json:"namespaces"`
	CanManage  bool             `json:"canManage"`
	CanRestore bool             `json:"canRestore"`
	CanDelete  bool             `json:"canDelete"`
}

// Velero reads the backups of applications.
func (c *Client) Velero(ctx context.Context, cluster string) (Velero, error) {
	return kubeGet[Velero](ctx, c, under(cluster, "/velero"))
}

// BackUpKube starts a backup of some namespaces, which is kept for some days.
func (c *Client) BackUpKube(ctx context.Context, cluster string, namespaces []string, days int) error {
	return kubeDo(ctx, c, http.MethodPost, under(cluster, "/velero/backups"), map[string]any{"namespaces": namespaces, "retentionDays": days})
}

// DeleteKubeBackup deletes a backup with what it holds.
func (c *Client) DeleteKubeBackup(ctx context.Context, cluster, name string) error {
	return kubeDo(ctx, c, http.MethodDelete, asking(under(cluster, "/velero/backups"), "name", name), nil)
}

// RestoreKubeBackup brings namespaces of a backup back. names gives them others. What
// is there already stays as it is.
func (c *Client) RestoreKubeBackup(ctx context.Context, cluster, backup string, namespaces []string, names map[string]string) error {
	return kubeDo(ctx, c, http.MethodPost, under(cluster, "/velero/restores"), map[string]any{"backup": backup, "confirm": backup, "namespaces": namespaces, "mapping": names})
}

// SaveKubeSchedule makes a schedule, or changes the one with its name.
func (c *Client) SaveKubeSchedule(ctx context.Context, cluster string, isNew bool, v VeleroSchedule, days int) error {
	return kubeDo(ctx, c, http.MethodPut, under(cluster, "/velero/schedules"), map[string]any{"name": v.Name, "cron": v.Cron, "namespaces": v.Namespaces, "retentionDays": days, "paused": v.Paused, "create": isNew})
}

// DeleteKubeSchedule deletes a schedule. Its backups stay.
func (c *Client) DeleteKubeSchedule(ctx context.Context, cluster, name string) error {
	return kubeDo(ctx, c, http.MethodDelete, asking(under(cluster, "/velero/schedules"), "name", name), nil)
}

// EtcdSnapshot is a copy of the database of a cluster.
type EtcdSnapshot struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Node     string  `json:"node"`
	Location string  `json:"location"` // s3 or local
	Size     float64 `json:"size"`
	Created  Moment  `json:"createdAt"`
	Ready    bool    `json:"ready"`
	Error    string  `json:"error"`
}

// Etcd is what is known about the copies of the database of a cluster.
type Etcd struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason"` // imported or distro, when it is not
	Settings  *struct {
		Cron   string                     `json:"scheduleCron"`
		Kept   int                        `json:"retention"`
		KeptS3 int                        `json:"s3Retention"`
		Target *struct{ ID, Name string } `json:"target"`
	} `json:"settings"`
	Snapshots []EtcdSnapshot `json:"snapshots"`
	Failed    string         `json:"snapshotsError"`
	InBucket  []EtcdSnapshot `json:"s3Snapshots"` // when the cluster does not answer
	First     string         `json:"firstServer"` // "" when ProxCenter did not build the cluster
	Busy      bool           `json:"busy"`
	Rebuild   struct {
		Machines []string `json:"nodes"`
	} `json:"rebuild"`
}

// Etcd reads the copies of the database.
func (c *Client) Etcd(ctx context.Context, cluster string) (Etcd, error) {
	a, err := kubeGet[Etcd](ctx, c, under(cluster, "/etcd"))
	if a.Failed != "" {
		a.Failed = said(a.Failed)
	}
	return a, err
}
