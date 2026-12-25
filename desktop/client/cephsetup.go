package client

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// CephService is a monitor, a manager or a metadata server. Kind is "mon",
// "mgr" or "mds".
type CephService struct {
	Kind    string `json:"-"`
	Name    string `json:"name"`
	Node    string `json:"host"`
	State   string `json:"state"`
	Version string `json:"version"`
	Quorum  bool   `json:"inQuorum"`
	Leads   bool   `json:"leader"`
}

// ID is what Ceph calls it, such as "mon.pve1".
func (s CephService) ID() string { return s.Kind + "." + s.Name }

// Services lists the monitors, managers and metadata servers, with a state in
// words.
func (c *Ceph) Services() (out []CephService) {
	add := func(kind, state string, all ...CephService) {
		for _, s := range all {
			s.Kind, s.State = kind, cmp.Or(state, s.State, "unknown")
			out = append(out, s)
		}
	}
	for _, m := range c.Monitors.List {
		switch {
		case m.Leads:
			m.State = "leads"
		case m.Quorum:
			m.State = "runs"
		case m.State != "stopped":
			m.State = "out of quorum"
		}
		add("mon", "", m)
	}
	if c.Managers.Active != nil {
		add("mgr", "active", *c.Managers.Active)
	}
	add("mgr", "waits", c.Managers.Standbys...)
	add("mgr", "stopped", c.Managers.Stopped...)
	for _, m := range c.FileServers.List {
		m.State = map[string]string{"up:active": "active", "up:standby": "waits", "active": "active", "standby": "waits"}[m.State]
		add("mds", "", m)
	}
	return out
}

// CephNode is a node seen as a place for Ceph. Ceph is "absent" without the
// packages, "installed" with them, "initialized" when it takes part, or
// "unknown". SSH is "ok" when the packages and disks can be handled from here,
// "missing-rule", "ssh-disabled" or "unreachable".
type CephNode struct {
	Name       string `json:"node"`
	Online     bool   `json:"online"`
	Address    string `json:"address"`
	Ceph       string `json:"ceph"`
	Version    string `json:"pveVersion"`
	Repository string `json:"repository"`
	SSH        string `json:"ssh"`
	Networks   []struct {
		Network string `json:"network"`
		Card    string `json:"iface"`
	} `json:"networks"`
}

// CephPlaces are the nodes of a cluster and the releases they offer.
type CephPlaces struct {
	Nodes    []CephNode `json:"nodes"`
	Releases []string   `json:"releases"`
}

// CephPlaces looks what each node lacks for Ceph.
func (c *Client) CephPlaces(ctx context.Context, cluster string) (CephPlaces, error) {
	return read[CephPlaces](ctx, c, onCeph(cluster)+"/preflight")
}

// InstallCeph starts to install the packages on a node. The repository is
// "enterprise", "no-subscription" or "manual".
func (c *Client) InstallCeph(ctx context.Context, cluster, node, release, repository string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, onNode(cluster, node)+"/ceph/install", map[string]string{"version": release, "repository": repository})
	return err
}

// CephInstallation tells how the installation on a node goes: "RUNNING",
// "COMPLETED", "FAILED" or "UNKNOWN", with the end of its output.
func (c *Client) CephInstallation(ctx context.Context, cluster, node string) (state, log string, err error) {
	v, err := read[struct {
		Status string `json:"status"`
		Logs   string `json:"logs"`
	}](ctx, c, onNode(cluster, node)+"/ceph/install")
	return v.Status, v.Logs, err
}

// follow is what the server answers to a change of Ceph. Task is "" when the
// change goes on but its task was not seen.
type follow struct {
	Task string `json:"upid"`
	Node string `json:"node"`
}

func (c *Client) cephTask(ctx context.Context, method, path string, body any) (task, node string, err error) {
	v, err := Send[data[follow]](ctx, c, method, path, body)
	return v.Data.Task, v.Data.Node, detailed(err)
}

// detailed adds what a refusal lists to its text.
func detailed(err error) error {
	var refused *Error
	if !errors.As(err, &refused) {
		return err
	}
	var more struct {
		Output   string   `json:"output"`
		Disks    []string `json:"disks"`
		Storages []string `json:"storages"`
	}
	_ = json.Unmarshal(refused.Body, &more)
	what := more.Disks
	if refused.Code == "POOL_GUESTS_UNKNOWN" {
		what = more.Storages
	}
	if len(what) > 5 {
		what = append(what[:5:5], "and "+strconv.Itoa(len(what)-5)+" more")
	}
	if text := strings.TrimSpace(more.Output + strings.Join(what, ", ")); text != "" {
		changed := *refused
		changed.Message += ": " + text
		return &changed
	}
	return err
}

// StartCeph writes the configuration of Ceph on a cluster that has none, and
// makes the first monitor on the node.
func (c *Client) StartCeph(ctx context.Context, cluster, node, network, second string, copies, least int) (task string, err error) {
	task, _, err = c.cephTask(ctx, http.MethodPost, onCeph(cluster)+"/init", map[string]any{"node": node, "network": network, "clusterNetwork": second, "size": copies, "minSize": least, "allowSingleCopy": least == 1})
	return task, err
}

// Opinion is what Ceph says about an action. Safe is nil when it could not be
// asked.
type Opinion struct {
	Safe *bool  `json:"safe"`
	Text string `json:"text"`
}

// Fine reports whether Ceph agrees.
func (o Opinion) Fine() bool { return o.Safe != nil && *o.Safe }

// AskCeph asks what Ceph thinks of a "stop" or a "destroy" of a service.
func (c *Client) AskCeph(ctx context.Context, cluster, node, service, action string) (Opinion, error) {
	return read[Opinion](ctx, c, onNode(cluster, node)+"/ceph/safety?"+url.Values{"service": {service}, "action": {action}}.Encode())
}

// AddCephService makes a service on a node. A monitor may be given an address,
// and a metadata server a name.
func (c *Client) AddCephService(ctx context.Context, cluster, node, kind, detail string) (task string, err error) {
	path, body := onNode(cluster, node)+"/ceph/create", map[string]string{"kind": kind}
	switch {
	case kind == "mds":
		path, body = onNode(cluster, node)+"/ceph/mds", map[string]string{"name": detail}
	case kind == "mon" && detail != "":
		body["mon-address"] = detail
	}
	task, _, err = c.cephTask(ctx, http.MethodPost, path, body)
	return task, err
}

// RunCephService starts, stops or restarts a service. Without force the server
// refuses to stop an OSD when Ceph does not agree.
func (c *Client) RunCephService(ctx context.Context, cluster, node, service, action string, force bool) error {
	_, _, err := c.cephTask(ctx, http.MethodPost, onNode(cluster, node)+"/ceph/service", map[string]any{"action": action, "service": service, "force": force})
	return err
}

// RemoveCephService destroys a monitor, manager or metadata server.
func (c *Client) RemoveCephService(ctx context.Context, cluster string, s CephService, force bool) (task string, err error) {
	task, _, err = c.cephTask(ctx, http.MethodDelete, onNode(cluster, s.Node)+"/ceph/service/"+url.PathEscape(s.ID())+ifSet("force", force), nil)
	return task, err
}

func ifSet(name string, on bool) string {
	if on {
		return "?" + name + "=1"
	}
	return ""
}

// Drive is a disk of a node.
type Drive struct {
	Path  string  `json:"devpath"`
	Size  float64 `json:"sizeBytes"`
	Model string  `json:"model"`
	Kind  string  `json:"type"`
}

// Drives are the disks of a node an OSD can go on, and those with room for the
// database of one. SSH is as in CephNode.
type Drives struct {
	Free    []Drive `json:"disks"`
	Journal []Drive `json:"journalDisks"`
	SSH     string  `json:"ssh"`
}

func (c *Client) CephDrives(ctx context.Context, cluster, node string) (Drives, error) {
	return read[Drives](ctx, c, onNode(cluster, node)+"/ceph/disks")
}

// NewOSD is an OSD to make on a disk, whose content is lost. Empty fields are
// left to Ceph.
type NewOSD struct {
	Drive     string `json:"dev"`
	Database  string `json:"dbDev,omitempty"`
	DBSize    *int   `json:"dbSizeGiB,omitempty"`
	Log       string `json:"walDev,omitempty"`
	LogSize   *int   `json:"walSizeGiB,omitempty"`
	Class     string `json:"deviceClass,omitempty"`
	Encrypted bool   `json:"encrypted"`
}

func (c *Client) AddOSD(ctx context.Context, cluster, node string, v NewOSD) (task string, err error) {
	task, _, err = c.cephTask(ctx, http.MethodPost, onNode(cluster, node)+"/ceph/osd", v)
	return task, err
}

// DestroyOSD removes an OSD that is out and stopped, with its data. Wipe also
// clears its disk.
func (c *Client) DestroyOSD(ctx context.Context, cluster string, o OSD, wipe bool) (task string, err error) {
	task, _, err = c.cephTask(ctx, http.MethodDelete, onNode(cluster, o.Node)+"/ceph/osd/"+strconv.Itoa(o.ID)+ifSet("cleanup", wipe), nil)
	return task, err
}

// PoolPlan is a pool to make or to change. Share and Size say how much of Ceph
// it will take, and only one of them can be given.
type PoolPlan struct {
	Name    string   `json:"name"`
	Use     string   `json:"application,omitempty"` // "rbd", "cephfs" or "rgw"
	Keeps   int      `json:"size"`
	Needs   int      `json:"minSize"`
	Single  bool     `json:"allowSingleCopy"`
	Scale   string   `json:"autoscale"`
	Rule    string   `json:"crushRule,omitempty"`
	Share   *float64 `json:"targetRatio,omitempty"`
	Size    *int     `json:"targetSizeGiB,omitempty"`
	Storage bool     `json:"addStorage"`
}

// SavePool makes a pool, or changes one that is there.
func (c *Client) SavePool(ctx context.Context, cluster string, v PoolPlan, there bool) (task, node string, err error) {
	v.Single = v.Needs == 1
	if there {
		return c.cephTask(ctx, http.MethodPut, onCeph(cluster)+"/pools/"+url.PathEscape(v.Name), v)
	}
	return c.cephTask(ctx, http.MethodPost, onCeph(cluster)+"/pools", v)
}

// DeletePool destroys a pool with its data. The server refuses while a guest
// has a disk on it. Storages takes the storages on it away too.
func (c *Client) DeletePool(ctx context.Context, cluster, name string, storages bool) (task, node string, err error) {
	return c.cephTask(ctx, http.MethodDelete, onCeph(cluster)+"/pools/"+url.PathEscape(name)+ifSet("removeStorages", storages), nil)
}

// FileSystem is a CephFS, with the storages of the cluster on it.
type FileSystem struct {
	Name     string   `json:"name"`
	Metadata string   `json:"metadataPool"`
	Data     []string `json:"dataPools"`
	Storages []string `json:"storages"`
}

func (c *Client) FileSystems(ctx context.Context, cluster string) ([]FileSystem, error) {
	return read[[]FileSystem](ctx, c, onCeph(cluster)+"/filesystems")
}

func (c *Client) AddFileSystem(ctx context.Context, cluster, name string, storage bool) (task, node string, err error) {
	return c.cephTask(ctx, http.MethodPost, onCeph(cluster)+"/filesystems", map[string]any{"name": name, "addStorage": storage})
}

// DeleteFileSystem destroys a filesystem with everything in it.
func (c *Client) DeleteFileSystem(ctx context.Context, cluster, name string, pools, storages bool) (task, node string, err error) {
	q := url.Values{}
	if pools {
		q.Set("removePools", "1")
	}
	if storages {
		q.Set("removeStorages", "1")
	}
	return c.cephTask(ctx, http.MethodDelete, onCeph(cluster)+"/filesystems/"+url.PathEscape(name)+"?"+q.Encode(), nil)
}

// StillNodes lists the hosts whose data Ceph does not copy elsewhere while they
// are away.
func (c *Client) StillNodes(ctx context.Context, cluster string) (out []string, err error) {
	a, err := read[struct {
		Hosts map[string][]string `json:"hostFlags"`
	}](ctx, c, onCeph(cluster)+"/flags")
	for host, flags := range a.Hosts {
		for _, f := range flags {
			if f == "noout" {
				out = append(out, host)
			}
		}
	}
	return out, err
}

// KeepStill tells Ceph not to copy the data of a node elsewhere while it is
// away, or to do so again.
func (c *Client) KeepStill(ctx context.Context, cluster, node string, on, force bool) error {
	path := onNode(cluster, node) + "/ceph/noout"
	if on {
		_, err := Send[struct{}](ctx, c, http.MethodPost, path, map[string]bool{"force": force})
		return err
	}
	_, err := Send[struct{}](ctx, c, http.MethodDelete, path+ifSet("force", force), nil)
	return err
}
