package client

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"
)

// Way names the ends of a migration that is not started yet. Source and
// Machine may be empty for a check of the node alone.
type Way struct {
	Source, Machine string
	Target, Node    string
}

func (w Way) body(action string) map[string]any {
	out := map[string]any{"targetConnectionId": w.Target, "targetNode": w.Node}
	for name, v := range map[string]string{"action": action, "sourceConnectionId": w.Source, "sourceVmId": w.Machine} {
		if v != "" {
			out[name] = v
		}
	}
	return out
}

func preflight[T any](ctx context.Context, c *Client, body map[string]any) (T, error) {
	return Send[T](ctx, c, http.MethodPost, migrations+"/preflight", body)
}

// NodeTools is what a node has for a conversion with virt-v2v.
type NodeTools struct {
	SSH       bool         `json:"ssh"`
	Converter bool         `json:"virtV2vInstalled"`
	Pipe      bool         `json:"pvInstalled"`
	NBDKit    bool         `json:"nbdkitInstalled"`
	NBDCopy   bool         `json:"nbdcopyInstalled"`
	Guest     bool         `json:"guestfsToolsInstalled"`
	Firmware  bool         `json:"ovmfInstalled"`
	NTFS      bool         `json:"ntfsCompressionPluginInstalled"`
	Drivers   bool         `json:"virtioWinInstalled"` // for Windows
	Problems  []string     `json:"errors"`
	About     *Converter   `json:"virtV2v"`
	Free      float64      `json:"diskSpaceAvailableBytes"`
	Enough    bool         `json:"diskSpaceSufficient"`
	Places    []WorkFolder `json:"tempStorages"`
	Files     []string     `json:"detectedDisks"` // of Hyper-V, on the share the node has open
}

// Converter is the virt-v2v of a node.
type Converter struct {
	Version string `json:"version"`
	// Knows lists the newest systems it can convert, and nil means that nobody
	// looked. Backport says that a newer build fits this node.
	Knows    []string `json:"knows"`
	Backport bool     `json:"backport"`
}

// Old reports whether it cannot convert Windows Server 2025.
func (v *Converter) Old() bool {
	return v != nil && v.Knows != nil && !slices.Contains(v.Knows, "2k25")
}

// WorkFolder is a place on a node where disks can wait on their way.
type WorkFolder struct {
	Path string  `json:"path"`
	Free float64 `json:"availableBytes"`
}

// NodeTools looks for what a conversion needs on a node. need is the size of
// the disks in bytes, and hyperV the name of a machine whose files to look for.
func (c *Client) NodeTools(ctx context.Context, w Way, need float64, hyperV string) (NodeTools, error) {
	body := w.body("")
	body["requiredDiskBytes"] = need
	if hyperV != "" {
		body["sourceType"], body["vmName"] = HyperV, hyperV
	}
	return preflight[NodeTools](ctx, c, body)
}

// CPULevel is the highest processor type of x86-64 that a node can give.
type CPULevel struct {
	Node  string `json:"node"`
	Level *int   `json:"level"` // nil when the node does not tell
}

// CPULevels reads the processors of all nodes of a cluster.
func (c *Client) CPULevels(ctx context.Context, w Way) ([]CPULevel, error) {
	a, err := preflight[struct {
		Nodes []CPULevel `json:"nodes"`
	}](ctx, c, w.body("cpu-levels"))
	return a.Nodes, err
}

// Room says whether disks fit on a storage.
type Room struct {
	Storage string  `json:"storage"`
	Kind    string  `json:"type"`
	Free    float64 `json:"availableBytes"`
	Need    float64 `json:"requiredBytes"`
	Enough  bool    `json:"sufficient"`
	Error   string  `json:"error"`
}

// Rooms says whether disks fit on the storages they go to. need has the bytes
// for each storage.
func (c *Client) Rooms(ctx context.Context, w Way, need map[string]float64) ([]Room, error) {
	body := w.body("storage-space")
	var list []map[string]any
	for _, name := range slices.Sorted(maps.Keys(need)) {
		list = append(list, map[string]any{"storage": name, "requiredBytes": need[name]})
	}
	body["needs"] = list
	a, err := preflight[struct {
		All []Room `json:"spaces"`
	}](ctx, c, body)
	return a.All, err
}

// Download says whether a node reaches the disks of a machine through vCenter.
type Download struct {
	Status  string `json:"status"` // "ok", "blocked", "skipped" or "error"
	Message string `json:"message"`
	Error   string `json:"error"`
}

// Download tries where a vCenter gives out the disks of a machine that is off.
func (c *Client) Download(ctx context.Context, w Way) (Download, error) {
	return preflight[Download](ctx, c, w.body("cold-source-check"))
}

// WarmNode says whether a node is ready for a warm migration.
type WarmNode struct {
	OK          bool     `json:"ok"`
	Missing     []string `json:"missing"`
	Error       string   `json:"error"`
	Library     string   `json:"vddkLib"`
	Unsupported bool     `json:"osUnsupported"`
	Outdated    bool     `json:"openvddkOutdated"`
	Kind        string   `json:"kind"`               // "vddk" for VMware, "nbd" for XCP-ng
	Installable bool     `json:"vddkSetupAvailable"` // PrepareWarm brings what is missing
	Conversion  struct {
		Linux   []string   `json:"linux"` // what is missing to convert one
		Windows []string   `json:"windows"`
		About   *Converter `json:"virtV2v"`
		Space   *struct {
			OK     bool    `json:"ok"`
			Folder string  `json:"dir"`
			Free   float64 `json:"freeBytes"`
			Need   float64 `json:"requiredBytes"`
		} `json:"space"`
		Error string `json:"error"`
	} `json:"guestConversion"`
	Space *Room `json:"space"`
	Copy  *struct {
		Address string          `json:"address"`
		Ports   map[string]bool `json:"ports"`
		OK      bool            `json:"ok"`
		Error   string          `json:"error"`
		VCenter *struct {
			Host     string `json:"host"`
			Resolved bool   `json:"resolved"`
			Open     bool   `json:"open"`
		} `json:"vcenter"`
	} `json:"copy"` // how the node reaches the source
	Source *struct {
		Message string `json:"message"`
		Blocked bool   `json:"blocked"`
	} `json:"source"` // what speaks against the version of the source
}

// WarmNode looks whether a node is ready for a warm migration. adapter, storage
// and need may be empty.
func (c *Client) WarmNode(ctx context.Context, w Way, adapter, storage string, need float64) (WarmNode, error) {
	body := w.body("warm-check")
	if adapter != "" {
		body["copyVmk"] = adapter
	}
	if storage != "" {
		body["targetStorage"], body["requiredDiskBytes"] = storage, need
	}
	return preflight[WarmNode](ctx, c, body)
}

// What can be installed on a node.
const (
	InstallTools     = "install"                   // for conversions
	InstallConverter = "install-virt-v2v-backport" // a newer one, for Windows Server 2025
	InstallDrivers   = "install-virtio-win"        // for Windows. DriverProgress follows it
)

// Install installs software on a node, which can take minutes.
func (c *Client) Install(ctx context.Context, w Way, what string) error {
	a, err := sendWithin[struct {
		OK     bool   `json:"success"`
		Error  string `json:"error"`
		Output string `json:"output"`
	}](ctx, c, 21*time.Minute, http.MethodPost, migrations+"/preflight", w.body(what)) // the server gives up after 20
	if err == nil && !a.OK {
		err = errors.New(cmp.Or(a.Error, a.Output, "the installation failed"))
	}
	return err
}

// PrepareWarm installs on a node what a warm migration from VMware needs.
func (c *Client) PrepareWarm(ctx context.Context, w Way) (WarmNode, error) {
	return sendWithin[WarmNode](ctx, c, 17*time.Minute, http.MethodPost, migrations+"/warm-node-setup", w.body(""))
}

// DriverProgress is how far the drivers for Windows are.
type DriverProgress struct {
	Percent float64 `json:"percent"`
	Done    bool    `json:"done"` // told only once
	Error   string  `json:"error"`
}

// DriverProgress follows the download that Install began.
func (c *Client) DriverProgress(ctx context.Context, w Way) (DriverProgress, error) {
	return preflight[DriverProgress](ctx, c, w.body("check-virtio-win"))
}

// Hint is something a check of a batch found.
type Hint struct {
	Text  string
	Stops bool // the batch cannot start like this
}

type messages []struct {
	Message string `json:"message"`
}

func (m messages) hints(stops bool) (out []Hint) {
	for _, v := range m {
		out = append(out, Hint{v.Message, stops})
	}
	return out
}

func checked[T any](ctx context.Context, c *Client, b NewBatch, name string, more map[string]any) (T, error) {
	var nodes []string
	for _, m := range b.Machines {
		if !slices.Contains(nodes, m.Node) {
			nodes = append(nodes, m.Node)
		}
	}
	body := map[string]any{"sourceConnectionId": b.Source, "targetConnectionId": b.Target, "vms": b.Machines, "nodes": nodes}
	maps.Copy(body, more)
	a, err := Send[data[T]](ctx, c, http.MethodPost, migrations+"/batches/"+name, body)
	return a.Data, err
}

// CheckBatch looks what speaks against a batch from a kind of source: the room
// on the storage, and whether the nodes reach the disks of VMware.
func (c *Client) CheckBatch(ctx context.Context, b NewBatch, kind string) ([]Hint, error) {
	space, err := checked[struct{ Problems, Warnings messages }](ctx, c, b, "space-check", map[string]any{"targetStorage": b.Storage})
	if err != nil {
		return nil, err
	}
	out := append(space.Problems.hints(true), space.Warnings.hints(false)...)
	if kind != VMware {
		return out, nil
	}
	if b.Way != Warm {
		found, err := checked[struct {
			Problems messages
			Errors   []struct{ Node, Error string }
		}](ctx, c, b, "cold-source-check", nil)
		out = append(out, found.Problems.hints(true)...)
		for _, e := range found.Errors {
			out = append(out, Hint{e.Node + ": " + e.Error, false})
		}
		return out, err
	}
	// This check takes the machines of one node at a time.
	at := map[string][]BatchMachine{}
	for _, m := range b.Machines {
		at[m.Node] = append(at[m.Node], m)
	}
	for _, node := range slices.Sorted(maps.Keys(at)) {
		b.Machines = at[node]
		found, err := checked[struct{ Problems messages }](ctx, c, b, "copy-check", map[string]any{"copyVmk": b.Adapter, "auto": false})
		if err != nil {
			return out, err
		}
		out = append(out, found.Problems.hints(true)...)
	}
	return out, nil
}
