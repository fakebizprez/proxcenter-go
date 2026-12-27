// Package cloudimage has the Ubuntu image that ProxCenter makes machines from, and puts it
// and the file of a first start on the nodes of a cluster. Kubernetes clusters
// (docs/kubernetes-build.md) and load balancers (docs/load-balancers.md) use it.
package cloudimage

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The image of every machine. A new one means a new checksum.
const (
	URL  = "https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img"
	Sum  = "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2"
	File = "ubuntu-24.04-server-cloudimg-amd64-20261213.qcow2" // Proxmox does not import a file named .img
)

// Volume names the image on a storage.
func Volume(storage string) string { return storage + ":import/" + File }

// Maker puts files on the nodes of a cluster, for a run.
type Maker struct {
	*k8sruns.Run
	Conn  proxmox.Connection
	Pause time.Duration // between two looks at something that takes a while
}

func folder(node, storage string) string {
	return "/nodes/" + proxmox.Escape(node) + "/storage/" + proxmox.Escape(storage)
}

// Has reports whether a node has the image on a storage.
func (m Maker) Has(node, storage string) (bool, error) {
	files, err := proxmox.Get[[]struct{ VolID string }](m.Context(), m.Proxmox, m.Conn, folder(node, storage)+"/content?content=import")
	return slices.ContainsFunc(files, func(f struct{ VolID string }) bool { return f.VolID == Volume(storage) }), err
}

// Image lets a node download the image to a storage for imports, unless it is there.
// Proxmox compares its SHA-256.
func (m Maker) Image(node, storage string) error {
	if there, err := m.Has(node, storage); there || err != nil {
		if there {
			m.Say("%s has the image.", node)
		}
		return err
	}
	m.Say("%s downloads %s.", node, URL)
	raw, err := m.Proxmox.PVE(m.Through(), m.Conn, proxmox.Request{Method: http.MethodPost, Path: folder(node, storage) + "/download-url",
		Body: proxmox.Form{{"content", "import"}, {"filename", File}, {"url", URL}, {"checksum", Sum}, {"checksum-algorithm", "sha256"}}})
	if refused, ok := err.(*proxmox.StatusError); ok && refused.Status == http.StatusForbidden {
		return fmt.Errorf("Proxmox does not let the account of the connection download to “%s”. It needs Datastore.AllocateTemplate on /storage/%s, and Sys.AccessNetwork on /nodes/%s or Sys.Audit and Sys.Modify on /", storage, storage, node)
	}
	if err != nil && !proxmox.MaybeDone(err) {
		return err
	}
	var task string
	if err == nil && json.Unmarshal(raw, &task) == nil && task != "" {
		if err := m.Proxmox.WaitForTask(m.Context(), m.Conn, node, task, proxmox.TaskWait{Timeout: 30 * time.Minute, Interval: min(3*time.Second, m.Pause), AcceptWarnings: true}); err != nil {
			return err
		}
	}
	return m.Until(time.Minute, m.Pause, "the image did not arrive on "+node, func() (bool, error) { return m.Has(node, storage) })
}

// Write puts the file of a first start on a node. Proxmox has no other way in than SSH. The
// text goes in as input, never in the command.
func (m Maker) Write(node, storage, file, text string) error {
	put, _, err := m.commands(storage, file)
	if err != nil {
		return err
	}
	return m.onNode(node, nodessh.Command{Op: nodessh.OpSnippet, Line: put, Stdin: text})
}

// Remove deletes the file of a first start.
func (m Maker) Remove(node, storage, file string) error {
	_, remove, err := m.commands(storage, file)
	if err != nil {
		return err
	}
	return m.onNode(node, nodessh.Command{Op: nodessh.OpSnippet, Line: remove})
}

func (m Maker) commands(storage, file string) (write, remove string, err error) {
	config, err := proxmox.Get[map[string]any](m.Through(), m.Proxmox, m.Conn, "/storage/"+proxmox.Escape(storage))
	if err != nil {
		return "", "", err
	}
	root, _ := config["path"].(string)
	folder := "snippets"
	dirs, _ := config["content-dirs"].(string)
	for part := range strings.SplitSeq(dirs, ",") {
		if own, ok := strings.CutPrefix(strings.TrimSpace(part), "snippets="); ok {
			folder = own
		}
	}
	if root == "" {
		return "", "", fmt.Errorf("the storage “%s” has no folder on the node", storage)
	}
	return nodessh.SnippetCommands(path.Join(root, folder), file)
}

func (m Maker) onNode(node string, command nodessh.Command) error {
	conn := nodessh.Connection{ID: m.Conn.ID, BaseURL: m.Conn.BaseURL, BehindProxy: m.Conn.BehindProxy}
	at, err := m.SSHNodes.Endpoint(m.Context(), conn, node)
	if err != nil {
		return err
	}
	if err := m.SSH.VerifyTarget(m.Context(), conn, node, at.Target); err != nil {
		return err
	}
	result, err := m.SSH.Run(m.Through(), m.Conn.ID, at.Target, command)
	if err != nil {
		return err
	}
	if !result.Success {
		return &NoSSH{Node: node, Why: cmp.Or(result.Error, "no answer")}
	}
	return nil
}

// NoSSH says that a file could not be written to a node or deleted there.
type NoSSH struct{ Node, Why string }

func (e *NoSSH) Error() string {
	return fmt.Sprintf("ProxCenter cannot write to the node %s over SSH: %s. Set up SSH in the connection", e.Node, e.Why)
}
