package client

import (
	"context"
	"net/http"
)

// Inside is a running container of a pod.
type Inside struct{ Cluster, Namespace, Pod, Name string }

// PodFile is an entry of a folder in a container.
type PodFile struct {
	Name    string `json:"name"`
	Type    string `json:"type"` // directory, file, symlink or other
	Size    int64  `json:"size"`
	Changed Moment `json:"modifiedAt"`
	Mode    string `json:"mode"`
}

func (t Inside) query(path, file string) string {
	return asking(under(t.Cluster, path), "namespace", t.Namespace, "pod", t.Pod, "container", t.Name, "path", file)
}

var fileWords = map[string]string{
	"not_found":       "There is no such file or folder.",
	"not_a_directory": "The folder cannot be opened.",
	"not_a_file":      "This is no file that can be read.",
	"no_shell":        "The container has no shell, so its files cannot be read.",
	"timeout":         "The container did not answer in time.",
	"too_large":       "The file is larger than 20 MB. Copy it with kubectl instead.",
	"unreachable":     "The cluster did not answer.",
	"failed":          "The container did not give it.",
}

// PodFiles lists a folder of a container. cut says that it has more entries.
func (c *Client) PodFiles(ctx context.Context, t Inside, folder string) (all []PodFile, cut bool, err error) {
	a, err := kubeGet[struct {
		Entries []PodFile `json:"entries"`
		Cut     bool      `json:"truncated"`
	}](ctx, c, t.query("/files", folder))
	return a.Entries, a.Cut, reworded(err, fileWords)
}

// PodFile reads a file of a container.
func (c *Client) PodFile(ctx context.Context, t Inside, file string) ([]byte, error) {
	raw, err := c.file(ctx, t.query("/files/download", file))
	return raw, reworded(inWords(err), fileWords)
}

// PodAccess reports whether anyone may open terminals and files of pods.
func (c *Client) PodAccess(ctx context.Context) (bool, error) {
	a, err := Get[struct{ Enabled bool }](ctx, c, kubernetes+"/settings/pod-access")
	return a.Enabled, err
}

// SetPodAccess switches that for every cluster of the server.
func (c *Client) SetPodAccess(ctx context.Context, on bool) error {
	return c.tell(ctx, http.MethodPut, kubernetes+"/settings/pod-access", map[string]bool{"enabled": on})
}

// ActsAsNode reports whether a check of a cluster may act as one of its nodes.
func (c *Client) ActsAsNode(ctx context.Context) (bool, error) {
	a, err := Get[struct{ NodeRestrictionProbe bool }](ctx, c, kubernetes+"/settings/audit")
	return a.NodeRestrictionProbe, err
}

// SetActsAsNode allows that, or forbids it.
func (c *Client) SetActsAsNode(ctx context.Context, on bool) error {
	return c.tell(ctx, http.MethodPut, kubernetes+"/settings/audit", map[string]bool{"nodeRestrictionProbe": on})
}
