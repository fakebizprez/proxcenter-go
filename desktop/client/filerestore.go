package client

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Opened is a backup as a storage of a cluster shows it. A node reads its files.
type Opened struct{ Cluster, Storage, Volume string }

// Opens lists the storages of a cluster that lead to a backup on a Backup Server.
func (c *Client) Opens(ctx context.Context, cluster string, b Backup) (out []Opened, err error) {
	all, err := read[[]struct {
		Name      string `json:"storage"`
		Type      string `json:"type"`
		Server    string `json:"server"` // empty for a customer
		Datastore string `json:"datastore"`
	}](ctx, c, "/api/v1/connections/"+url.PathEscape(cluster)+"/storage")
	host := ""
	if u, err := url.Parse(b.Address); err == nil {
		host = u.Hostname()
	}
	exact := false
	for _, v := range all {
		if v.Type != "pbs" || v.Datastore != b.Datastore {
			continue
		}
		// The cluster may know the server by another name, so another host is
		// offered too, but only when none is the same.
		same := v.Server != "" && v.Server == host
		if same && !exact {
			exact, out = true, nil
		}
		if same || !exact {
			out = append(out, Opened{cluster, v.Name, b.Path})
		}
	}
	return out, err
}

func (o Opened) query(what, path string, more ...string) string {
	return asking("/api/v1/connections/"+url.PathEscape(o.Cluster)+"/file-restore"+what, append([]string{"storage", o.Storage, "volume", o.Volume, "filepath", path}, more...)...)
}

// SavedFile is an entry of a folder in a backup. The first ones are disks and
// archives, then their partitions.
type SavedFile struct {
	Name    string  `json:"name"`
	Type    string  `json:"type"` // directory, virtual, symlink, hardlink or file
	Size    float64 `json:"size"`
	Changed float64 `json:"mtime"` // seconds since 1970
	Folder  bool    `json:"browsable"`
}

// toOpen is how long a node may take: for a disk it starts a small machine.
const toOpen = 5 * time.Minute

// BackupFiles lists a folder of a backup.
func (c *Client) BackupFiles(ctx context.Context, o Opened, folder string) ([]SavedFile, error) {
	ctx, cancel := context.WithTimeout(ctx, toOpen)
	defer cancel()
	a, err := answer[data[struct {
		Files []SavedFile `json:"files"`
	}]](ctx, c, request{method: http.MethodGet, path: o.query("", folder)})
	for i, f := range a.Data.Files {
		a.Data.Files[i].Name = strings.TrimPrefix(f.Name, "/")
	}
	return a.Data.Files, err
}

// SaveFromBackup writes a file of a backup to to, and tells how much it has. A
// folder comes as a zip.
func (c *Client) SaveFromBackup(ctx context.Context, o Opened, path string, folder bool, to io.Writer, got func(int64)) error {
	packed := ""
	if folder {
		packed = "1"
	}
	res, err := c.do(ctx, request{method: http.MethodGet, path: o.query("/download", path, "directory", packed), accept: "*/*"})
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	_, err = io.Copy(to, &counted{from: res.Body, tell: got})
	return err
}

type counted struct {
	from io.Reader
	n    int64
	last time.Time
	tell func(int64)
}

func (r *counted) Read(p []byte) (int, error) {
	n, err := r.from.Read(p)
	r.n += int64(n)
	if now := time.Now(); err != nil || now.Sub(r.last) > time.Second/4 {
		r.last = now
		r.tell(r.n)
	}
	return n, err
}

// InGuest reports whether a path of a backup lies within a file system, so that
// it can be put back. A whole disk or partition cannot.
func InGuest(path string) bool {
	all := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	switch {
	case len(all) == 0:
		return false
	case strings.HasSuffix(all[0], ".pxar.didx"):
		return len(all) > 1
	case !strings.HasSuffix(all[0], ".img.fidx"):
		return false
	case len(all) > 1 && all[1] == "lvm":
		return len(all) > 4
	}
	return len(all) > 3
}

// Login is how a guest is reached over SSH. The host key is the one the user
// was shown.
type Login struct {
	Host       string `json:"host"`
	Port       int    `json:"port,omitempty"`
	User       string `json:"username"`
	Password   string `json:"password,omitempty"`
	Key        string `json:"privateKey,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	HostKey    string `json:"hostKeyFingerprint,omitempty"`
	OnlyKey    bool   `json:"onlyHostKey,omitempty"`
}

// Reached is what a guest said when it was tried.
type Reached struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error"`
	System  string `json:"os"` // linux or windows
	Name    string `json:"hostname"`
	HostKey string `json:"hostKeyFingerprint"`
	Details struct {
		System string `json:"os"`
	} `json:"details"`
}

type restoreTo struct {
	Cluster string `json:"connId"`
	Node    string `json:"node"`
	Kind    string `json:"type"`
	VMID    int    `json:"vmid"`
}

func (r Ref) restoreTo() restoreTo { return restoreTo{r.Cluster, r.Node, r.Kind, r.VMID} }

const fileRestore = "/api/v1/guest-file-restore"

func withLogin(body map[string]any, over *Login) map[string]any {
	body["method"] = "agent"
	if over != nil {
		body["method"], body["ssh"] = "ssh", over
	}
	return body
}

// Reach tries the way into a guest: over SSH, or through its agent when over is
// nil. It changes nothing there.
func (c *Client) Reach(ctx context.Context, r Ref, over *Login) (Reached, error) {
	out, err := Send[Reached](ctx, c, http.MethodPost, fileRestore+"/probe", withLogin(map[string]any{"target": r.restoreTo()}, over))
	if err == nil && !out.OK {
		err = errors.New(cmp.Or(out.Error, "The guest did not answer."))
	}
	return out, issues(err)
}

// HostKey reads the host key of a guest, for the user to compare. Nothing secret
// is sent for it.
func (c *Client) HostKey(ctx context.Context, r Ref, l Login) (string, error) {
	out, err := c.Reach(ctx, r, &Login{Host: l.Host, Port: l.Port, User: l.User, OnlyKey: true})
	return out.HostKey, err
}

// PutBack is files of a backup on their way into a running guest.
type PutBack struct {
	From   Opened
	Files  []PutFile
	To     Ref
	Over   *Login // nil for the agent
	Folder string // empty for the places they came from
	Drive  string // the letter of the disk, for Windows without a Folder
	There  string // what happens to a file that is there: keep, overwrite or skip
}

// PutFile is one of them.
type PutFile struct {
	Path   string `json:"path"`
	Folder bool   `json:"directory"`
	Size   *int64 `json:"size,omitempty"`
}

// PutBack starts it. The server goes on when the app ends.
func (c *Client) PutBack(ctx context.Context, p PutBack) error {
	to := map[string]any{"mode": "original"}
	if p.Folder != "" {
		to = map[string]any{"mode": "custom", "path": p.Folder}
	} else if p.Drive != "" {
		to["windowsDrive"] = p.Drive
	}
	return issues(c.tell(ctx, http.MethodPost, fileRestore+"/jobs", withLogin(map[string]any{
		"source": map[string]any{"kind": "pve", "connId": p.From.Cluster, "storage": p.From.Storage, "volume": p.From.Volume},
		"items":  p.Files, "target": p.To.restoreTo(), "destination": to, "conflict": p.There,
	}, p.Over)))
}

// issues adds what is wrong with the input to an error.
func issues(err error) error {
	var e *Error
	if !errors.As(err, &e) {
		return err
	}
	var said struct {
		Issues []struct{ Path, Message string }
	}
	if json.Unmarshal(e.Body, &said) != nil || len(said.Issues) == 0 {
		return err
	}
	return fmt.Errorf("%s: %s (%s)", e.Message, said.Issues[0].Message, said.Issues[0].Path)
}

// FileJob is files that are being put back, or were.
type FileJob struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // queued, running, completed, completed_with_errors, failed or cancelled
	Cluster string `json:"connectionId"`
	Kind    string `json:"guestType"`
	VMID    int    `json:"vmid"`
	Guest   string `json:"guestName"`
	To      struct {
		Path string `json:"path"`
	} `json:"destination"`
	Files   []PutFile `json:"items"`
	Done    int64     `json:"bytesDone"`
	Total   *int64    `json:"bytesTotal"`
	Written int       `json:"filesDone"`
	Skipped int       `json:"filesSkipped"`
	Failed  int       `json:"filesFailed"`
	Now     string    `json:"currentPath"`
	Error   string    `json:"error"`
	Log     []struct {
		At    Moment `json:"at"`
		Level string `json:"level"`
		Text  string `json:"msg"`
	} `json:"log"`
	By      string  `json:"createdByEmail"`
	Created Moment  `json:"createdAt"`
	Ended   *Moment `json:"completedAt"`
}

// Over reports whether it has ended.
func (j FileJob) Over() bool { return j.Status != "queued" && j.Status != "running" }

// FileJobs lists them, the newest first: of one guest, or of all when r is nil.
func (c *Client) FileJobs(ctx context.Context, r *Ref) ([]FileJob, error) {
	if r == nil {
		return read[[]FileJob](ctx, c, fileRestore+"/jobs?limit=200")
	}
	all, err := read[[]FileJob](ctx, c, asking(fileRestore+"/jobs", "connId", r.Cluster, "vmid", fmt.Sprint(r.VMID)))
	return slices.DeleteFunc(all, func(j FileJob) bool { return j.Kind != r.Kind }), err
}

// StopFileJob ends one early. What it has written stays in the guest.
func (c *Client) StopFileJob(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodPost, fileRestore+"/jobs/"+url.PathEscape(id)+"/cancel", nil)
}

// FileRules are the settings of the server for putting files back.
type FileRules struct {
	Agent         bool   `json:"agentEnabled"`
	SSH           bool   `json:"sshEnabled"`
	AgentMost     int64  `json:"agentMaxBytes"`
	AgentParallel int    `json:"agentParallelWrites"`
	There         string `json:"defaultConflict"`
	Prefix        string `json:"restoredPrefix"`
	Linux         string `json:"defaultCustomDirLinux"`
	Windows       string `json:"defaultCustomDirWindows"`
	Connect       int    `json:"sshConnectTimeoutSec"`
	Jobs          int    `json:"maxConcurrentJobs"`
	Days          int    `json:"jobRetentionDays"`
	Spool         string `json:"spoolDir"`
	SpoolFree     int64  `json:"spoolMinFreeBytes"`
	Stall         int    `json:"sourceStallTimeoutSec"`
}

const fileRules = "/api/v1/settings/guest-file-restore"

// FileRules reads them.
func (c *Client) FileRules(ctx context.Context) (FileRules, error) {
	return read[FileRules](ctx, c, fileRules)
}

// SetFileRules changes them.
func (c *Client) SetFileRules(ctx context.Context, v FileRules) error {
	return issues(c.tell(ctx, http.MethodPut, fileRules, v))
}
