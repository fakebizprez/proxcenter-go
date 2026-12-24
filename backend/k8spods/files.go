package k8spods

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	maxEntries  = 1000
	maxListing  = 512 << 10
	maxDownload = 20 << 20
)

// The scripts get the path as an argument, never as part of their text. GNU
// coreutils and BusyBox read the same format of stat. One line more than the
// limit tells that the list was cut.
const (
	listScript = `[ -e "$1" ] || exit 4; cd -- "$1" 2>/dev/null || exit 3; for f in .[!.]* ..?* *; do [ -e "$f" ] || [ -L "$f" ] || continue; stat -c '%F/%s/%Y/%A/%n' -- "$f" 2>/dev/null; done | head -n 1001`
	readScript = `[ -e "$1" ] || exit 4; [ -f "$1" ] || exit 3; exec cat -- "$1"`
)

type entry struct {
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Size       int64     `json:"size"`
	ModifiedAt *web.Time `json:"modifiedAt"`
	Mode       string    `json:"mode"`
}

// place is what a request for files names.
type place struct {
	target
	path    string
	cluster *k8s.Cluster
	client  *k8s.Client
}

func placeOf(c *api.Call) (*place, error) {
	scope, err := k8s.ScopeOf(c, k8s.Exec, c.Param("id"))
	if err != nil {
		return nil, err
	}
	q := c.R.URL.Query()
	p := &place{target: target{q.Get("namespace"), q.Get("pod"), q.Get("container")}, path: "/"}
	if q.Has("path") {
		p.path = clean(q.Get("path"))
	}
	if !p.valid() || p.path == "" {
		return nil, errTarget
	}
	if p.cluster, err = enter(c, scope, p.Namespace); err != nil {
		return nil, err
	}
	if p.client, err = p.cluster.Client(); err != nil {
		return nil, k8s.Refuse(err)
	}
	return p, nil
}

// clean returns an absolute path without steps up, or "" when it is none.
func clean(path string) string {
	path = strings.ToValidUTF8(path, "\ufffd")
	if !strings.HasPrefix(path, "/") || len(utf16.Encode([]rune(path))) > 4096 || strings.Contains(path, "\x00") {
		return ""
	}
	var parts []string
	for _, part := range strings.Split(path, "/") {
		switch part {
		case "", ".":
		case "..":
			parts = parts[:max(0, len(parts)-1)]
		default:
			parts = append(parts, part)
		}
	}
	return "/" + strings.Join(parts, "/")
}

// failure returns the code of a script that failed, and its status. other is
// the code when there is something else at the path.
func (r result) failed(other string) (string, int) {
	switch {
	case r.cut:
		return "failed", http.StatusBadGateway
	case r.code == 4, r.failure == noContainer:
		return "not_found", http.StatusNotFound
	case r.code == 3:
		return other, http.StatusConflict
	case r.failure == refused, r.failure == blocked:
		return r.failure, http.StatusForbidden
	case r.failure == late:
		return late, http.StatusGatewayTimeout
	case r.failure == unreachable:
		return unreachable, http.StatusBadGateway
	case r.missing(), strings.Contains(strings.ToLower(r.failure), "exec format error"):
		return "no_shell", http.StatusConflict
	}
	return "failed", http.StatusBadGateway
}

// record writes that someone looked into a container. Without the row, there is
// no answer.
func (p *place) record(c *api.Call, action, failure, what string, n int) error {
	e := audit.Entry{Action: action, ResourceType: "kubernetesPodFiles", ResourceID: p.cluster.ID + "/" + p.Namespace + "/" + p.Pod, ResourceName: p.Pod,
		Details: map[string]any{"cluster": p.cluster.Name, "namespace": p.Namespace, "container": p.Container, "path": p.path}}
	if failure != "" {
		e.Status, e.Details["error"] = audit.Failure, failure
	} else {
		e.Details[what] = n
	}
	return k8s.Record(c, e)
}

func files(c *api.Call) error {
	p, err := placeOf(c)
	if err != nil {
		return err
	}
	defer p.client.Close()
	r := run(c.Context(), p.client, p.target, []string{"sh", "-c", listScript, "sh", p.path}, maxListing, 20*time.Second)
	if r.code != 0 {
		code, answer := r.failed("not_a_directory")
		if err := p.record(c, "read", code, "", 0); err != nil {
			return err
		}
		return api.Refuse(answer, code)
	}
	entries := entriesOf(string(r.out))
	cut := len(entries) > maxEntries
	entries = entries[:min(len(entries), maxEntries)]
	slices.SortStableFunc(entries, func(a, b entry) int {
		if first := a.Type == "directory"; first != (b.Type == "directory") {
			if first {
				return -1
			}
			return 1
		}
		return loose.Compare(a.Name, b.Name)
	})
	if err := p.record(c, "read", "", "entries", len(entries)); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"path": p.path, "entries": entries, "truncated": cut})
}

// entriesOf reads what stat has written: type/size/time/mode/name. Other lines
// are the work of a name with a line break.
func entriesOf(text string) []entry {
	out := []entry{}
	for line := range strings.SplitSeq(strings.ToValidUTF8(text, "\ufffd"), "\n") {
		parts := strings.SplitN(line, "/", 5)
		if len(parts) < 5 || parts[4] == "" {
			continue
		}
		size, err := strconv.ParseUint(parts[1], 10, 63)
		if err != nil {
			continue
		}
		e := entry{Name: parts[4], Type: "other", Size: int64(size), Mode: parts[3]}
		switch kind := parts[0]; {
		case kind == "directory":
			e.Type = kind
		case strings.HasPrefix(kind, "regular"):
			e.Type = "file"
		case kind == "symbolic link":
			e.Type = "symlink"
		}
		// Time has no more digits than JavaScript can show.
		if seconds, err := strconv.ParseFloat(parts[2], 64); err == nil && seconds > 0 && seconds < 8.64e12 {
			at := web.Time{Time: time.UnixMilli(int64(seconds * 1000)).UTC()}
			e.ModifiedAt = &at
		}
		out = append(out, e)
	}
	return out
}

func download(c *api.Call) error {
	p, err := placeOf(c)
	if err != nil {
		return err
	}
	defer p.client.Close()
	r := run(c.Context(), p.client, p.target, []string{"sh", "-c", readScript, "sh", p.path}, maxDownload+1, time.Minute)
	if r.code != 0 {
		code, answer := r.failed("not_a_file")
		if r.cut {
			code, answer = "too_large", http.StatusRequestEntityTooLarge
		}
		if err := p.record(c, "export", code, "", 0); err != nil {
			return err
		}
		return api.Refuse(answer, code)
	}
	if err := p.record(c, "export", "", "bytes", len(r.out)); err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", disposition(p.path))
	h.Set("Content-Length", strconv.Itoa(len(r.out)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	c.W.WriteHeader(http.StatusOK)
	_, _ = c.W.Write(r.out)
	return nil
}

// disposition names a download after the last part of its path, in ASCII and in
// full.
func disposition(path string) string {
	name := path[strings.LastIndexByte(path, '/')+1:]
	if name == "" {
		name = "file"
	}
	var ascii strings.Builder
	for _, unit := range utf16.Encode([]rune(name)) {
		if unit < ' ' || unit > '~' || unit == '"' || unit == '\\' {
			unit = '_'
		}
		ascii.WriteByte(byte(unit))
	}
	return `attachment; filename="` + ascii.String() + `"; filename*=UTF-8''` + proxmox.Escape(name)
}
