// Package k8spods goes into the containers of a pod: a terminal over a
// WebSocket, the files, read only, and whether there is a shell at all. Ported
// from the exec, files and shells routes of
// legacy/frontend/src/app/api/v1/k8s/clusters/[id], and from
// legacy/frontend/ws-k8s-exec.js.
//
// A terminal takes two steps. A route checks the container and gives an id,
// which is good once and for 30 seconds. The page then opens a WebSocket with it.
//
// Intended differences from Node, besides those in package socket:
//
//   - Every route checks the permission before the request. Who may open a
//     terminal nowhere in the cluster is refused by the shells route too.
//   - Only the web session that asked for a terminal may connect to it, and its
//     rights are checked again when it does. In Node, whoever has the id may.
//   - The credential of the cluster is read when the terminal connects. Node
//     keeps it in memory with the id.
//   - What the browser sends before the terminal is ready waits. Node drops it,
//     and with it the size of the window.
//   - What is known about the shells of an image counts for one cluster only,
//     because a cluster can say anything about its images.
package k8spods

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const cluster = "/api/v1/k8s/clusters/{id}"
	t := newTerminals()
	k.Background(t.stopWith)
	k.Path(cluster+"/exec", map[string]api.Route{"POST": {Do: t.start, Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesPod", Action: "console.open"}}})
	for _, prefix := range []string{"/ws", "/api/internal/ws"} {
		k.Path(prefix+"/k8s-exec/{session}", map[string]api.Route{"GET": {Do: t.connect}})
	}
	k.Path(cluster+"/files", map[string]api.Route{"GET": {Do: files}})
	k.Path(cluster+"/files/download", map[string]api.Route{"GET": {Do: download}})
	k.Path(cluster+"/shells", map[string]api.Route{"POST": {Do: new(shells).ask,
		NoAudit: `Probes which pod containers have a shell (sh -c "exit 0" once per image) to offer the terminal only where it opens; same right as the terminal, changes nothing, opening a terminal is audited`}})
}

// target is a container.
type target struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Container string `json:"container"`
}

var (
	label     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	subdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

func (t target) valid() bool {
	return len(t.Namespace) <= 63 && label.MatchString(t.Namespace) && len(t.Pod) <= 253 && subdomain.MatchString(t.Pod) && len(t.Container) <= 63 && label.MatchString(t.Container)
}

func (t target) path() string { return k8s.Path("/api/v1/namespaces", t.Namespace, "pods", t.Pod) }

var (
	errTarget = api.Refuse(http.StatusBadRequest, "invalid_target")
	errOff    = api.Refuse(http.StatusForbidden, "pod_access_disabled")
)

// enter returns the cluster for a caller who may go into the pods of a
// namespace.
func enter(c *api.Call, scope k8s.Scope, namespace string) (*k8s.Cluster, error) {
	if !scope.Has(namespace) {
		return nil, k8s.Denied(k8s.Exec)
	}
	on, err := k8s.PodAccess(c.Context(), c.DB)
	if err != nil {
		return nil, err
	}
	if !on {
		return nil, errOff
	}
	return k8s.Load(c, c.Param("id"))
}

// protocol puts the number of a channel before the data of each message.
const protocol = "v4.channel.k8s.io"

const (
	stdin byte = iota
	stdout
	stderr
	status
	resize
)

const (
	maxAnswer = 4 << 20 // one message of the cluster
	dialTime  = 10 * time.Second
)

// attach starts a command in a container.
func attach(ctx context.Context, cl *k8s.Client, t target, command []string, terminal bool) (*websocket.Conn, error) {
	q := url.Values{"container": {t.Container}, "stdout": {"true"}, "stderr": {strconv.FormatBool(!terminal)}, "command": command}
	if terminal {
		q.Set("stdin", "true")
		q.Set("tty", "true")
	}
	ctx, cancel := context.WithTimeout(ctx, dialTime)
	defer cancel()
	conn, err := cl.Dial(ctx, t.path()+"/exec", q, protocol)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(maxAnswer)
	return conn, nil
}

// result is how a command ended.
type result struct {
	out []byte
	// code is the exit code, or -1 when nobody could tell.
	code int
	// cut reports that there was more than the limit.
	cut bool
	// failure is why there is no exit code: one of the words below, or what the
	// runtime said.
	failure string
}

const (
	refused     = "forbidden"
	blocked     = "blocked"
	late        = "timeout"
	unreachable = "unreachable"
	noContainer = "no container"
)

// run runs a command in a container and collects at most limit bytes of what it
// writes.
func run(ctx context.Context, cl *k8s.Client, t target, command []string, limit int, longest time.Duration) result {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	conn, err := attach(ctx, cl, t, command, false)
	if err != nil {
		return result{code: -1, failure: whyNot(ctx, err)}
	}
	defer func() { _ = conn.CloseNow() }()
	r := result{code: -1}
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			if ctx.Err() != nil {
				r.code, r.failure = -1, late
			}
			return r
		}
		if len(data) == 0 {
			continue
		}
		switch data[0] {
		case stdout:
			if r.out = append(r.out, data[1:]...); len(r.out) > limit {
				return result{out: r.out[:limit], code: -1, cut: true}
			}
		case status:
			r.code, r.failure = exitCode(data[1:])
		}
	}
}

func whyNot(ctx context.Context, err error) string {
	var no *k8s.Error
	switch {
	case ctx.Err() != nil:
		return late
	case errors.Is(err, k8s.ErrBlocked):
		return blocked
	case !errors.As(err, &no):
		return unreachable
	}
	switch no.Status {
	case http.StatusForbidden:
		return refused
	case http.StatusBadRequest, http.StatusNotFound:
		return noContainer
	}
	return unreachable
}

// exitCode reads the last message of a command.
func exitCode(raw []byte) (int, string) {
	var s struct {
		Status, Reason, Message string
		Details                 struct {
			Causes []struct{ Reason, Message string }
		}
	}
	if json.Unmarshal(raw, &s) != nil {
		return -1, "exec failed"
	}
	if s.Status == "Success" {
		return 0, ""
	}
	if s.Reason == "NonZeroExitCode" {
		for _, cause := range s.Details.Causes {
			if cause.Reason == "ExitCode" {
				if code, err := strconv.Atoi(cause.Message); err == nil && code != 0 {
					return code, ""
				}
				return -1, ""
			}
		}
	}
	return -1, k8s.Cut(s.Message, 500)
}

// missing reports whether the runtime found no such program.
func (r result) missing() bool {
	text := strings.ToLower(r.failure)
	return strings.Contains(text, "executable file not found") || strings.Contains(text, "no such file or directory")
}
