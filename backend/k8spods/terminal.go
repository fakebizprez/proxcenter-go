package k8spods

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/socket"
)

const (
	lifetime   = 30 * time.Second // of an id
	maxWaiting = 1000
	maxPerUser = 5
	maxTotal   = 30
	// maxInput is for one message of the browser, which may be a paste. A larger
	// one is dropped.
	maxInput = 64 << 10
)

// Close codes the page knows.
const (
	noSession     websocket.StatusCode = 4001
	clusterFailed websocket.StatusCode = 4003
	tooMany       websocket.StatusCode = 4008
	idleTooLong   websocket.StatusCode = 4010
	openTooLong   websocket.StatusCode = 4011
)

// terminal is one that somebody may connect to, or has connected to.
type terminal struct {
	target
	cluster, clusterName, shell string
	user, email, tenant, web    string // who asked, and from which web session
	opened                      time.Time
	in, out                     atomic.Int64 // bytes
}

type terminals struct {
	mu      sync.Mutex
	waiting map[string]*terminal
	open    map[string]int // by user
	total   int

	idle, longest time.Duration
	watch         socket.Watch

	// alive ends when the server stops, and running counts what it ends.
	alive   context.Context
	stop    context.CancelFunc
	running sync.WaitGroup
}

func newTerminals() *terminals {
	s := &terminals{waiting: map[string]*terminal{}, open: map[string]int{}, idle: 30 * time.Minute, longest: 8 * time.Hour, watch: socket.Usual}
	s.alive, s.stop = context.WithCancel(context.Background())
	return s
}

func (s *terminals) stopWith(ctx context.Context) {
	<-ctx.Done()
	s.mu.Lock()
	s.stop()
	s.mu.Unlock()
	s.running.Wait()
}

// keep stores a terminal and returns its id.
func (s *terminals) keep(t *terminal) string {
	id := ids.UUID()
	s.mu.Lock()
	defer s.mu.Unlock()
	oldest := ""
	for other, w := range s.waiting {
		switch {
		case t.opened.Sub(w.opened) > lifetime:
			delete(s.waiting, other)
		case oldest == "" || w.opened.Before(s.waiting[oldest].opened):
			oldest = other
		}
	}
	if len(s.waiting) >= maxWaiting {
		delete(s.waiting, oldest)
	}
	s.waiting[id] = t
	return id
}

// take returns the terminal with an id, once and only to who asked for it.
func (s *terminals) take(c *api.Call, id string) *terminal {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.waiting[id]
	if t == nil || t.user != c.Caller.UserID || t.tenant != c.Caller.Tenant || t.web != c.Caller.SessionID {
		return nil
	}
	delete(s.waiting, id)
	if time.Since(t.opened) > lifetime {
		return nil
	}
	return t
}

// ending is why a terminal ends: for the row, and for the page.
type ending struct {
	reason, cause string
	code          websocket.StatusCode
	text          string
}

func (e *ending) Error() string { return e.reason }

var errBrowserLeft = &ending{reason: "client", code: websocket.StatusNormalClosure}

// begin takes a place for a terminal, or says why there is none.
func (s *terminals) begin(t *terminal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.alive.Err() != nil:
		return s.alive.Err()
	case s.open[t.user] >= maxPerUser:
		return &ending{reason: "refused", code: tooMany, text: "Too many terminal sessions for this user"}
	case s.total >= maxTotal:
		return &ending{reason: "refused", code: tooMany, text: "Too many terminal sessions"}
	}
	s.open[t.user]++
	s.total++
	s.running.Add(1)
	return nil
}

func (s *terminals) end(t *terminal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.open[t.user]--; s.open[t.user] == 0 {
		delete(s.open, t.user)
	}
	s.running.Done()
}

// start checks a container and gives the page the id of a terminal in it.
func (s *terminals) start(c *api.Call) error {
	scope, err := k8s.ScopeOf(c, k8s.Exec, c.Param("id"))
	if err != nil {
		return err
	}
	body := k8s.Body(c)
	t := target{}
	t.Namespace, _ = body["namespace"].(string)
	t.Pod, _ = body["pod"].(string)
	t.Container, _ = body["container"].(string)
	shell := "sh"
	switch asked := body["shell"]; asked {
	case nil, "":
	case "sh", "bash", "ash":
		shell = asked.(string)
	default:
		return errTarget
	}
	if !t.valid() {
		return errTarget
	}
	cl, err := enter(c, scope, t.Namespace)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	defer client.Close()
	if err := t.runs(c.Context(), client); err != nil {
		return err
	}
	// An image may have no shell: better to say so now than in the terminal.
	if r := run(c.Context(), client, t, []string{shell, "-c", "exit 0"}, 1, 10*time.Second); r.code != 0 {
		status, code := http.StatusBadGateway, unreachable
		if r.missing() {
			status, code = http.StatusConflict, "shell_not_found"
		}
		return &api.Refusal{Status: status, Body: map[string]string{"error": code, "shell": shell}}
	}
	if c.Caller.SessionID == "" {
		return api.Refuse(http.StatusUnauthorized, "session_not_valid") // nothing to check the rights with later
	}
	one := &terminal{target: t, cluster: cl.ID, clusterName: cl.Name, shell: shell, opened: time.Now(),
		user: c.Caller.UserID, email: c.Caller.Email, tenant: c.Caller.Tenant, web: c.Caller.SessionID}
	if err := k8s.Record(c, one.row("console.open", map[string]any{})); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"sessionId": s.keep(one), "target": t, "shell": shell})
}

// runs refuses a container that does not run.
func (t target) runs(ctx context.Context, cl *k8s.Client) error {
	pod, err := cl.Get(ctx, t.path())
	if err != nil {
		return k8s.Refuse(err)
	}
	named := func(at ...string) any {
		for _, one := range k8s.Items(pod, at...) {
			if k8s.Text(one, "name") == t.Container {
				return one
			}
		}
		return nil
	}
	if named("spec", "containers") == nil {
		return api.Refuse(http.StatusNotFound, "container_not_found")
	}
	if k8s.Map(named("status", "containerStatuses"), "state", "running") == nil {
		return api.Refuse(http.StatusConflict, "container_not_running")
	}
	return nil
}

func (t *terminal) row(action string, details map[string]any) audit.Entry {
	details["cluster"], details["namespace"], details["container"], details["shell"] = t.clusterName, t.Namespace, t.Container, t.shell
	return audit.Entry{Action: action, Category: "k8s", ResourceType: "kubernetesPod", ResourceID: t.cluster + "/" + t.Namespace + "/" + t.Pod, ResourceName: t.Pod,
		Status: audit.Success, UserID: t.user, Email: t.email, Tenant: t.tenant, Details: details}
}

// connect answers the WebSocket of a terminal.
func (s *terminals) connect(c *api.Call) error {
	browser := socket.Accept(c, socket.MaxFrame)
	if browser == nil {
		return nil
	}
	t := s.take(c, c.Param("session"))
	if t == nil {
		socket.Close(browser, noSession, "Session not found or expired")
		return nil
	}
	if err := s.begin(t); err != nil {
		s.finish(c, browser, t, err)
		return nil
	}
	defer s.end(t)
	s.carry(c, browser, t)
	return nil
}

// carry opens the terminal in the cluster and passes on what both sides say
// until one of them, or the rights, end.
func (s *terminals) carry(c *api.Call, browser *websocket.Conn, t *terminal) {
	ctx, stop := context.WithTimeout(s.alive, s.longest)
	defer stop()
	// The connections outlast ctx, or the page would not hear why it ended.
	both, cut := context.WithCancel(context.WithoutCancel(ctx))
	defer cut()
	look := t.look(c)
	var cl *k8s.Cluster
	if err := s.watch.Look(ctx, func(ctx context.Context) (err error) { cl, err = look(ctx); return err }); err != nil {
		s.finish(c, browser, t, err)
		return
	}
	client, err := cl.Client()
	if err != nil {
		s.finish(c, browser, t, err)
		return
	}
	defer client.Close()
	pod, err := attach(ctx, client, t.target, []string{t.shell}, true)
	if err != nil {
		c.Log.Warn("a terminal cannot be opened", "cluster", t.cluster, "code", k8s.Code(err))
		s.finish(c, browser, t, err)
		return
	}
	ended := make(chan error, 4)
	idle := time.AfterFunc(s.idle, func() {
		select {
		case ended <- &ending{reason: "idle", code: idleTooLong, text: "Closed after 30 minutes without activity"}:
		default: // something else came first
		}
	})
	defer idle.Stop()
	busy := func() { idle.Reset(s.idle) }
	go func() { ended <- t.toPod(both, browser, pod, busy) }()
	go func() { ended <- t.toBrowser(both, pod, browser, busy) }()
	go func() {
		if err := s.watch.Until(ctx, func(ctx context.Context) error { _, err := look(ctx); return err }); err != nil {
			ended <- err
		}
	}()
	select {
	case err = <-ended:
	case <-ctx.Done():
		err = ctx.Err()
	}
	// Nothing more gets into the pod while the browser takes its time to close.
	_ = pod.CloseNow()
	s.finish(c, browser, t, err)
}

// look returns the check of the rights behind a terminal, which also reads the
// cluster.
func (t *terminal) look(c *api.Call) func(context.Context) (*k8s.Cluster, error) {
	return func(ctx context.Context) (*k8s.Cluster, error) {
		now, err := (&api.Call{Kit: c.Kit, W: c.W, R: c.R.WithContext(ctx), Caller: c.Caller}).Renew()
		if err != nil {
			return nil, socket.SessionEnded(ctx, c, err)
		}
		cl, err := k8s.Load(now, t.cluster)
		if errors.Is(err, k8s.ErrNoCluster) {
			return nil, &socket.Withdrawn{Cause: "cluster_removed"}
		}
		if err != nil {
			return nil, err
		}
		on, err := k8s.PodAccess(ctx, c.DB)
		if err != nil {
			return nil, err
		}
		if !on {
			return nil, &socket.Withdrawn{Cause: "pod_access_disabled"}
		}
		scope, err := k8s.ScopeOf(now, k8s.Exec, t.cluster)
		var no *api.Refusal
		if errors.As(err, &no) {
			return nil, &socket.Withdrawn{Cause: "permission_removed"}
		}
		if err == nil && !scope.Has(t.Namespace) {
			return nil, &socket.Withdrawn{Cause: "namespace_out_of_scope"}
		}
		return cl, err
	}
}

func (t *terminal) toPod(ctx context.Context, browser, pod *websocket.Conn, busy func()) error {
	for {
		_, data, err := browser.Read(ctx)
		if err != nil {
			return errBrowserLeft
		}
		message := input(data)
		if message == nil {
			continue
		}
		if message[0] == stdin {
			t.in.Add(int64(len(message) - 1))
			busy()
		}
		if err := pod.Write(ctx, websocket.MessageBinary, message); err != nil {
			return podEnded("")
		}
	}
}

// input turns a message of the page into one for the cluster: "0:<length>:<text>"
// is typed, and "1:<columns>:<rows>:" is the size of the window. It returns nil
// for anything else.
func input(data []byte) []byte {
	if len(data) > 4*maxInput || utf8.RuneCount(data) > maxInput {
		return nil
	}
	kind, rest, _ := bytes.Cut(data, []byte(":"))
	switch string(kind) {
	case "0":
		if _, text, ok := bytes.Cut(rest, []byte(":")); ok {
			return append([]byte{stdin}, text...)
		}
	case "1":
		parts := bytes.Split(rest, []byte(":"))
		if len(parts) < 2 {
			return nil
		}
		width, err := strconv.Atoi(string(parts[0]))
		height, bad := strconv.Atoi(string(parts[1]))
		if err == nil && bad == nil && width > 0 && width < 1000 && height > 0 && height < 1000 {
			return fmt.Appendf([]byte{resize}, `{"Width":%d,"Height":%d}`, width, height)
		}
	}
	return nil
}

func (t *terminal) toBrowser(ctx context.Context, pod, browser *websocket.Conn, busy func()) error {
	for {
		_, data, err := pod.Read(ctx)
		if err != nil {
			return podEnded("")
		}
		if len(data) == 0 {
			continue
		}
		switch data[0] {
		case stdout, stderr:
			t.out.Add(int64(len(data) - 1))
			busy()
			if len(data) > 1 {
				if err := browser.Write(ctx, websocket.MessageBinary, data[1:]); err != nil {
					return errBrowserLeft
				}
			}
		case status:
			text := lastWords(data[1:])
			if text != "" {
				_ = browser.Write(ctx, websocket.MessageBinary, []byte("\r\n"+text+"\r\n"))
			}
			return podEnded(text)
		}
	}
}

func podEnded(text string) error {
	e := &ending{reason: "cluster", code: websocket.StatusNormalClosure, text: "Session ended"}
	if text != "" {
		e.text = "Command failed"
	}
	return e
}

// lastWords is what a status says about a failure, or "".
func lastWords(raw []byte) string {
	var s struct {
		Status  string
		Message *string
	}
	switch err := json.Unmarshal(raw, &s); {
	case err != nil:
		return "command failed"
	case s.Status == "Success":
		return ""
	case s.Message == nil:
		return "command failed"
	}
	return k8s.Cut(*s.Message, 500)
}

// finish closes the WebSocket of the browser and writes the last row of a
// terminal.
func (s *terminals) finish(c *api.Call, browser *websocket.Conn, t *terminal, err error) {
	var end *ending
	var gone *socket.Withdrawn
	var no *k8s.Error
	switch {
	case errors.As(err, &end):
	case errors.As(err, &gone):
		end = &ending{reason: "revoked", cause: gone.Cause, code: socket.AccessWithdrawn, text: gone.Error()}
	case s.alive.Err() != nil:
		end = &ending{reason: "error", code: websocket.StatusGoingAway}
	case errors.Is(err, context.DeadlineExceeded) && time.Since(t.opened) >= s.longest:
		end = &ending{reason: "max_duration", code: openTooLong, text: "Closed after 8 hours"}
	case errors.As(err, &no):
		end = &ending{reason: "error", code: clusterFailed, text: fmt.Sprintf("Cluster answered HTTP %d", no.Status)}
		if no.Status == http.StatusForbidden {
			end.text = "Forbidden by the cluster"
		}
	default:
		end = &ending{reason: "error", code: clusterFailed, text: "Cluster connection error"}
	}
	details := map[string]any{"durationSeconds": int(math.Round(time.Since(t.opened).Seconds())), "bytesIn": t.in.Load(), "bytesOut": t.out.Load(), "reason": end.reason}
	if end.cause != "" {
		details["cause"] = end.cause
	}
	row := t.row("console.close", details)
	if end.reason == "refused" {
		row.Status = audit.Failure
	}
	if _, err := c.Audit.Record(context.WithoutCancel(c.Context()), row); err != nil {
		c.Log.Error("cannot record that a terminal was closed", "error", err)
	}
	if end == errBrowserLeft {
		_ = browser.CloseNow()
		return
	}
	socket.Close(browser, end.code, end.text)
}
