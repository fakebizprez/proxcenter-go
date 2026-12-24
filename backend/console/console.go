// Package console opens the consoles of guests and the shells of nodes, and
// carries what goes through them. Ported from the console, spice and terminal
// routes of legacy/frontend/src/app/api/v1/connections/[id], and from
// legacy/frontend/ws-proxy.js.
//
// A console takes two steps. A route asks Proxmox for one and keeps the ticket
// in memory. The page then opens a WebSocket with the id it got, and Go carries it to Proxmox. The token of the connection and the
// ticket of a shell never reach the browser.
//
// Intended differences from Node, besides those in package socket:
//
//   - Only the web session that asked for a console may connect to it, and its
//     rights are checked again when it does. In Node, whoever has the id may.
//   - A shell needs node.console on its node. Node asks for it on the
//     connection.
//   - What the browser sends before a shell is ready waits. Node drops it, and
//     with it the size of the window.
//   - A SPICE client that sends too much too early has to wait. Node ends the
//     console.
//   - An answer of Proxmox without a port or ticket is an error at once.
//   - A tenant with a virtual datacenter is not told the address of the cluster.
package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// lifetime is how long a pass waits for its WebSocket.
const lifetime = 30 * time.Second

// Register adds the routes.
func Register(k *api.Kit) {
	s := newConsoles()
	k.Background(s.stopWith)
	const guest = "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}"
	row := audit.Route{Category: "vms", ResourceType: "guest", ResourceTypeParam: "type", ResourceParam: "vmid", Action: "console.open"}
	k.Path(guest+"/console", map[string]api.Route{"POST": {Do: s.openGuest, Audit: &row}})
	k.Path(guest+"/spice", map[string]api.Route{"POST": {Do: s.openSPICE, Audit: &row}})
	k.Path("/api/v1/connections/{id}/nodes/{node}/terminal", map[string]api.Route{
		"POST": {Do: s.openShell, Audit: &audit.Route{Category: "nodes", ResourceType: "node", ResourceParam: "node", Action: "console.open"}},
	})
	// Pages use the long form, and nginx may cut it to the short one.
	for _, prefix := range []string{"/ws", "/api/internal/ws"} {
		k.Path(prefix+"/console/{session}", map[string]api.Route{"GET": {Do: s.connect(screen)}})
		k.Path(prefix+"/shell/{session}", map[string]api.Route{"GET": {Do: s.connect(shell)}})
		k.Path(prefix+"/spice/{session}", map[string]api.Route{"GET": {Do: s.connect(spice)}})
	}
}

type kind int

const (
	screen kind = iota // of a guest, by VNC
	shell              // of a node
	spice              // of a virtual machine
)

// target is what a console shows.
type target struct{ conn, node, guest, vmid string } // guest is empty for a node

func (t target) resource() authz.Resource {
	if t.guest == "" {
		return authz.Node(t.conn, t.node)
	}
	return authz.VM(t.conn, t.node, t.guest, t.vmid)
}

func (t target) permission() string {
	if t.guest == "" {
		return "node.console"
	}
	return "vm.console"
}

func (t target) category() string {
	switch t.guest {
	case "":
		return "nodes"
	case "lxc":
		return "containers"
	}
	return "vms"
}

// path is where Proxmox keeps what is shown.
func (t target) path() string {
	path := "/nodes/" + proxmox.Escape(t.node)
	if t.guest != "" {
		path += "/" + proxmox.Escape(t.guest) + "/" + proxmox.Escape(t.vmid)
	}
	return path
}

// check refuses who may not see the target, and returns its connection.
func (t target) check(c *api.Call, mayHaveMoved bool) (proxmox.Connection, error) {
	if t.guest == "" {
		if err := c.NotIaaS(); err != nil {
			return proxmox.Connection{}, err
		}
	}
	if err := c.Can(t.permission(), t.resource()); err != nil {
		return proxmox.Connection{}, err
	}
	conn, err := c.PVE(t.conn)
	if err != nil || t.guest == "" {
		return conn, err
	}
	return conn, c.Tenants.CheckGuests(c.Context(), c.Clusters(), c.Caller.Tenant, tenant.GuestCheck{
		Connection: t.conn, Type: t.guest, Node: t.node, VMIDs: []string{t.vmid}, AllowMoved: mayHaveMoved,
	})
}

// pass is a console that Proxmox has opened. It holds credentials, so it is
// never logged.
type pass struct {
	kind   kind
	target target
	opened time.Time
	until  time.Time

	user, tenant, web string // who asked, and from which web session

	// conn leads to the node that gave the ticket, which is good only there.
	conn         proxmox.Connection
	port, secret string
	account      string // of the shell, as Proxmox names it
	spice        spiceConfig

	ended sync.Once // the row about withdrawn rights is written
}

// consoles holds the passes nobody has connected to yet.
type consoles struct {
	mu   sync.Mutex
	open map[string]*pass

	// alive ends when the server stops, and running counts what it ends.
	alive   context.Context
	stop    context.CancelFunc
	running sync.WaitGroup
}

func newConsoles() *consoles {
	s := &consoles{open: map[string]*pass{}}
	s.alive, s.stop = context.WithCancel(context.Background())
	return s
}

func (s *consoles) stopWith(ctx context.Context) {
	<-ctx.Done()
	s.mu.Lock()
	s.stop()
	s.mu.Unlock()
	s.running.Wait()
}

// begin counts a console that runs, unless the server stops. The caller ends
// it with s.running.Done.
func (s *consoles) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.alive.Err() != nil {
		return false
	}
	s.running.Add(1)
	return true
}

// keep stores a pass of the caller and returns its id.
func (s *consoles) keep(c *api.Call, one *pass) string {
	id, now := ids.UUID(), time.Now()
	one.opened, one.until = now, now.Add(lifetime)
	one.user, one.tenant, one.web = c.Caller.UserID, c.Caller.Tenant, c.Caller.SessionID
	s.mu.Lock()
	defer s.mu.Unlock()
	for old, other := range s.open {
		if now.After(other.until) {
			delete(s.open, old)
		}
	}
	s.open[id] = one
	return id
}

// take returns the pass with an id if it belongs to the caller, or nil. It
// can be taken once, but SPICE opens a WebSocket for each of its channels.
func (s *consoles) take(c *api.Call, id string, k kind) *pass {
	s.mu.Lock()
	defer s.mu.Unlock()
	one := s.open[id]
	if one == nil || one.kind != k || one.user != c.Caller.UserID || one.tenant != c.Caller.Tenant || one.web != c.Caller.SessionID {
		return nil
	}
	if k != spice || time.Now().After(one.until) {
		delete(s.open, id)
	}
	if time.Now().After(one.until) {
		return nil
	}
	return one
}

// forget drops a pass whose rights are gone, so that nothing more connects.
func (s *consoles) forget(one *pass) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, other := range s.open {
		if other == one {
			delete(s.open, id)
		}
	}
}

func guestOf(c *api.Call) target {
	return target{c.Param("id"), c.Param("node"), c.Param("type"), c.Param("vmid")}
}

// ask sends a request that opens a console, once. It returns the answer, and
// the connection with the address of the node that gave it.
func ask(c *api.Call, conn proxmox.Connection, path string, form any) (map[string]any, proxmox.Connection, error) {
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{
		Method: http.MethodPost, Path: path, Body: form, ContentType: "application/x-www-form-urlencoded",
		Answered: func(base string) { conn.BaseURL = base },
	})
	if err != nil {
		return nil, conn, err
	}
	var answer map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &answer); err != nil {
			return nil, conn, errors.New("Proxmox gave an answer that is not a console")
		}
	}
	return answer, conn, nil
}

func (s *consoles) openGuest(c *api.Call) error {
	t := guestOf(c)
	if err := c.Can(t.permission(), t.resource()); err != nil {
		return err
	}
	// From here on, the row says which task Proxmox has started.
	record := func(details map[string]any, failed error) {
		details["connectionId"], details["node"] = t.conn, t.node
		row := audit.Entry{Action: "console.open", Category: t.category(), ResourceType: t.guest, ResourceID: t.vmid, Details: details}
		if failed != nil {
			row.Status, row.Error = audit.Failure, failed.Error()
		}
		if _, err := c.Audit.Record(c.Context(), row); err != nil {
			c.Log.Error("cannot record that a console was opened", "error", err)
		}
	}
	conn, err := t.check(c, false)
	if err != nil {
		if conn.ID != "" {
			record(map[string]any{"connectionName": conn.Name}, errors.New("Guest outside your vDC scope"))
		}
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	answer, conn, err := ask(c, conn, t.path()+"/vncproxy", "websocket=1")
	port, ticket := loose.Text(answer["port"]), loose.Text(answer["ticket"])
	if err == nil && (!isPort(port) || ticket == "") {
		err = api.Refuse(http.StatusInternalServerError, "Failed to create console session")
	}
	if err != nil {
		record(map[string]any{"connectionName": conn.Name}, err)
		return err
	}
	// The ticket and the port stay out of the row.
	record(map[string]any{"connectionName": conn.Name, "upid": answer["upid"]}, nil)
	one := &pass{kind: screen, target: t, conn: conn, port: port, secret: ticket}
	id := s.keep(c, one)
	data := map[string]any{
		"sessionId": id, "wsUrl": "/ws/console/" + id, "expiresAt": one.until.UnixMilli(),
		// The page needs the ticket as the password of VNC.
		"password": ticket, "ticket": ticket, "port": answer["port"],
	}
	if infra.Kind != tenant.IaaS {
		data["novncUrl"] = fmt.Sprintf("%s/?console=%s&novnc=1&vmid=%s&vmname=VM%s&node=%s&resize=off&cmd=", origin(conn.BaseURL), t.guest, t.vmid, t.vmid, t.node)
	}
	return answerData(c, data)
}

func (s *consoles) openShell(c *api.Call) error {
	t := target{conn: c.Param("id"), node: c.Param("node")}
	conn, err := t.check(c, false)
	if err != nil {
		return err
	}
	answer, conn, err := ask(c, conn, t.path()+"/termproxy", nil)
	if err != nil {
		return err
	}
	port, ticket := loose.Text(answer["port"]), loose.Text(answer["ticket"])
	if !isPort(port) || ticket == "" {
		return api.Refuse(http.StatusInternalServerError, "Failed to create terminal session")
	}
	one := &pass{kind: shell, target: t, conn: conn, port: port, secret: ticket, account: loose.Text(answer["user"])}
	id := s.keep(c, one)
	return answerData(c, map[string]any{"sessionId": id, "host": proxmox.Hostname(conn.BaseURL), "node": t.node, "expiresAt": one.until.UnixMilli()})
}

func (s *consoles) openSPICE(c *api.Call) error {
	t := guestOf(c)
	if t.guest != "qemu" {
		return api.Refuse(http.StatusBadRequest, "SPICE is only available for QEMU virtual machines")
	}
	conn, err := t.check(c, false)
	if err != nil {
		return err
	}
	answer, _, err := ask(c, conn, t.path()+"/spiceproxy", nil)
	if err != nil {
		return err
	}
	// A ticket is good on every node, so the address of the connection stays.
	config, err := readSPICE(answer, conn.BaseURL)
	if err != nil {
		return err
	}
	id := s.keep(c, &pass{kind: spice, target: t, conn: conn, spice: config})
	return answerData(c, map[string]any{"sessionId": id, "wsUrl": "/ws/spice/" + id, "password": loose.Text(answer["password"])})
}

func answerData(c *api.Call, data map[string]any) error {
	return c.JSON(http.StatusOK, map[string]any{"data": data})
}

var port = regexp.MustCompile(`^[0-9]{1,5}$`)

func isPort(s string) bool { return port.MatchString(s) && s != "0" }

// origin is the scheme, host and port of an address.
func origin(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
