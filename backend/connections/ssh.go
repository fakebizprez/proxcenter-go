package connections

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// tried is how a login on a node went.
type tried struct {
	Node    string             `json:"node"`
	IP      string             `json:"ip"`
	Host    string             `json:"host"`
	Port    int                `json:"port"`
	Source  string             `json:"address_source,omitempty"`
	Status  string             `json:"status"`
	Error   string             `json:"error,omitempty"`
	HostKey *hostKey           `json:"host_key,omitempty"`
	Sudo    *nodessh.SudoCheck `json:"sudoCheck,omitempty"`
}

// hostKey is a key an operator has to confirm.
type hostKey struct {
	Endpoint    string `json:"endpoint"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
}

func noSSH(status int, message string) error {
	return &api.Refusal{Status: status, Body: object{"success": false, "error": message}}
}

// testSSH logs in to every node of a connection. The form may hold settings that
// are not saved yet; the stored ones fill in for the rest.
func testSSH(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	ctx, id := c.Context(), c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return err
	}
	form, err := loose.ReadOr(c.R.Body)
	if errors.Is(err, loose.ErrNull) {
		form, err = loose.Object{}, nil
	}
	if err != nil {
		return err
	}
	r, err := managed(c, id)
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	if err != nil {
		return err
	}
	flag := func(key string, stored bool) bool {
		if v, ok := form[key].(bool); ok {
			return v
		}
		return stored
	}
	if !flag("sshEnabled", r.SSH) {
		return noSSH(http.StatusBadRequest, "SSH is not enabled for this connection")
	}
	access, err := testAccess(c, form, r)
	if err != nil {
		return err
	}

	var nodes []tried
	if r.Type == "pve" {
		if nodes, err = tryNodes(c, r, access); err != nil {
			return err
		}
	} else {
		host := strings.TrimPrefix(strings.TrimPrefix(r.BaseURL, "https://"), "http://")
		if end := strings.IndexAny(host, ":/"); end >= 0 {
			host = host[:end]
		}
		nodes = []tried{try(ctx, c, access, tried{Node: r.Name, Host: host, Port: access.Port})}
	}
	out := object{"success": !slices.ContainsFunc(nodes, func(n tried) bool { return n.Status != "ok" }), "nodes": nodes}
	if flag("sshUseSudo", r.Sudo) && (r.Type == "pve" || r.Type == "pbs") {
		if access.User == "root" {
			out["sudoSkipped"] = "root" // it never goes through sudo
		} else {
			if err := askSudo(c, r.Type, access, nodes); err != nil {
				return err
			}
			// The orchestrator has rules of its own, which nobody asked about.
			out["sudoRulesPartial"] = true
		}
	}
	return c.JSON(http.StatusOK, out)
}

// testAccess joins the credentials of the form with the stored ones. Those
// count only for the way in they were stored for, so that the passphrase of a
// key is never tried as a password.
func testAccess(c *api.Call, form loose.Object, r row) (nodessh.Access, error) {
	a := nodessh.Access{Connection: r.ID, Port: r.SSHPort, User: cmp.Or(strings.TrimSpace(form.String("sshUser")), r.SSHUser, "root")}
	if port, ok := loose.Whole(form["sshPort"]); ok && port > 0 {
		a.Port = port
	}
	if a.Port == 0 {
		a.Port = 22
	}
	method := form.String("sshAuthMethod")
	if method != "key" && method != "password" {
		method = text(r.SSHMethod)
	}
	same := method == text(r.SSHMethod)
	switch method {
	case "key":
		key := form.String("sshKey")
		if strings.TrimSpace(key) == "" {
			key = ""
		}
		a.Key, a.Passphrase = key, form.String("sshPassphrase")
		if key == "" && same && text(r.SSHKey) != "" {
			stored, err := c.Keys.Decrypt(*r.SSHKey)
			if err != nil {
				return a, noSSH(http.StatusInternalServerError, "Failed to decrypt SSH key: "+err.Error())
			}
			a.Key = stored
			if a.Passphrase == "" && text(r.SSHPassword) != "" {
				if a.Passphrase, err = c.Keys.Decrypt(*r.SSHPassword); err != nil {
					c.Log.Error("cannot open a stored SSH passphrase", "connection", r.ID, "error", err)
				}
			}
		}
		if a.Key == "" {
			return a, noSSH(http.StatusBadRequest, "Missing SSH private key. Enter a key in the form, or save the connection first.")
		}
	case "password":
		a.Password = form.String("sshPassword")
		if a.Password == "" && same && text(r.SSHPassword) != "" {
			var err error
			if a.Password, err = c.Keys.Decrypt(*r.SSHPassword); err != nil {
				c.Log.Error("cannot open a stored SSH password", "connection", r.ID, "error", err)
			}
		}
		if a.Password == "" {
			return a, noSSH(http.StatusBadRequest, "Missing SSH password. Enter a password in the form, or save the connection first.")
		}
	}
	return a, nil
}

// tryNodes logs in to every node of a cluster.
func tryNodes(c *api.Call, r row, a nodessh.Access) ([]tried, error) {
	ctx := c.Context()
	conn, err := c.PVE(r.ID)
	if err != nil {
		return nil, err
	}
	v, err := proxmox.Get[any](ctx, c.Proxmox, conn, "/nodes")
	if err != nil {
		return nil, noSSH(http.StatusInternalServerError, "Failed to fetch node list from Proxmox: "+err.Error())
	}
	names := []string{}
	for _, n := range objects(v) {
		if name := cmp.Or(loose.Text(n["node"]), loose.Text(n["name"])); name != "" {
			names = append(names, name)
		}
	}
	nodes := make([]tried, len(names))
	var work sync.WaitGroup
	for i, name := range names {
		work.Go(func() {
			at, err := c.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: r.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy, SSHPort: a.Port}, name)
			if err != nil {
				c.Log.Error("cannot find the SSH address of a node", "connection", r.ID, "node", name, "error", err)
				nodes[i] = tried{Node: name, Port: a.Port, Status: "error", Error: "No SSH address found for this node"}
				return
			}
			nodes[i] = try(ctx, c, a, tried{Node: name, Host: at.Host, Port: at.Port, Source: at.Source})
		})
	}
	work.Wait()
	return nodes, nil
}

// try asks a node for its name.
func try(ctx context.Context, c *api.Call, a nodessh.Access, n tried) tried {
	a.Host, a.Port, n.IP = n.Host, n.Port, n.Host
	got, err := c.SSH.RunAs(ctx, a, nodessh.Command{Op: nodessh.OpTest, Line: nodessh.HostnameCommand})
	if err != nil {
		c.Log.Error("cannot test SSH", "connection", a.Connection, "host", a.Host, "error", err)
		got = nodessh.Result{Error: loginError(err)}
	}
	n.Status = "ok"
	if !got.Success {
		n.Status, n.Error = "error", got.Error
	}
	if k := got.HostKey; k != nil {
		n.HostKey = &hostKey{k.Endpoint, k.KeyType, k.Fingerprint, k.State}
	}
	return n
}

// loginError words a login that was never tried. Only what is wrong with the key
// is for the user.
func loginError(err error) string {
	if message := err.Error(); strings.HasPrefix(message, "Cannot parse privateKey") {
		return message
	}
	return "The SSH login could not be tried"
}

// askSudo asks the nodes that let us in what their sudoers file allows.
func askSudo(c *api.Call, kind string, a nodessh.Access, nodes []tried) error {
	ctx := c.Context()
	var saved json.RawMessage
	err := c.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key = 'sflow.desiredConfig' AND tenant_id = $1`, c.Caller.Tenant).Scan(&saved)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var flows struct {
		Collector string `json:"collectorTarget"`
		Sampling  *int   `json:"samplingRate"`
		Polling   *int   `json:"pollingInterval"`
	}
	if json.Unmarshal(saved, &flows) != nil || flows.Sampling == nil || flows.Polling == nil {
		flows.Collector = "" // the rule stays open
	}
	profiles := nodessh.SudoProfiles(kind)
	rules, _ := nodessh.SudoRules(flows.Collector)
	rules = slices.DeleteFunc(rules, func(r nodessh.SudoRule) bool { return !slices.Contains(profiles, r.Profile) })
	command := nodessh.Command{Op: nodessh.OpSudoCheck, Line: nodessh.SudoCheckCommand(rules), Timeout: 30 * time.Second}
	var work sync.WaitGroup
	for i := range nodes {
		n := &nodes[i]
		if n.Status != "ok" || n.Host == "" {
			continue
		}
		work.Go(func() {
			at := a
			at.Host, at.Port = n.Host, n.Port
			if got, err := c.SSH.RunAs(ctx, at, command); err == nil && got.Output != "" {
				check := nodessh.ParseSudoCheck(got.Output, rules)
				n.Sudo = &check
			}
		})
	}
	work.Wait()
	return nil
}
