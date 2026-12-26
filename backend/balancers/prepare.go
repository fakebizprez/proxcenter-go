package balancers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/cloudimage"
	"github.com/fakebizprez/proxcenter-go/backend/filerestore"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const usualPatience = 15 * time.Minute

// Tests make these shorter.
var (
	pause    = 5 * time.Second // between two looks at something that takes a while
	patience = usualPatience   // with the first start of a template
)

const (
	templateRun  = "balancer-template"
	templateName = "pxc-balancer-template-"
	templateDisk = "8G"
)

// The steps of making templates.
const (
	stepCheck   = "check"
	stepImage   = "image"
	stepMachine = "machine"
	stepTry     = "try"
	stepSeal    = "seal"
)

var templateSteps = []k8sruns.Step{{Key: stepCheck, Title: "Check"}, {Key: stepImage, Title: "Image"}, {Key: stepMachine, Title: "Machine"}, {Key: stepTry, Title: "Try"}, {Key: stepSeal, Title: "Seal"}}

// addRuns tells what the runs of balancers do.
func addRuns(k *api.Kit) {
	addMaking(k)
	k8sruns.Of(k).Add(templateRun, k8sruns.Kind{Do: makeTemplates, Undo: undoTemplates, Resumes: true, Row: func(r *k8sruns.Run, status string, err error) audit.Entry {
		details := object{"result": status}
		if err != nil {
			details["step"] = stoppedAt(r)
		}
		e := audit.Entry{Action: "prepare", Category: "balancer", ResourceType: "balancer_template", ResourceID: r.ID, ResourceName: r.Target, Details: details}
		if err != nil {
			e.Error = "It did not get to its end. The log of the work has more"
		}
		return e
	}})
}

// stoppedAt names the step in which a run ended early.
func stoppedAt(r *k8sruns.Run) (title string) {
	if err := r.DB.QueryRow(r.Late(), `SELECT title FROM k8s_run_steps WHERE run_id = $1 AND status IN ('failed', 'stopped', 'interrupted') ORDER BY position LIMIT 1`, r.ID).Scan(&title); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		r.Log.Error("cannot tell where a run of a balancer stopped", "run", r.ID, "error", err)
	}
	return title
}

var errBusyThere = refuse(http.StatusConflict, "BUSY", "This work is going on already")

// prepare starts the run that makes a template for each node, or one for all when they
// share the storage.
func prepare(c *api.Call) error {
	id, ctx := c.Param("connection"), c.Context()
	p, set, err := platformOf(ctx, c.DB, id)
	if err != nil {
		return err
	}
	var name string
	err = c.DB.QueryRow(ctx, `SELECT c.name FROM "Connection" c JOIN provider_connections p ON p.connection_id = c.id WHERE c.id = $1`, id).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNoCluster
	}
	if err != nil {
		return err
	}
	if err := c.Can("vm.create", authz.Connection(id)); err != nil {
		return err
	}
	if !set {
		return refuse(http.StatusConflict, "NOT_SET", "Say first where the machines of balancers stand on this cluster")
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	nodes, err := p.templateNodes(ctx, c.Kit, conn)
	if err != nil {
		return err
	}
	run := ids.UUID()
	_, err = k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: run, Kind: templateRun, Title: "Make the template for load balancers", Target: name, Lock: "balancer-templates:" + id, Plan: id, Steps: templateSteps}, func(tx pgx.Tx) error {
		var paused bool
		if err := tx.QueryRow(ctx, `SELECT paused FROM balancer_platforms WHERE connection_id = $1 FOR UPDATE`, id).Scan(&paused); err != nil {
			return err
		}
		if paused {
			return errPaused
		}
		for _, node := range nodes {
			if _, err := tx.Exec(ctx, `INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, run_id, uuid, shared, state, created_at) VALUES ($1, $2, $3, 0, $4, true, $5, $6, $7, 'making', $8)`,
				ids.UUID(), id, node.name, templateName+strings.ToLower(node.name), run, ids.UUID(), node.shared, now()); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, k8sruns.ErrBusy) {
		return errBusyThere
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusAccepted, data{object{"run": run}})
}

type templateNode struct {
	name   string
	shared bool
}

// templateNodes says on which nodes a template is made: on each, or on one that is on when
// all reach its disk.
func (p *platform) templateNodes(ctx context.Context, k *api.Kit, conn proxmox.Connection) (out []templateNode, err error) {
	stores, err := storesOf(ctx, k, conn)
	if err != nil {
		return nil, err
	}
	if !isOn(stores[p.Storage].Shared) {
		for _, n := range p.Nodes {
			out = append(out, templateNode{name: n})
		}
		return out, nil
	}
	up, err := online(ctx, k, conn)
	if err != nil {
		return nil, err
	}
	for _, n := range p.Nodes {
		if up[n] {
			return []templateNode{{n, true}}, nil
		}
	}
	return nil, refuse(http.StatusConflict, "NODES_OFF", "None of the nodes for balancers is on")
}

// online returns the nodes that are on.
func online(ctx context.Context, k *api.Kit, conn proxmox.Connection) (map[string]bool, error) {
	all, err := nodesOf(ctx, k, conn)
	out := map[string]bool{}
	for node, status := range all {
		out[node] = status == "online"
	}
	return out, err
}

// nodesOf returns what the cluster says of each node: online, offline or unknown.
func nodesOf(ctx context.Context, k *api.Kit, conn proxmox.Connection) (map[string]string, error) {
	all, err := proxmox.Get[[]struct{ Node, Status string }](ctx, k.Proxmox, conn, "/nodes")
	out := map[string]string{}
	for _, n := range all {
		out[n.Node] = n.Status
	}
	return out, err
}

// latest finds the run that made templates last.
func latest(c *api.Call) (string, error) {
	var id string
	err := c.DB.QueryRow(c.Context(), `SELECT id FROM k8s_runs WHERE kind = $1 AND plan = to_jsonb($2::text) ORDER BY created_at DESC, id LIMIT 1`, templateRun, c.Param("connection")).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = refuse(http.StatusNotFound, "NOT_FOUND", "Nobody has made a template on this cluster yet")
	}
	return id, err
}

func showPrepare(c *api.Call) error {
	id, err := latest(c)
	if err != nil {
		return err
	}
	after, _ := strconv.Atoi(c.R.URL.Query().Get("after"))
	v, err := k8sruns.Of(c.Kit).Read(c.Context(), id, after)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{v})
}

// prepareOn lets the last run go on, takes it back, or stops it.
func prepareOn(c *api.Call) error {
	id, err := latest(c)
	if err != nil {
		return err
	}
	on, action, runs := authz.Connection(c.Param("connection")), c.Param("action"), k8sruns.Of(c.Kit)
	switch action {
	case "stop":
		err = runs.Stop(c.Context(), id)
	case "continue", "undo":
		right := map[string]string{"continue": "vm.create", "undo": "vm.delete"}[action]
		if err := c.Can(right, on); err != nil {
			return err
		}
		p, _, err := platformOf(c.Context(), c.DB, on.ID)
		if err != nil {
			return err
		}
		if p.Paused {
			return errPaused
		}
		if err := runs.GoOn(c, id, action == "undo"); errors.Is(err, k8sruns.ErrBusy) {
			return errBusyThere
		} else if err != nil {
			return err
		}
	default:
		return refuse(http.StatusNotFound, "NOT_FOUND", "Say continue, undo or stop")
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusAccepted, data{object{"run": id}})
}

// workshop is a run that makes templates.
type workshop struct {
	*k8sruns.Run
	platform
	conn      proxmox.Connection
	templates []template // of this run
}

func openWorkshop(r *k8sruns.Run) (*workshop, error) {
	w := &workshop{Run: r}
	var connection string
	if err := r.Plan(&connection); err != nil {
		return nil, err
	}
	var set bool
	var err error
	if w.platform, set, err = platformOf(r.Context(), r.DB, connection); err != nil {
		return nil, err
	}
	if !set {
		return nil, errors.New("The settings of this cluster are gone")
	}
	if w.Paused {
		return nil, errPaused
	}
	if w.conn, err = r.Loader.PVE(r.Context(), proxmox.System(authz.DefaultTenant), connection); err != nil {
		return nil, err
	}
	w.templates, err = templatesOf(r.Context(), r.DB, `WHERE run_id = $1`, r.ID)
	slices.SortFunc(w.templates, func(a, b template) int { return strings.Compare(a.Node, b.Node) })
	return w, err
}

func (w *workshop) maker() cloudimage.Maker {
	return cloudimage.Maker{Run: w.Run, Conn: w.conn, Pause: pause}
}

func makeTemplates(r *k8sruns.Run, step string) error {
	w, err := openWorkshop(r)
	if err != nil {
		return err
	}
	if step == stepCheck {
		return w.check()
	}
	for i := range w.templates {
		t := &w.templates[i]
		if t.State == ready { // it was sealed before the run stopped
			continue
		}
		if err := r.Check(); err != nil {
			return err
		}
		switch step {
		case stepImage:
			err = w.maker().Image(t.Node, w.Images)
		case stepMachine:
			err = w.machine(t)
		case stepTry:
			err = w.try(t)
		case stepSeal:
			err = w.seal(t)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", t.Node, err)
		}
	}
	if step == stepSeal {
		return w.replace()
	}
	return nil
}

// check looks for everything that would stop the work later.
func (w *workshop) check() error {
	ctx := w.Context()
	if err := w.stands(ctx, w.Kit, w.conn); err != nil {
		return err
	}
	if on, err := firewallOn(ctx, w.Kit, w.conn); err != nil {
		return err
	} else if !on {
		return errors.New("The firewall of the cluster is off, so nothing would hold the machines of balancers back")
	}
	up, err := online(ctx, w.Kit, w.conn)
	if err != nil {
		return err
	}
	for _, t := range w.templates {
		if !up[t.Node] {
			return fmt.Errorf("%s is off. Switch it on, or take it from the nodes for balancers", t.Node)
		}
		bridges, err := proxmox.Get[[]struct{ Iface string }](ctx, w.Proxmox, w.conn, "/nodes/"+proxmox.Escape(t.Node)+"/network?type=any_bridge")
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(bridges, func(b struct{ Iface string }) bool { return b.Iface == w.Network.Bridge }) {
			return fmt.Errorf("%s does not have the network “%s”", t.Node, w.Network.Bridge)
		}
	}
	if err := w.rights(); err != nil {
		return err
	}
	if err := w.makePool(); err != nil {
		return err
	}
	// Writing and deleting a file proves the way into the node and to the storage.
	for _, t := range w.templates {
		if err := w.maker().Write(t.Node, w.Snippets, t.snippet(), "#cloud-config\n"); err != nil {
			return err
		}
		if err := w.maker().Remove(t.Node, w.Snippets, t.snippet()); err != nil {
			return err
		}
	}
	w.Say("Everything that is needed is there.")
	return nil
}

// machineRights are what the account of the connection needs on the machines.
var machineRights = []string{"VM.Allocate", "VM.Audit", "VM.Clone", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk", "VM.Config.HWType", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options", "VM.PowerMgmt"}

func (w *workshop) rights() error {
	version, err := proxmox.Get[struct{ Version string }](w.Context(), w.Proxmox, w.conn, "/version")
	if err != nil {
		return err
	}
	agent := "VM.GuestAgent.Unrestricted"
	if major, _, _ := strings.Cut(version.Version, "."); major == "7" || major == "8" {
		agent = "VM.Monitor" // before Proxmox VE 9
	}
	has := map[string]bool{}
	pool, storage := "/pool/"+w.Pool, "/storage/"+w.Storage
	for _, on := range []string{"/vms", pool, storage} {
		held, err := w.held(on)
		if err != nil {
			return err
		}
		for right := range held {
			if (on == storage) == strings.HasPrefix(right, "Datastore.") {
				has[right] = true
			}
		}
	}
	var missing []string
	for _, right := range append(slices.Clone(machineRights), agent, "Datastore.AllocateSpace") {
		if !has[right] {
			missing = append(missing, right)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("The account of the connection lacks %s. It needs the rights on machines on %s or /vms, and that on disks on %s. With an API token, check the rights of the token too", strings.Join(missing, ", "), pool, storage)
	}
	if missing, err = w.lacks(); err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("The account of the connection lacks %s. With an API token, check the rights of the token too", strings.Join(missing, ", "))
	}
	return nil
}

// held returns the rights of the account on a path.
func (w *workshop) held(on string) (map[string]any, error) {
	all, err := proxmox.Get[map[string]map[string]any](w.Context(), w.Proxmox, w.conn, "/access/permissions?"+proxmox.Form{{"path", on}}.Encode())
	return all[on], err
}

// lacks names the rights that are missing for the network that a template is made on, and
// for the files that it is made from.
func (w *workshop) lacks() (missing []string, err error) {
	need := func(on string, oneOf ...string) error {
		held, err := w.held(on)
		if err == nil && !slices.ContainsFunc(oneOf, func(right string) bool { _, has := held[right]; return has }) {
			missing = append(missing, oneOf[0]+" on "+on)
		}
		return err
	}
	vnets, err := proxmox.Get[[]struct{ VNet, Zone string }](w.Context(), w.Proxmox, w.conn, "/cluster/sdn/vnets?running=1")
	if err != nil {
		return nil, err
	}
	zone := "localnetwork" // where Proxmox counts the bridges of the nodes
	for _, v := range vnets {
		if v.VNet == w.Network.Bridge {
			zone = v.Zone
		}
	}
	network := "/sdn/zones/" + zone + "/" + w.Network.Bridge
	if w.Network.VLAN > 0 {
		network += "/" + strconv.Itoa(w.Network.VLAN)
	}
	if err := need(network, "SDN.Use"); err != nil {
		return nil, err
	}
	if err := need("/storage/"+w.Snippets, "Datastore.AllocateSpace", "Datastore.Allocate"); err != nil {
		return nil, err
	}
	all, err := w.held("/")
	if err != nil {
		return nil, err
	}
	_, audits := all["Sys.Audit"]
	_, modifies := all["Sys.Modify"]
	downloads := false
	for _, t := range w.templates {
		there, err := w.maker().Has(t.Node, w.Images)
		if err != nil {
			return nil, err
		}
		if there {
			continue
		}
		downloads = true
		if !audits || !modifies { // these two together are enough as well
			if err := need("/nodes/"+t.Node, "Sys.AccessNetwork"); err != nil {
				return nil, err
			}
		}
	}
	images := []string{"Datastore.AllocateTemplate"}
	if !downloads { // an image that is there is only read
		images = []string{"Datastore.Audit", "Datastore.AllocateSpace", "Datastore.Allocate"}
	}
	err = need("/storage/"+w.Images, images...)
	return missing, err
}

// makePool makes the resource pool, unless it is there.
func (w *workshop) makePool() error {
	all, err := proxmox.Get[[]struct{ PoolID string }](w.Context(), w.Proxmox, w.conn, "/pools")
	if err != nil || slices.ContainsFunc(all, func(p struct{ PoolID string }) bool { return p.PoolID == w.Pool }) {
		return err
	}
	_, err = w.Proxmox.PVE(w.Through(), w.conn, proxmox.Request{Method: http.MethodPost, Path: "/pools", Body: proxmox.Form{{"poolid", w.Pool}, {"comment", "The machines of ProxCenter's load balancers"}}})
	if err != nil && !strings.Contains(err.Error(), "already exists") {
		return fmt.Errorf("The pool “%s” could not be made: %w", w.Pool, err)
	}
	return nil
}

func (t *template) snippet() string {
	return "pxc-balancer-" + strings.ReplaceAll(t.uuid, "-", "") + ".yaml"
}

// made is the machine of a template, with all that is known of it.
func (t *template) made(conn proxmox.Connection) *marked.Machine {
	return &marked.Machine{Conn: conn, Kind: "qemu", Node: t.Node, Number: t.VMID, Name: t.Name, Identity: t.uuid, Mark: marked.Mark{Kind: marked.Template, Plan: t.ID, Run: t.run}}
}

func (w *workshop) box(t *template) (box, *filerestore.Agent) {
	agent := filerestore.NewAgent(w.Proxmox, w.conn, t.Node, t.VMID)
	return box{agent}, agent
}

// firstStart is what cloud-init reads besides the settings of Proxmox.
func (w *workshop) firstStart() (string, error) {
	var out lines
	out.add("#cloud-config")
	out.add("package_update: true")
	out.add("packages:")
	out.add("  - qemu-guest-agent")
	out.add("  - haproxy")
	out.add("  - keepalived")
	out.add("  - socat")
	if w.Proxy != "" {
		out.add("apt:")
		out.add("  http_proxy: %s", proxy(w.Proxy))
		out.add("  https_proxy: %s", proxy(w.Proxy))
	}
	out.add("runcmd:")
	out.add("  - systemctl enable --now qemu-guest-agent")
	return out.text.String(), out.err
}

// settled reads a machine once Proxmox is done with what it does to it. It is nil when
// there is none.
func settled(r *k8sruns.Run, m *marked.Machine) (config object, err error) {
	var failed error
	err = r.Until(patience, pause, "Proxmox was not done with the machine", func() (bool, error) {
		config, failed = m.Own(r.Context(), r.Proxmox)
		if failed != nil && !errors.Is(failed, marked.ErrForeign) && strings.Contains(failed.Error(), "still being made") {
			return false, nil
		}
		return failed != nil || !loose.Truthy(config["lock"]), nil
	})
	return config, errors.Join(err, failed)
}

// machine makes the machine of a template, starts it, and waits for its packages.
func (w *workshop) machine(t *template) error {
	m := t.made(w.conn)
	var config object
	if t.VMID != 0 {
		var err error
		if config, err = settled(w.Run, m); errors.Is(err, marked.ErrForeign) {
			w.Warn("Another machine has the number %d by now, so the template gets a new one.", t.VMID)
		} else if err != nil {
			return err
		}
	}
	if config == nil {
		if err := w.create(t, m); err != nil {
			return err
		}
	}
	if err := w.grow(t); err != nil {
		return err
	}
	if err := m.Start(w.Context(), w.Proxmox); err != nil {
		return err
	}
	b, agent := w.box(t)
	err := w.Until(patience, pause, fmt.Sprintf("The machine %d on %s did not reach the package server, so its guest agent did not answer", t.VMID, t.Node), func() (bool, error) { return agent.Ping(w.Context()) == nil, nil })
	if err != nil {
		if w.Check() != nil {
			return err
		}
		return fmt.Errorf("%w. Look at the network “%s”, set a proxy for apt, or name a template of your own", err, w.Network.Bridge)
	}
	var last error
	err = w.Until(patience, pause, "The first start did not end", func() (ok bool, err error) {
		ok, last = b.ready(w.Context())
		if errors.Is(last, errRefused) {
			return false, last
		}
		return ok, nil
	})
	if err != nil {
		return errors.Join(err, last)
	}
	w.Say("The machine %d on %s has its packages.", t.VMID, t.Node)
	return nil
}

func (w *workshop) create(t *template, m *marked.Machine) error {
	first, err := w.firstStart()
	if err != nil {
		return err
	}
	if err := w.maker().Write(t.Node, w.Snippets, t.snippet(), first); err != nil {
		return err
	}
	card := "virtio,bridge=" + w.Network.Bridge
	if w.Network.VLAN > 0 {
		card += ",tag=" + strconv.Itoa(w.Network.VLAN)
	}
	way := "ip=dhcp"
	if w.Network.Address.IsValid() {
		way = "ip=" + w.Network.Address.String() + ",gw=" + w.Network.Gateway.String()
	}
	ask := func() (string, error) {
		form := proxmox.Form{
			{"vmid", strconv.Itoa(m.Number)}, {"name", t.Name}, {"pool", w.Pool}, {"tags", m.Mark.Tag()},
			{"description", m.Mark.Notes("ProxCenter clones the machines of load balancers from this template. A new one replaces it.", "")},
			{"smbios1", "uuid=" + t.uuid}, {"ostype", "l26"}, {"cores", "2"}, {"sockets", "1"}, {"cpu", "x86-64-v2-AES"}, {"memory", "2048"},
			{"scsihw", "virtio-scsi-single"}, {"scsi0", w.Storage + ":0,import-from=" + cloudimage.Volume(w.Images) + ",discard=on,iothread=1"}, {"ide2", w.Storage + ":cloudinit"}, {"boot", "order=scsi0"},
			{"serial0", "socket"}, {"vga", "serial0"}, {"agent", "enabled=1"}, {"onboot", "0"}, {"net0", card}, {"ipconfig0", way}, {"ciupgrade", "1"}, {"cicustom", "vendor=" + w.Snippets + ":snippets/" + t.snippet()},
		}
		if len(w.Network.DNS) > 0 {
			var servers []string
			for _, a := range w.Network.DNS {
				servers = append(servers, a.String())
			}
			form.Add("nameserver", strings.Join(servers, " "))
		}
		raw, err := w.Proxmox.PVE(w.Through(), w.conn, proxmox.Request{Method: http.MethodPost, Path: "/nodes/" + proxmox.Escape(t.Node) + "/qemu", Body: form})
		var task string
		if err == nil {
			_ = json.Unmarshal(raw, &task)
		}
		return task, err
	}
	task, made, err := m.Make(w.Context(), w.Proxmox, w.First, "qmcreate", 0, func(number int) error {
		t.VMID = number
		_, err := w.DB.Exec(w.Through(), `UPDATE balancer_templates SET vmid = $2 WHERE id = $1`, t.ID, number)
		return err
	}, ask)
	if err != nil && !made {
		return err
	}
	if err != nil {
		w.Warn("Proxmox did not answer whether it makes the machine %d. Looking for it.", t.VMID)
	} else if err := marked.Wait(w.Context(), w.Proxmox, w.conn, t.Node, task); err != nil {
		return err
	}
	config, err := settled(w.Run, m)
	if err != nil {
		return err
	}
	if config == nil {
		return errors.New("Proxmox did not make the machine")
	}
	if loose.Text(config["scsi0"]) == "" { // its creation broke off
		return errors.Join(fmt.Errorf("The machine %d has no disk, so it was deleted", t.VMID), m.Remove(w.Context(), w.Proxmox, true))
	}
	w.Say("Made the machine %d on %s.", t.VMID, t.Node)
	return nil
}

// grow gives the disk its size. Asking twice for the same one does nothing.
func (w *workshop) grow(t *template) error {
	raw, err := w.Proxmox.PVE(w.Through(), w.conn, proxmox.Request{Method: http.MethodPut, Path: fmt.Sprintf("/nodes/%s/qemu/%d/resize", proxmox.Escape(t.Node), t.VMID), Body: proxmox.Form{{"disk", "scsi0"}, {"size", templateDisk}}})
	if err != nil {
		return err
	}
	return w.wait(t.Node, raw)
}

func (w *workshop) wait(node string, raw json.RawMessage) error {
	var task string
	if _ = json.Unmarshal(raw, &task); task == "" {
		return nil
	}
	return marked.Wait(w.Context(), w.Proxmox, w.conn, node, task)
}

// sealed remembers that a machine was made ready, because its agent answers no more then.
func sealed(t *template) string { return "sealed-" + t.ID }

// try lets the programs of a machine read one configuration of every kind.
func (w *workshop) try(t *template) error {
	var done bool
	if w.Kept(sealed(t), &done) {
		return nil
	}
	if _, err := w.ours(t); err != nil {
		return err
	}
	b, agent := w.box(t)
	if err := b.prepare(w.Through()); err != nil {
		return err
	}
	if err := b.try(w.Through()); err != nil {
		return err
	}
	versions, err := b.versions(w.Through())
	if err != nil {
		return err
	}
	if err := agent.Close(w.Through()); err != nil {
		return err
	}
	if _, err := w.DB.Exec(w.Through(), `UPDATE balancer_templates SET versions = $2 WHERE id = $1`, t.ID, versions); err != nil {
		return err
	}
	w.Say("HAProxy %s and keepalived %s on %s read our files.", versions["haproxy"], versions["keepalived"], t.Node)
	return nil
}

// ours reads the configuration of a machine that must be there and be the one we made.
func (w *workshop) ours(t *template) (object, error) {
	m := t.made(w.conn)
	config, err := m.Own(w.Context(), w.Proxmox)
	if err == nil && config == nil {
		err = fmt.Errorf("The machine %d is gone", t.VMID)
	}
	t.Node = m.Node
	return config, err
}

// seal takes away what belongs to one machine alone, and makes it a template.
func (w *workshop) seal(t *template) error {
	config, err := w.ours(t)
	if err != nil {
		return err
	}
	m := t.made(w.conn)
	var done bool
	if !w.Kept(sealed(t), &done) {
		b, _ := w.box(t)
		if err := b.seal(w.Through()); err != nil {
			return err
		}
		if err := w.Keep(sealed(t), true); err != nil {
			return err
		}
	}
	if !isOn(config["template"]) {
		if err := m.ShutDown(w.Context(), w.Proxmox, 2*time.Minute); err != nil {
			return err
		}
		gone := []string{"net0", "ipconfig0", "nameserver", "cicustom"}
		left := func(config map[string]any) (out []string) {
			for _, key := range gone {
				if _, there := config[key]; there {
					out = append(out, key)
				}
			}
			return out
		}
		form := proxmox.Form{{"ciupgrade", "0"}}
		if keys := left(config); len(keys) > 0 {
			form.Add("delete", strings.Join(keys, ","))
		}
		if err := m.Write(w.Context(), w.Proxmox, form, func(config map[string]any) bool { return len(left(config)) == 0 && !isOn(config["ciupgrade"]) }); err != nil {
			return err
		}
	}
	if err := w.maker().Remove(t.Node, w.Snippets, t.snippet()); err != nil {
		return err
	}
	if err := w.convert(t, m); err != nil {
		return err
	}
	if _, err := w.DB.Exec(w.Through(), `UPDATE balancer_templates SET state = 'ready', node = $2, made_at = $3 WHERE id = $1`, t.ID, t.Node, now()); err != nil {
		return err
	}
	t.State = ready
	w.Say("The template %d on %s is ready.", t.VMID, t.Node)
	return nil
}

// convert makes a machine that is off a template.
func (w *workshop) convert(t *template, m *marked.Machine) error {
	is := func() (bool, error) {
		config, err := m.Own(w.Context(), w.Proxmox)
		return isOn(config["template"]), err
	}
	if already, err := is(); already || err != nil {
		return err
	}
	raw, err := w.Proxmox.PVE(w.Through(), w.conn, proxmox.Request{Method: http.MethodPost, Path: fmt.Sprintf("/nodes/%s/qemu/%d/template", proxmox.Escape(t.Node), t.VMID), Body: proxmox.Form{}})
	if err != nil && !proxmox.MaybeDone(err) {
		return err
	}
	if err == nil {
		if err := w.wait(t.Node, raw); err != nil {
			return err
		}
	}
	return w.Until(2*time.Minute, pause, "Proxmox did not make a template of the machine", is)
}

// replace deletes the templates of earlier runs. A machine that is not provably ours, or that
// Proxmox does not delete now, stays and is named, and the next run tries again.
func (w *workshop) replace() error {
	before, err := templatesOf(w.Through(), w.DB, `WHERE connection_id = $1 AND ours AND run_id <> $2`, w.conn.ID, w.ID)
	if err != nil {
		return err
	}
	for _, t := range before {
		if _, err := w.DB.Exec(w.Through(), `UPDATE balancer_templates SET state = 'old' WHERE id = $1`, t.ID); err != nil {
			return err
		}
		if err := w.scrap(&t); err != nil {
			w.Warn("The template %d before this one stays on %s: %s", t.VMID, t.Node, err)
		}
	}
	return nil
}

// scrap deletes the machine of a template, its file on the node and its row.
func (w *workshop) scrap(t *template) error {
	if t.VMID != 0 {
		if err := t.made(w.conn).Remove(w.Through(), w.Proxmox, true); err != nil {
			return err
		}
		w.Say("Deleted the machine %d.", t.VMID)
	}
	if t.State != ready {
		if err := w.maker().Remove(t.Node, w.Snippets, t.snippet()); err != nil {
			return err
		}
	}
	_, err := w.DB.Exec(w.Through(), `DELETE FROM balancer_templates WHERE id = $1`, t.ID)
	return err
}

// undoTemplates deletes the machines that the run made and did not finish. The image and the pool
// stay, because others use them.
func undoTemplates(r *k8sruns.Run, step string) error {
	if step != stepMachine && step != stepCheck {
		return nil
	}
	w, err := openWorkshop(r)
	if err != nil {
		return err
	}
	for i := range w.templates {
		if t := &w.templates[i]; t.State != ready {
			if err := w.scrap(t); err != nil {
				return fmt.Errorf("%s: %w", t.Node, err)
			}
		}
	}
	return nil
}
