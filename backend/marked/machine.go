package marked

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

	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked/known"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type object = map[string]any

// Tests make these shorter.
var (
	Every = 5 * time.Second // how often a task or a machine is looked at
	Agile = 3 * time.Minute // how much longer a guest agent may take than the machine
)

const longTask = 24 * time.Hour // a backup or a restore

var shortTask = 15 * time.Minute

// ErrForeign means that the machine with the number is not the one the server
// made. It was left alone.
var ErrForeign = errors.New("The machine with this number does not carry the mark, so it was not touched")

// Machine is one that the server made, or is about to make.
type Machine struct {
	Conn       proxmox.Connection
	Kind, Node string
	Number     int
	Mark       Mark
	// Name and Identity are compared as well when they are known, see Own.
	Name, Identity string
}

func (m Machine) path(rest string) string {
	return "/nodes/" + proxmox.Escape(m.Node) + "/" + m.Kind + "/" + strconv.Itoa(m.Number) + rest
}

// Config reads the configuration of the machine. It is nil when the node does
// not have the machine.
func (m Machine) Config(ctx context.Context, p *proxmox.Client) (map[string]any, error) {
	config, err := proxmox.Get[object](ctx, p, m.Conn, m.path("/config"))
	if guests.IsGone(err) {
		return nil, nil
	}
	if err == nil && config == nil {
		err = errors.New("the node shows no configuration")
	}
	return config, err
}

// ErrBeingMade is that Proxmox still works on a machine, so nobody knows yet whether it is
// ours.
var ErrBeingMade = errors.New("the machine is still being made")

type beingMade string

func (e beingMade) Error() string        { return string(e) }
func (e beingMade) Is(target error) bool { return target == ErrBeingMade }

// Own reads the configuration of the machine and makes sure that it carries the
// mark, and that it has the name and the identity that are known of it. The machine may have moved to another node: then m.Node is set.
func (m *Machine) Own(ctx context.Context, p *proxmox.Client) (config map[string]any, err error) {
	if config, err = m.Config(ctx, p); err != nil {
		return nil, err
	}
	if config == nil {
		node, err := guests.Locate(ctx, p, m.Conn, m.Kind, strconv.Itoa(m.Number))
		if err != nil || node == "" || node == m.Node {
			return nil, err
		}
		m.Node = node
		if config, err = m.Config(ctx, p); err != nil || config == nil {
			return nil, err
		}
	}
	if m.Mark.On(config["description"]) {
		if m.Name != "" && loose.Text(config[nameKey(m.Kind)]) != m.Name || m.Identity != "" && !Same(strings.ToLower(m.Identity), Identity(config)) {
			return nil, ErrForeign
		}
		return config, nil
	}
	if lock := config["lock"]; loose.Truthy(lock) {
		return nil, beingMade(fmt.Sprintf("Machine %d is still being made (%s)", m.Number, loose.Text(lock)))
	}
	return nil, ErrForeign
}

// send sends a change once and returns its task.
func send(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, method, path string, form proxmox.Form) (task string, err error) {
	r := proxmox.Request{Method: method, Path: path}
	if form != nil {
		r.Body = form
	}
	raw, err := p.PVE(ctx, conn, r)
	if err == nil {
		_ = json.Unmarshal(raw, &task)
	}
	return task, err
}

// Tasks are the tasks of one kind that a node knows for a guest.
type Tasks struct {
	conn       proxmox.Connection
	node, kind string
	number     int
	known      map[string]bool
}

// TasksOf lists them before a request, so that the one the request starts can be
// told from them if its answer is lost.
func TasksOf(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node, kind string, number int) (*Tasks, error) {
	t := &Tasks{conn: conn, node: node, kind: kind, number: number, known: map[string]bool{}}
	all, err := t.list(ctx, p)
	for _, id := range all {
		t.known[id] = true
	}
	return t, err
}

func (t *Tasks) list(ctx context.Context, p *proxmox.Client) (out []string, err error) {
	rows, err := proxmox.Get[[]object](ctx, p, t.conn, fmt.Sprintf("/nodes/%s/tasks?source=all&limit=200&typefilter=%s&vmid=%d", proxmox.Escape(t.node), t.kind, t.number))
	for _, row := range rows {
		if row["type"] == t.kind && loose.Text(row["id"]) == strconv.Itoa(t.number) {
			out = append(out, loose.Text(row["upid"]))
		}
	}
	return out, err
}

// New looks for a task that was not there before. It is "" when the node has
// none.
func (t *Tasks) New(ctx context.Context, p *proxmox.Client) (string, error) {
	var failed error
	for range 4 {
		all, err := t.list(ctx, p)
		failed = err
		for _, id := range all {
			if !t.known[id] {
				return id, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(Every):
		}
	}
	return "", failed
}

// Wait waits for a long task. A task that ended with warnings counts as done:
// the caller looks at the result.
func Wait(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node, task string) error {
	return p.WaitForTask(ctx, conn, node, task, proxmox.TaskWait{Timeout: longTask, Interval: Every, AcceptWarnings: true})
}

// Runs reports whether a task still runs.
func Runs(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node, task string) (bool, error) {
	if on := proxmox.TaskNode(task); on != "" {
		node = on
	}
	state, err := proxmox.Get[object](ctx, p, conn, "/nodes/"+proxmox.Escape(node)+"/tasks/"+proxmox.Escape(task)+"/status")
	if err != nil && !proxmox.MaybeDone(err) && strings.Contains(err.Error(), "no such task") {
		return false, nil // Proxmox forgets only what is over
	}
	return state["status"] == "running", err
}

func taken(err error) bool {
	return err != nil && !proxmox.MaybeDone(err) && (strings.Contains(err.Error(), "already exists") || strings.Contains(err.Error(), "already in use"))
}

func usedUp(err error) bool {
	return err != nil && !proxmox.MaybeDone(err) && strings.Contains(err.Error(), "was used before")
}

const (
	mostTries   = 100
	mostRetired = 5000 // numbers that nobody gets any more, see Retired
)

// Free returns the first free number of a cluster from first on.
func Free(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, first int) (int, error) {
	rows, err := proxmox.Get[[]object](ctx, p, conn, "/cluster/resources?type=vm")
	if err != nil {
		return 0, err
	}
	used := map[string]bool{}
	for _, row := range rows {
		used[loose.Text(row["vmid"])] = true
	}
	tries, retired, jumped := 0, 0, false
	for n := first; tries < mostTries && retired < mostRetired; n++ {
		if used[strconv.Itoa(n)] {
			continue
		}
		switch is, err := Ask(ctx, p, conn, n); {
		case err != nil:
			return 0, err
		case is == Vacant:
			return n, nil
		case is == Retired:
			retired++
		case is == Outside:
			// The cluster offers one in its range, which may begin further up.
			offered, err := proxmox.Get[any](ctx, p, conn, "/cluster/nextid")
			if err != nil {
				return 0, err
			}
			next, _ := strconv.Atoi(loose.Text(offered))
			if next <= n || jumped {
				return 0, fmt.Errorf("There is no free number from %d on: the cluster keeps new guests to a range, see its option next-id. Choose a first number in that range", first)
			}
			n, jumped = next-1, true
		default: // the list has only what the token may see
			tries++
		}
	}
	return 0, fmt.Errorf("There is no free number from %d on", first)
}

// Restoration is a backup that becomes a machine.
type Restoration struct {
	Archive, Storage string
	Name             string // "" for the one in the backup
	Notes, Tags      string // Notes with the mark
	Fresh            bool   // new addresses on its cards
}

// Make chooses a free number and asks for something under it. Before each try,
// about stores the number, so that a server that stops in between knows what to
// look for. kind and of are the kind of the task and the number it names, which
// is that of the source for a clone and 0 for the new one. made is false when it
// is sure that nothing was made.
func (m *Machine) Make(ctx context.Context, p *proxmox.Client, first int, kind string, of int, about func(number int) error, ask func() (string, error)) (task string, made bool, err error) {
	for next, tries := first, 1; ; next, tries = m.Number+1, tries+1 {
		if m.Number, err = Free(ctx, p, m.Conn, next); err != nil {
			return "", false, err
		}
		number := of
		if number == 0 {
			number = m.Number
		}
		before, err := TasksOf(ctx, p, m.Conn, m.Node, kind, number)
		if err != nil {
			return "", false, err
		}
		if err = about(m.Number); err != nil {
			return "", false, err
		}
		switch task, err = ask(); {
		case err == nil:
			return task, true, nil
		case (taken(err) || usedUp(err)) && tries < mostTries:
			continue // somebody was faster
		case !proxmox.MaybeDone(err):
			return "", false, err
		}
		found, look := before.New(ctx, p)
		if found != "" {
			return found, true, nil
		}
		return "", true, errors.Join(err, look)
	}
}

// Restore starts a restore into the machine. It never overwrites one.
func (m Machine) Restore(ctx context.Context, p *proxmox.Client, r Restoration) (task string, err error) {
	form := proxmox.Form{{"vmid", strconv.Itoa(m.Number)}, {"storage", r.Storage}}
	if m.Kind == "lxc" {
		form = append(form, [2]string{"ostemplate", r.Archive}, [2]string{"restore", "1"})
	} else {
		form.Add("archive", r.Archive)
	}
	if r.Fresh {
		form.Add("unique", "1")
	}
	if r.Name != "" {
		form.Add(nameKey(m.Kind), r.Name)
	}
	form = append(form, [2]string{"onboot", "0"}, [2]string{"protection", "0"}, [2]string{"tags", r.Tags}, [2]string{"description", r.Notes})
	return send(ctx, p, m.Conn, http.MethodPost, "/nodes/"+proxmox.Escape(m.Node)+"/"+m.Kind, form)
}

// RestoreTask is the kind of the task of a restore.
func RestoreTask(kind string) string {
	if kind == "lxc" {
		return "vzrestore"
	}
	return "qmrestore"
}

// CloneTask is the kind of the task of a clone.
func CloneTask(kind string) string {
	if kind == "lxc" {
		return "vzclone"
	}
	return "qmclone"
}

// NameIn is the name of a guest in its configuration.
func NameIn(kind string, config map[string]any) string {
	name, _ := config[nameKey(kind)].(string)
	return name
}

func nameKey(kind string) string {
	if kind == "lxc" {
		return "hostname"
	}
	return "name"
}

// Clone starts a full copy of a machine that is off into this one, on the same
// node.
func (m Machine) Clone(ctx context.Context, p *proxmox.Client, from int, name, notes string) (task string, err error) {
	return send(ctx, p, m.Conn, http.MethodPost, "/nodes/"+proxmox.Escape(m.Node)+"/"+m.Kind+"/"+strconv.Itoa(from)+"/clone",
		proxmox.Form{{"newid", strconv.Itoa(m.Number)}, {"full", "1"}, {nameKey(m.Kind), name}, {"description", notes}})
}

// Write changes the configuration of the machine, if it carries the mark, and
// reads it again. ok tells whether the change is there.
func (m *Machine) Write(ctx context.Context, p *proxmox.Client, form proxmox.Form, ok func(config map[string]any) bool) error {
	config, err := m.Own(ctx, p)
	if err != nil {
		return err
	}
	if config == nil {
		return fmt.Errorf("Machine %d is not there", m.Number)
	}
	if ok(config) {
		return nil
	}
	return m.write(ctx, p, form, ok)
}

func (m Machine) write(ctx context.Context, p *proxmox.Client, form proxmox.Form, ok func(config map[string]any) bool) error {
	_, running, failed := p.WriteGuestConfig(ctx, m.Conn, m.Kind, m.Node, strconv.Itoa(m.Number), form)
	if failed != nil && !proxmox.MaybeDone(failed) {
		return failed
	}
	config, err := m.Config(ctx, p)
	switch {
	case err != nil:
		return errors.Join(failed, err)
	case config != nil && ok(config):
		return nil
	case failed != nil:
		return failed
	case running:
		return fmt.Errorf("Proxmox is still changing machine %d", m.Number)
	}
	return fmt.Errorf("Machine %d did not take its new settings", m.Number)
}

// Calm makes sure that the machine does not start by itself and that no disc is
// in its drives, because the other side does not have them.
func (m *Machine) Calm(ctx context.Context, p *proxmox.Client) error {
	config, err := m.Own(ctx, p)
	if err != nil {
		return err
	}
	if config == nil {
		return fmt.Errorf("Machine %d is not there", m.Number)
	}
	discs := func(config object) (out []string) {
		for _, key := range keys(config) {
			o := options(loose.Text(config[key]))
			if m.Kind == "qemu" && isDrive(key) && o["media"] == "cdrom" && o[""] != "none" && !strings.Contains(o[""], "cloudinit") {
				out = append(out, key)
			}
		}
		return out
	}
	form := proxmox.Form{{"onboot", "0"}}
	for _, key := range discs(config) {
		form.Add(key, "none,media=cdrom")
	}
	return m.Write(ctx, p, form, func(config object) bool { return !isOn(config["onboot"]) && len(discs(config)) == 0 })
}

// Cards lists the network cards of a configuration.
func Cards(config map[string]any) []string { return known.Cards(config) }

// Unplug takes out all network cards.
func (m *Machine) Unplug(ctx context.Context, p *proxmox.Client) error {
	config, err := m.Own(ctx, p)
	if err != nil {
		return err
	}
	return m.Write(ctx, p, proxmox.Form{{"delete", strings.Join(Cards(config), ",")}}, func(config object) bool { return len(Cards(config)) == 0 })
}

// Untie takes out what ties the machine to its node, see Ties, and returns what
// that was.
func (m *Machine) Untie(ctx context.Context, p *proxmox.Client) ([]string, error) {
	config, err := m.Own(ctx, p)
	if err != nil {
		return nil, err
	}
	if raw := Raw(config); raw != "" {
		return nil, fmt.Errorf("Machine %d has the setting “%s”, which may tie it to its node or a network and can only be changed on the node, so it was not started", m.Number, raw)
	}
	ties := Ties(m.Kind, config)
	return ties, m.Write(ctx, p, proxmox.Form{{"delete", strings.Join(ties, ",")}}, func(config object) bool { return len(Ties(m.Kind, config)) == 0 })
}

// Rewire changes the network cards of a configuration. to returns the bridge for
// a card, or "" for one that stays, and the VLAN: 0 for none, and less to keep
// the one it has.
func Rewire(config map[string]any, to func(bridge string) (bridge2 string, tag int)) (form proxmox.Form) {
	for _, key := range Cards(config) {
		line := loose.Text(config[key])
		bridge, tag := to(options(line)["bridge"])
		if bridge == "" {
			continue
		}
		var parts []string
		for part := range strings.SplitSeq(line, ",") {
			switch name, _, _ := strings.Cut(part, "="); name {
			case "tag", "trunks":
				if tag < 0 {
					parts = append(parts, part)
				}
			case "bridge":
				parts = append(parts, "bridge="+bridge)
			default:
				parts = append(parts, part)
			}
		}
		if tag > 0 {
			parts = append(parts, "tag="+strconv.Itoa(tag))
		}
		if next := strings.Join(parts, ","); next != line {
			form.Add(key, next)
		}
	}
	return form
}

// Bridge returns the bridge of a network card.
func Bridge(card any) string { return options(loose.Text(card))["bridge"] }

// State returns "running", "stopped" or another state of Proxmox.
func (m Machine) State(ctx context.Context, p *proxmox.Client) (string, error) {
	now, err := proxmox.Get[object](ctx, p, m.Conn, m.path("/status/current"))
	return loose.Text(now["status"]), err
}

// power sends a power action and waits until the machine has the state.
func (m Machine) power(ctx context.Context, p *proxmox.Client, action, want string, form proxmox.Form, within time.Duration) error {
	state, err := m.State(ctx, p)
	if err != nil || state == want {
		return err
	}
	task, failed := send(ctx, p, m.Conn, http.MethodPost, m.path("/status/"+action), form)
	if failed != nil && !proxmox.MaybeDone(failed) {
		return failed
	}
	if failed == nil {
		failed = p.WaitForTask(ctx, m.Conn, m.Node, task, proxmox.TaskWait{Timeout: within, Interval: Every, AcceptWarnings: true})
	}
	// The state counts, whatever the task says. Proxmox needs a moment to show it.
	for range 3 {
		if state, err = m.State(ctx, p); err == nil && state == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(Every):
		}
	}
	if failed == nil && err == nil {
		failed = fmt.Errorf("Machine %d is %s", m.Number, state)
	}
	return errors.Join(failed, err)
}

// Start starts the machine and returns once it runs. The caller has made sure
// that it is the right one.
func (m Machine) Start(ctx context.Context, p *proxmox.Client) error {
	return m.power(ctx, p, "start", "running", proxmox.Form{}, shortTask)
}

// ShutDown asks the system of the machine to stop, and never forces it.
func (m Machine) ShutDown(ctx context.Context, p *proxmox.Client, patience time.Duration) error {
	return m.power(ctx, p, "shutdown", "stopped", proxmox.Form{{"timeout", strconv.Itoa(int(patience.Seconds()))}, {"forceStop", "0"}}, patience+time.Minute)
}

// Stop switches the machine off at once, if it carries the mark. It is for one that keeps
// nothing, and that is about to go.
func (m *Machine) Stop(ctx context.Context, p *proxmox.Client) error {
	config, err := m.Own(ctx, p)
	if err != nil || config == nil {
		return err
	}
	return m.power(ctx, p, "stop", "stopped", proxmox.Form{}, shortTask)
}

// How a machine showed that it runs.
const (
	Agent = "agent" // its guest agent answered
	Ran   = "ran"   // it did not stop for the time asked for
)

// Prove watches a machine that was started. note says what a person should know
// about the proof.
func (m Machine) Prove(ctx context.Context, p *proxmox.Client, settle time.Duration) (proof, note string, err error) {
	config, err := m.Config(ctx, p)
	if err != nil {
		return "", "", err
	}
	agent := options(loose.Text(config["agent"]))
	hasAgent := m.Kind == "qemu" && (isOn(agent[""]) || isOn(agent["enabled"]))
	patience := settle
	if hasAgent { // its system may need longer until the agent runs
		patience += Agile
	}
	var unread error
	for start := time.Now(); ; {
		now, err := proxmox.Get[object](ctx, p, m.Conn, m.path("/status/current"))
		up := time.Since(start)
		if unread = err; err == nil {
			if now["status"] != "running" {
				return "", "", fmt.Errorf("It stopped by itself after %d seconds", int(up.Seconds()))
			}
			if q := loose.Text(now["qmpstatus"]); slices.Contains([]string{"io-error", "internal-error", "guest-panicked"}, q) {
				return "", "", errors.New("It runs, but its system does not (" + q + ")")
			}
			if hasAgent {
				if _, err := send(ctx, p, m.Conn, http.MethodPost, m.path("/agent/ping"), proxmox.Form{}); err == nil {
					return Agent, "", nil
				}
			}
		}
		if up >= patience {
			if unread != nil {
				return "", "", unread
			}
			if hasAgent {
				note = "Its guest agent did not answer."
			}
			return Ran, note, nil
		}
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(min(Every, max(patience-up, time.Millisecond))):
		}
	}
}

// Remove deletes the machine with its disks if it carries the mark. mayStop
// allows to switch it off for this, for a machine that the server itself
// started. It returns nil once the machine is gone, and ErrForeign when another
// one has the number.
func (m *Machine) Remove(ctx context.Context, p *proxmox.Client, mayStop bool) error {
	config, err := m.Own(ctx, p)
	if err != nil || config == nil {
		return err
	}
	if lock := config["lock"]; loose.Truthy(lock) {
		return fmt.Errorf("Machine %d is locked (%s)", m.Number, loose.Text(lock))
	}
	state, err := m.State(ctx, p)
	if err != nil {
		return err
	}
	if state != "stopped" {
		if !mayStop {
			return fmt.Errorf("Machine %d is %s, so it was not deleted", m.Number, state)
		}
		if err := m.power(ctx, p, "stop", "stopped", proxmox.Form{}, shortTask); err != nil {
			return err
		}
		if config, err = m.Own(ctx, p); err != nil || config == nil {
			return err
		}
	}
	// Without purge Proxmox refuses what is under high availability. Without
	// destroy-unreferenced-disks it leaves disks of another cluster alone.
	task, failed := send(ctx, p, m.Conn, http.MethodDelete, m.path(""), nil)
	if failed != nil && !proxmox.MaybeDone(failed) {
		return failed
	}
	if failed == nil {
		failed = p.WaitForTask(ctx, m.Conn, m.Node, task, proxmox.TaskWait{Timeout: shortTask, Interval: Every, AcceptWarnings: true})
	}
	if config, err = m.Config(ctx, p); err == nil && config == nil {
		return nil
	}
	return cmpErr(failed, err, fmt.Errorf("Machine %d is still there", m.Number))
}

func cmpErr(all ...error) error {
	for _, err := range all {
		if err != nil {
			return err
		}
	}
	return nil
}
