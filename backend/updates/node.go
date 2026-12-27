package updates

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/balance"
	"github.com/fakebizprez/proxcenter-go/backend/ceph"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// one does what is left to do on a node. Each step looks at how things are
// before it changes them, so it can begin again after it failed halfway.
func (j *job) one(ctx context.Context, n *stop) error {
	if n.State == empty { // somebody said to go on
		if err := j.enter(ctx, n, settling); err != nil {
			return err
		}
	}
	if n.State == next {
		if err := j.enter(ctx, n, checking); err != nil {
			return err
		}
	}
	for {
		var (
			to  string
			err error
		)
		switch n.State {
		case checking:
			to, err = j.check(ctx, n)
		case emptying:
			to, err = j.clear(ctx, n)
		case updating:
			to, err = j.install(ctx, n)
		case restarting:
			to, err = j.restart(ctx, n)
		case settling:
			to, err = j.settle(ctx, n)
		case returning:
			to, err = j.bring(ctx, n)
		case empty:
			return pause{n.Name + " is empty and will stay so. Continue when the work on it is done."}
		case finished, current:
			return nil
		default:
			return fmt.Errorf("node %s is in a step this server does not know", n.Name)
		}
		if err != nil {
			return err
		}
		if err := j.enter(ctx, n, to); err != nil {
			return err
		}
	}
}

func (j *job) enter(ctx context.Context, n *stop, state string) error {
	n.State = state
	return j.save(ctx)
}

// check looks whether the cluster can do without the node now, and whether it
// needs anything.
func (j *job) check(ctx context.Context, n *stop) (string, error) {
	v, err := j.look(ctx, j.conn)
	if err != nil {
		return "", err
	}
	if !v.quorate {
		return "", errors.New("the cluster has no majority")
	}
	for _, other := range v.nodes {
		switch {
		case !other.online:
			return "", fmt.Errorf("node %s is offline", other.name)
		case other.maintenance && !(other.name == n.Name && n.Maintenance):
			return "", fmt.Errorf("node %s is already in maintenance", other.name)
		}
	}
	me := v.node(n.Name)
	if me == nil {
		return "", fmt.Errorf("the cluster has no node %s any more", n.Name)
	}
	mine, err := j.inCeph(ctx, j.conn, v, n.Name)
	if err != nil {
		return "", err
	}
	n.Ceph = len(mine.osds) > 0
	if n.Ceph {
		why, err := j.whole(ctx, j.conn)
		if err != nil {
			return "", err
		}
		if why != "" {
			return "", errors.New(why)
		}
	}
	// The first command also makes sure that the right machine answers.
	if _, err := j.shell(ctx, j.conn, n.Name, true, nodessh.Command{Op: nodessh.OpTest, Line: nodessh.EchoOKCommand}); err != nil {
		return "", fmt.Errorf("node %s cannot be reached over SSH: %w", n.Name, err)
	}
	if j.Kind == emptied {
		return emptying, nil
	}
	now, err := j.progress(ctx, j.conn, n.Name)
	if err != nil {
		return "", err
	}
	if now.status == "RUNNING" {
		return "", fmt.Errorf("node %s is already installing updates", n.Name)
	}
	if err := j.send(ctx, j.conn, n.Name, "/apt/update", nil, 10*time.Minute); err != nil {
		return "", fmt.Errorf("the list of packages of %s cannot be read anew: %w", n.Name, err)
	}
	packs, err := get[[]pack](ctx, j.runner, j.conn, at(n.Name, "/apt/update"))
	if err != nil {
		return "", err
	}
	if version := leap(packs); version != "" {
		return "", fmt.Errorf("the updates of %s bring Proxmox VE %s, a new main version. That needs Proxmox's own guide", n.Name, version)
	}
	n.Packages, n.Before = len(packs), j.version(ctx, j.conn, n.Name)
	if len(packs) == 0 && !(now.restart && j.Choices.Restart) {
		j.say(ctx, n.Name, "There is nothing to update.")
		return current, nil
	}
	if j.Choices.Restart {
		if err := j.mayBeOff(v, n.Name); err != nil {
			return "", err
		}
	}
	j.say(ctx, n.Name, "%d packages to update.", len(packs))
	return emptying, nil
}

// mayBeOff tells whether the others can do without the node.
func (j *job) mayBeOff(v *view, name string) error {
	switch {
	case v.without(name):
		return nil
	case v.ha:
		return fmt.Errorf("the cluster has no majority without %s, and high availability would then restart the other nodes too", name)
	case !j.Choices.Alone:
		return fmt.Errorf("the cluster has no majority without %s, so nothing can be started or changed while it restarts. Choose at the start that this is all right", name)
	}
	return nil
}

func (r *runner) version(ctx context.Context, conn proxmox.Connection, node string) string {
	v, err := get[tenant.Row](ctx, r, conn, at(node, "/version"))
	if err != nil || v["version"] == nil {
		return ""
	}
	return loose.Text(v["version"])
}

func called(name, vmid string) string { return fmt.Sprintf("“%s” (%s)", name, vmid) }

var unitOfGuest = regexp.MustCompile(`(?m)^(?:pve-container@)?(\d+)\.(?:scope|service)\s`)

// showsAll asks the node itself which guests run on it. Proxmox leaves those out
// of its lists that the connection may not see, and they would go down with the
// node.
func (j *job) showsAll(ctx context.Context, v *view, node string) error {
	out, err := j.shell(ctx, j.conn, node, true, nodessh.Command{Op: nodessh.OpGuests, Line: nodessh.GuestsCommand, AsAccount: true})
	if err != nil {
		return fmt.Errorf("%s does not say which guests run on it: %w", node, err)
	}
	for _, unit := range unitOfGuest.FindAllStringSubmatch(out, -1) {
		if !slices.ContainsFunc(v.on(node), func(g tenant.Row) bool { return loose.Text(g["vmid"]) == unit[1] }) {
			return fmt.Errorf("guest %s runs on %s, and Proxmox does not show it there. Either it is just moving, or the connection may not see it (VM.Audit on /vms and all below)", unit[1], node)
		}
	}
	return nil
}

// clear gets all guests off the node.
func (j *job) clear(ctx context.Context, n *stop) (string, error) {
	v, err := j.look(ctx, j.conn)
	if err != nil {
		return "", err
	}
	if err := j.showsAll(ctx, v, n.Name); err != nil {
		return "", err
	}
	moves, stuck, err := balance.Leaving(ctx, j.Kit, j.conn, n.Name)
	if err != nil {
		return "", err
	}
	underHA := map[string]bool{}
	for _, g := range v.on(n.Name) {
		underHA[loose.Text(g["vmid"])] = managed(g)
	}
	var cannot []string
	var off []guest
	for _, s := range stuck {
		if j.Choices.Off && !underHA[s.VMID] {
			g := guest{VMID: s.VMID, Name: s.Name, Kind: s.Kind}
			id, err := j.identity(ctx, n.Name, g)
			if err != nil {
				return "", err
			}
			if g.ID = id; id != "" {
				off = append(off, g)
				continue
			}
			s.Reason = "Nothing would tell it from another guest that gets its number. Shut it down by hand."
		}
		cannot = append(cannot, called(s.Name, s.VMID)+": "+s.Reason)
	}
	if len(cannot) > 0 {
		return "", fmt.Errorf("not every guest can leave %s, so nothing was moved. %s", n.Name, strings.Join(cannot, " "))
	}

	if v.ha && !v.node(n.Name).maintenance {
		n.Maintenance = true
		if err := j.save(ctx); err != nil {
			return "", err
		}
		j.say(ctx, n.Name, "Maintenance begins.")
		if err := j.setMaintenance(ctx, j.conn, n.Name, n.Name, true); err != nil {
			return "", fmt.Errorf("maintenance of %s could not begin: %w", n.Name, err)
		}
		// Without it, high availability could bring its guests back.
		if err := j.until(ctx, j.pace.silent, "high availability has not put "+n.Name+" into maintenance", func() (bool, error) {
			v, err := j.look(ctx, j.conn)
			return err == nil && v.node(n.Name) != nil && v.node(n.Name).maintenance, err
		}); err != nil {
			return "", err
		}
	}
	for _, m := range moves {
		if underHA[m.VMID] {
			continue
		}
		if err := j.move(ctx, n, guest{VMID: m.VMID, Name: m.Name, Kind: m.Kind, To: m.To}); err != nil {
			return "", err
		}
	}
	for _, g := range off {
		if mine, err := j.ours(ctx, n.Name, g); err != nil {
			return "", err
		} else if mine {
			return "", fmt.Errorf("this server itself runs in %s, so it cannot be shut down", called(g.Name, g.VMID))
		}
	}
	for _, g := range off {
		if err := j.shutdown(ctx, n, g); err != nil {
			return "", err
		}
	}
	// What is left belongs to high availability, or was started meanwhile.
	told := ""
	err = j.until(ctx, j.pace.away, "guests still run on "+n.Name, func() (bool, error) {
		v, err := j.look(ctx, j.conn)
		if err != nil {
			return false, err
		}
		var names []string
		for _, g := range v.on(n.Name) {
			if !managed(g) && g["lock"] == nil {
				return false, fatal{fmt.Errorf("%s was started on %s meanwhile", called(loose.Text(g["name"]), loose.Text(g["vmid"])), n.Name)}
			}
			names = append(names, called(loose.Text(g["name"]), loose.Text(g["vmid"])))
		}
		if text := strings.Join(names, ", "); text != told && text != "" {
			told = text
			j.say(ctx, n.Name, "High availability moves %s.", text)
		}
		return len(names) == 0, nil
	})
	if err != nil {
		return "", err
	}
	j.say(ctx, n.Name, "No guest runs here now.")

	if n.Ceph {
		if err := j.protect(ctx, n); err != nil {
			return "", err
		}
	}
	if j.Kind == emptied {
		return empty, nil
	}
	return updating, nil
}

// protect tells Ceph that the disks of the node will be gone for a while.
func (j *job) protect(ctx context.Context, n *stop) error {
	v, err := j.look(ctx, j.conn)
	if err != nil {
		return err
	}
	mine, err := j.inCeph(ctx, j.conn, v, n.Name)
	if err != nil {
		return err
	}
	if err := j.mayStop(ctx, j.conn, n.Name, mine.osds); err != nil {
		return err
	}
	status, err := get[any](ctx, j.runner, j.conn, "/cluster/ceph/status")
	if err != nil {
		return err
	}
	if slices.Contains(ceph.HostFlags(status, mine.host), "noout") {
		return nil // set by somebody, or by this run before
	}
	n.Noout = mine.host
	if err := j.save(ctx); err != nil {
		return err
	}
	if err := j.setNoout(ctx, j.conn, n.Name, mine.host, true); err != nil {
		return fmt.Errorf("noout could not be set for %s: %w", n.Name, err)
	}
	j.say(ctx, n.Name, "Ceph keeps its data where it is.")
	return nil
}

// where finds the node of a running guest, and "" when it does not run.
func (j *job) where(ctx context.Context, vmid string) (string, error) {
	v, err := j.look(ctx, j.conn)
	if err != nil {
		return "", err
	}
	for _, g := range v.guests {
		if loose.Text(g["vmid"]) == vmid {
			return loose.Text(g["node"]), nil
		}
	}
	return "", nil
}

// stands reports whether a node has a guest, also one that is off.
func (j *job) stands(ctx context.Context, node string, g guest) (bool, error) {
	rows, err := get[[]tenant.Row](ctx, j.runner, j.conn, "/cluster/resources?type=vm")
	return slices.ContainsFunc(rows, func(row tenant.Row) bool {
		return loose.Text(row["vmid"]) == g.VMID && row["type"] == g.Kind && row["node"] == node
	}), err
}

func (j *job) move(ctx context.Context, n *stop, g guest) error {
	var err error
	if g.ID, err = j.identity(ctx, n.Name, g); err != nil {
		return err
	}
	if !slices.ContainsFunc(n.Moved, func(o guest) bool { return o.VMID == g.VMID }) {
		n.Moved = append(n.Moved, g)
	} else {
		n.Moved[slices.IndexFunc(n.Moved, func(o guest) bool { return o.VMID == g.VMID })] = g
	}
	if err := j.save(ctx); err != nil {
		return err
	}
	j.say(ctx, n.Name, "%s moves to %s.", called(g.Name, g.VMID), g.To)
	if err := j.migrate(ctx, g, n.Name, g.To); err != nil {
		return fmt.Errorf("%s did not move to %s: %w", called(g.Name, g.VMID), g.To, err)
	}
	return nil
}

func (j *job) migrate(ctx context.Context, g guest, from, to string) error {
	// The plan may be hours old by now.
	vmid, _ := strconv.Atoi(g.VMID)
	if card, err := held.Lacks(ctx, j.Kit, j.conn, g.Kind, from, vmid, to); err != nil {
		return err
	} else if card != nil {
		return fmt.Errorf("%s does not have the network of its public address, so it would not start there", to)
	}
	form := proxmox.Form{{"target", to}, {"restart", "1"}}
	if g.Kind == "qemu" {
		// Without local disks Proxmox ignores the last one.
		form = proxmox.Form{{"target", to}, {"online", "1"}, {"with-local-disks", "1"}}
	}
	return j.reached(ctx, g, to, j.send(ctx, j.conn, from, "/"+g.Kind+"/"+g.VMID+"/migrate", form, j.pace.move))
}

// reached looks where a guest is after its move. A task that ended badly is a
// failure. After any other error Proxmox may still be at it.
func (j *job) reached(ctx context.Context, g guest, to string, err error) error {
	var ended *proxmox.TaskError
	if errors.As(err, &ended) || err != nil && ctx.Err() != nil {
		return err
	}
	if err != nil && !proxmox.MaybeDone(err) && !strings.Contains(err.Error(), "timed out") {
		return err
	}
	why := "Proxmox says it moved, but it does not run there"
	if err != nil {
		why = "Proxmox did not answer, and it has not arrived: " + err.Error()
	}
	return j.until(ctx, j.pace.silent, why, func() (bool, error) {
		at, err := j.where(ctx, g.VMID)
		return at == to, err
	})
}

// ours tells whether this server runs in a guest, by the addresses of its
// network cards. In a container of that guest it has others, and this cannot
// tell.
func (j *job) ours(ctx context.Context, node string, g guest) (bool, error) {
	config, err := get[tenant.Row](ctx, j.runner, j.conn, at(node, "/"+g.Kind+"/"+g.VMID+"/config"))
	if err != nil {
		return false, err
	}
	for key, value := range config {
		if !strings.HasPrefix(key, "net") {
			continue
		}
		for _, mac := range j.cards() {
			if mac != "" && strings.Contains(strings.ToLower(loose.Text(value)), mac) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (j *job) shutdown(ctx context.Context, n *stop, g guest) error {
	id, err := j.identity(ctx, n.Name, g)
	if err != nil {
		return err
	}
	if g.ID != "" && !marked.Same(g.ID, id) {
		return fmt.Errorf("%s is another guest now than at the start of the emptying, so it is not shut down", called(g.Name, g.VMID))
	}
	if g.ID = id; id == "" {
		return fmt.Errorf("nothing would tell %s from another guest that gets its number, so it is not shut down. Shut it down by hand", called(g.Name, g.VMID))
	}
	if i := slices.IndexFunc(n.Off, func(o guest) bool { return o.VMID == g.VMID }); i < 0 {
		n.Off = append(n.Off, g)
	} else if !marked.Same(n.Off[i].ID, id) {
		return fmt.Errorf("%s is another guest now than the one that this run shut down before. Shut it down by hand, or close the run", called(g.Name, g.VMID))
	}
	if err := j.save(ctx); err != nil {
		return err
	}
	j.say(ctx, n.Name, "%s shuts down.", called(g.Name, g.VMID))
	err = j.send(ctx, j.conn, n.Name, "/"+g.Kind+"/"+g.VMID+"/status/shutdown", proxmox.Form{{"timeout", fmt.Sprint(int(max(j.pace.shutdown, time.Second).Seconds()))}}, j.pace.shutdown+time.Minute)
	if err != nil && !proxmox.MaybeDone(err) {
		return fmt.Errorf("%s did not shut down: %w", called(g.Name, g.VMID), err)
	}
	return j.until(ctx, j.pace.shutdown, called(g.Name, g.VMID)+" still runs", func() (bool, error) {
		at, err := j.where(ctx, g.VMID)
		return at == "", err
	})
}

func (j *job) identity(ctx context.Context, node string, g guest) (string, error) {
	config, err := get[map[string]any](ctx, j.runner, j.conn, at(node, "/"+g.Kind+"/"+g.VMID+"/config"))
	if err != nil {
		return "", fmt.Errorf("%s cannot be read: %w", called(g.Name, g.VMID), err)
	}
	return marked.Identity(config), nil
}

// packages lets a machine install its updates and follows it. To begin twice does
// no harm: then there is nothing left to install. restart tells whether the
// machine needs one.
func (j *job) packages(ctx context.Context, n *stop) (restart bool, err error) {
	now, err := j.progress(ctx, j.conn, n.Name)
	if err != nil {
		return false, err
	}
	if now.status != "RUNNING" {
		if _, err := j.shell(ctx, j.conn, n.Name, true, nodessh.Command{Op: nodessh.OpUpgrade, Line: nodessh.UpgradeCommand(false)}); err != nil {
			return false, fmt.Errorf("the updates of %s could not begin: %w", n.Name, err)
		}
		j.say(ctx, n.Name, "The updates are being installed.")
	}
	heard := time.Now()
	err = j.until(ctx, j.pace.install, "the updates of "+n.Name+" take too long. Look at /var/log/proxcenter-upgrade.log there", func() (bool, error) {
		p, err := j.progress(ctx, j.conn, n.Name)
		if err != nil {
			// The updates may restart SSH or the network of the node.
			if time.Since(heard) > j.pace.silent {
				return false, fatal{fmt.Errorf("%s does not answer any more over SSH: %w", n.Name, err)}
			}
			return false, err
		}
		heard, now = time.Now(), p
		switch p.status {
		case "COMPLETED":
			return true, nil
		case "RUNNING":
			return false, nil
		}
		return false, fatal{fmt.Errorf("the updates of %s failed. The end of its log: %s", n.Name, tail(p.log, 8))}
	})
	return now.restart, err
}

// install installs the updates of a node.
func (j *job) install(ctx context.Context, n *stop) (string, error) {
	restart, err := j.packages(ctx, n)
	if err != nil {
		return "", err
	}
	n.After = j.version(ctx, j.conn, n.Name)
	if left, err := get[[]pack](ctx, j.runner, j.conn, at(n.Name, "/apt/update")); err == nil && len(left) > 0 {
		j.say(ctx, n.Name, "The updates are installed. %d packages were held back.", len(left))
	} else {
		j.say(ctx, n.Name, "The updates are installed.")
	}
	switch {
	case !restart:
		return settling, nil
	case !j.Choices.Restart:
		j.say(ctx, n.Name, "The node still has to restart for its new kernel. This run does not do that.")
		return settling, nil
	}
	return restarting, nil
}

func tail(text string, lines int) string {
	all := strings.Split(strings.TrimSpace(text), "\n")
	return strings.Join(all[max(0, len(all)-lines):], "\n")
}

const drift = 60 // seconds by which the start of a node may be misread

// restart restarts the node, once, and waits until it is back.
func (j *job) restart(ctx context.Context, n *stop) (string, error) {
	started := func() (int64, error) {
		status, err := get[tenant.Row](ctx, j.runner, j.conn, at(n.Name, "/status"))
		if err != nil {
			return 0, err
		}
		up := int64(number(status["uptime"]))
		if up <= 0 {
			return 0, errors.New("the node does not say since when it runs")
		}
		return time.Now().Unix() - up, nil
	}
	again := func() (bool, error) {
		at, err := started()
		return err == nil && at > n.Booted+drift, err
	}
	if n.Booted != 0 {
		if back, err := again(); err == nil && back {
			return settling, nil // it restarted before this run was continued
		}
	}
	v, err := j.look(ctx, j.conn)
	if err != nil {
		return "", err
	}
	if left := v.on(n.Name); len(left) > 0 {
		return "", fmt.Errorf("%d guests run on %s again, so it does not restart", len(left), n.Name)
	}
	if err := j.showsAll(ctx, v, n.Name); err != nil {
		return "", err
	}
	if !v.quorate {
		return "", errors.New("the cluster has no majority")
	}
	if err := j.mayBeOff(v, n.Name); err != nil {
		return "", err
	}
	if n.Ceph { // much may have changed since the node was emptied
		mine, err := j.inCeph(ctx, j.conn, v, n.Name)
		if err != nil {
			return "", err
		}
		if err := j.mayStop(ctx, j.conn, n.Name, mine.osds); err != nil {
			return "", err
		}
	}
	if n.Booted, err = started(); err != nil {
		return "", err
	}
	if err := j.save(ctx); err != nil {
		return "", err
	}
	j.say(ctx, n.Name, "The node restarts.")
	if _, err := j.shell(ctx, j.conn, n.Name, true, nodessh.Command{Op: nodessh.OpReboot, Line: nodessh.RebootCommand()}); err != nil {
		var other *nodessh.WrongTargetError
		if errors.As(err, &other) {
			return "", err
		}
		// The answer may be lost because the node went down.
		j.say(ctx, n.Name, "The answer to the restart was lost: %v", err)
	}
	if err := j.until(ctx, j.pace.boot, "node "+n.Name+" has not restarted, or has not come back. Look at its own console", again); err != nil {
		return "", err
	}
	j.say(ctx, n.Name, "The node is back.")
	return settling, nil
}

// settle waits until the cluster is whole again with the node.
func (j *job) settle(ctx context.Context, n *stop) (string, error) {
	if err := j.until(ctx, j.pace.silent, "node "+n.Name+" is not part of the cluster again", func() (bool, error) {
		v, err := j.look(ctx, j.conn)
		if err != nil {
			return false, err
		}
		me := v.node(n.Name)
		return v.quorate && me != nil && me.online, nil
	}); err != nil {
		return "", err
	}
	if !n.Ceph {
		return returning, nil
	}
	if err := j.until(ctx, j.pace.osd, "the disks of "+n.Name+" in Ceph do not all run", func() (bool, error) {
		v, err := j.look(ctx, j.conn)
		if err != nil {
			return false, err
		}
		mine, err := j.inCeph(ctx, j.conn, v, n.Name)
		return len(mine.osds) > 0 && len(mine.down) == 0, err
	}); err != nil {
		return "", err
	}
	if err := j.unprotect(ctx, n, n.Name); err != nil {
		return "", err
	}
	why := ""
	err := j.until(ctx, j.pace.heal, "Ceph is not whole again", func() (bool, error) {
		now, err := j.whole(ctx, j.conn)
		if now != "" && now != why {
			why = now
			j.say(ctx, n.Name, "Waiting for Ceph: %s.", now)
		}
		return now == "", err
	})
	if err != nil {
		return "", err
	}
	return returning, nil
}

func (j *job) unprotect(ctx context.Context, n *stop, via string) error {
	if n.Noout == "" {
		return nil
	}
	if err := j.setNoout(ctx, j.conn, via, n.Noout, false); err != nil {
		return fmt.Errorf("noout could not be taken away from %s: %w", n.Noout, err)
	}
	n.Noout = ""
	return j.save(ctx)
}

// bring ends the maintenance and brings the guests back.
func (j *job) bring(ctx context.Context, n *stop) (string, error) {
	if n.Maintenance {
		if err := j.setMaintenance(ctx, j.conn, n.Name, n.Name, false); err != nil {
			return "", fmt.Errorf("maintenance of %s could not end: %w", n.Name, err)
		}
		if err := j.until(ctx, j.pace.silent, "high availability keeps "+n.Name+" in maintenance", func() (bool, error) {
			v, err := j.look(ctx, j.conn)
			return err == nil && v.node(n.Name) != nil && !v.node(n.Name).maintenance, err
		}); err != nil {
			return "", err
		}
		n.Maintenance = false
		if err := j.save(ctx); err != nil {
			return "", err
		}
		j.say(ctx, n.Name, "Maintenance has ended.")
	}
	for len(n.Off) > 0 {
		g := n.Off[0]
		at, err := j.where(ctx, g.VMID)
		if err != nil {
			return "", err
		}
		if at == "" {
			here, err := j.stands(ctx, n.Name, g)
			if err != nil {
				return "", err
			}
			if !here {
				j.say(ctx, n.Name, "%s is not on this node any more, so it is not started.", called(g.Name, g.VMID))
				at = n.Name
			}
		}
		if at == "" {
			now, err := j.identity(ctx, n.Name, g)
			if err != nil {
				return "", err
			}
			if !marked.Same(g.ID, now) {
				j.say(ctx, n.Name, "%s is another guest now, so it is not started.", called(g.Name, g.VMID))
				at = n.Name
			}
		}
		if at == "" {
			j.say(ctx, n.Name, "%s starts.", called(g.Name, g.VMID))
			err := j.send(ctx, j.conn, n.Name, "/"+g.Kind+"/"+g.VMID+"/status/start", nil, j.pace.shutdown)
			if err != nil && !proxmox.MaybeDone(err) {
				return "", fmt.Errorf("%s did not start: %w", called(g.Name, g.VMID), err)
			}
			if err := j.until(ctx, j.pace.silent, called(g.Name, g.VMID)+" did not start", func() (bool, error) {
				at, err := j.where(ctx, g.VMID)
				return at != "", err
			}); err != nil {
				return "", err
			}
		}
		n.Off = n.Off[1:]
		if err := j.save(ctx); err != nil {
			return "", err
		}
	}
	for j.Choices.Back && len(n.Moved) > 0 {
		g := n.Moved[0]
		at, err := j.where(ctx, g.VMID)
		if err != nil {
			return "", err
		}
		if at == "" && g.Lost {
			return "", fmt.Errorf("%s still does not run. Start it on %s, or close the run as it is", called(g.Name, g.VMID), g.To)
		}
		if at == g.To && at != n.Name {
			if now, err := j.identity(ctx, at, g); err != nil {
				return "", err
			} else if !marked.Same(g.ID, now) {
				j.say(ctx, n.Name, "%s may be another guest now, so it stays on %s.", called(g.Name, g.VMID), at)
				at = ""
			}
		}
		if at == g.To && at != n.Name {
			// A container stops for its move, and nobody may forget it then.
			n.Moved[0].Lost = true
			if err := j.save(ctx); err != nil {
				return "", err
			}
			j.say(ctx, n.Name, "%s comes back.", called(g.Name, g.VMID))
			if err := j.migrate(ctx, g, g.To, n.Name); err != nil {
				if ctx.Err() != nil {
					return "", err
				}
				j.say(ctx, n.Name, "%s stays on %s: %v", called(g.Name, g.VMID), g.To, err)
				// If it still runs, the run goes on.
				if at, lost := j.where(ctx, g.VMID); lost != nil {
					return "", lost
				} else if at == "" {
					return "", fmt.Errorf("%s did not come back, and does not run any more. Start it, then go on: %w", called(g.Name, g.VMID), err)
				}
			}
		}
		n.Moved = n.Moved[1:]
		if err := j.save(ctx); err != nil {
			return "", err
		}
	}
	return finished, nil
}

// takeBack undoes what the run did to the node where it stood still. Updates
// stay.
func (j *job) takeBack(ctx context.Context) error {
	i := slices.IndexFunc(j.Nodes, func(n *stop) bool { return n.State != finished && n.State != current && n.State != next })
	if i < 0 {
		return nil
	}
	n := j.Nodes[i]
	v, err := j.look(ctx, j.conn)
	if err != nil {
		return err
	}
	if me := v.node(n.Name); me == nil || !me.online {
		return fmt.Errorf("node %s is offline, so nothing can be taken back. Start it, or close the run as it is", n.Name)
	}
	if p, err := j.progress(ctx, j.conn, n.Name); err != nil {
		return err
	} else if p.status == "RUNNING" {
		return fmt.Errorf("node %s is still installing updates. Wait until it is done", n.Name)
	}
	if err := j.unprotect(ctx, n, n.Name); err != nil {
		return err
	}
	to, err := j.bring(ctx, n)
	if err != nil {
		return err
	}
	return j.enter(ctx, n, to)
}
