package app

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// hint is something to know before a machine comes over, with what to do.
type hint struct {
	level      int
	text, todo string
	// fix is the name of a button that does it.
	fix string
	do  func()
}

const (
	fine = iota
	look
	stop // it cannot work like this
)

// way is how a machine comes over.
type way struct{ id, name, about string }

var ways = []way{
	{client.Offline, "Offline", "It is off while its disks are copied. The surest way, with the longest pause."},
	{client.Warm, "Warm", "It runs while its disks are copied. What changes is copied again and again, and it is only off for some minutes at the end."},
	{client.Live, "Live", "It runs while its disks are copied once, and is turned off then. What it writes in between is lost."},
	{client.BootOver, "Start first", "It is turned off and starts in Proxmox within a minute, from its disks at the source. They are copied while it runs. This way is young: have a backup."},
}

func wayName(id string) string {
	if v := pick(ways, func(w way) string { return w.id }, id); v != nil {
		return v.name
	}
	return id
}

// waysFrom lists how machines of a source can come over.
func waysFrom(v client.Connection) []way {
	ids := []string{client.Offline}
	switch {
	case v.Way == "vcenter":
		ids = append(ids, client.Warm, client.Live)
	case v.Kind == client.VMware:
		ids = append(ids, client.Warm, client.Live, client.BootOver)
	case v.Way == "xapi":
		ids = append(ids, client.Warm)
	}
	return slices.DeleteFunc(slices.Clone(ways), func(w way) bool { return !slices.Contains(ids, w.id) })
}

func isWindows(system string) bool { return strings.Contains(strings.ToLower(system), "windows") }

var hardwareVersion = regexp.MustCompile(`^vmx-(\d+)$`)

// standing says what stands in the way of a machine, or only what is odd about
// it as long as no way is chosen. converts says that the guest is to get the
// drivers of Proxmox. A row of the list tells less than the details.
func standing(from client.Connection, m client.ForeignDetail, by string, converts bool) (out []hint) {
	add := func(level int, text, todo string) { out = append(out, hint{level: level, text: text, todo: todo}) }
	vmware, vcenter, off := from.Kind == client.VMware, from.Way == "vcenter", m.Status == "stopped"
	windows := isWindows(m.System) || isWindows(m.Foreign.System)
	tools := m.Tools != "toolsNotInstalled" && m.ToolsRun != "guestToolsNotRunning"

	switch {
	case m.Status == "suspended":
		add(stop, "It is suspended.", "Let it go on, or shut it down.")
	case off && by == client.Warm:
		add(stop, "It is off, and a warm migration needs it to run.", "Take offline instead.")
	case off:
	case by == client.Offline && vmware && !vcenter:
		add(look, "It runs. It is turned off at the start, as if its power went.", "Shut it down yourself before, so that it loses nothing.")
	case from.Kind == client.Nutanix:
		add(look, "It runs. Its disks would come over as after a power loss, and both machines would run.", "Shut it down first.")
	case by == client.Offline || from.Kind == client.HyperV || from.Way == "xo":
		add(stop, "It runs, and must be off to come over like this.", "Shut it down first.")
	}
	if !off && vmware && !tools && by != client.Offline {
		if by == client.Live && vcenter && windows {
			add(stop, "VMware Tools do not run in it. Without them a Windows cannot hold still for the copy.", "Install and start them, or take another way.")
		} else {
			add(look, "VMware Tools do not run in it, so it cannot be asked to shut down.", "Install them. Otherwise it is turned off at the end as if its power went.")
		}
	}
	if (by == client.Live || by == client.BootOver) && vmware && !vcenter && !from.SSH {
		add(stop, "This way needs SSH on the host.", "Turn SSH on there and fill it in under Connections.")
	}
	if by == client.Live {
		add(look, "What it writes while its disks are copied is lost.", "Stop what matters in it first, or take warm.")
	}
	if by == client.BootOver {
		add(look, "This way is young.", "Have a backup of the machine.")
	}
	if n := m.Snapshots; n > 0 {
		todo := "Only its present state comes over."
		if by == "" || by == client.Warm {
			todo = "Delete them first. With them, a warm migration keeps the machine off for the whole copy."
		}
		add(look, "It has "+many(n, "snapshot")+".", todo)
	}
	slow := "A warm migration keeps the machine off for the whole copy then."
	for _, d := range m.Disks {
		if by != "" && by != client.Warm {
			if by == client.Offline && !vcenter && vmware && strings.Contains(strings.ToLower(d.File), "vsan") {
				add(stop, d.Label+" is on vSAN, which a single host does not give out.", "Take warm, or add the vCenter of this host.")
			}
			continue
		}
		switch {
		case strings.Contains(d.Mode, "independent"):
			add(look, d.Label+" is independent, so its changes cannot be followed.", slow)
		case d.Sharing == "sharingMultiWriter":
			add(look, d.Label+" is shared with other machines.", slow)
		}
	}
	if v := hardwareVersion.FindStringSubmatch(m.Hardware); v != nil && (by == "" || by == client.Warm) {
		if n, _ := strconv.Atoi(v[1]); n < 7 {
			add(look, "Its virtual hardware is very old.", slow)
		}
	}
	if m.EL10 && by == "" { // a form looks at the processor of the node too
		add(look, "Its system needs a processor of x86-64-v3 or newer.", "Choose the processor type x86-64-v3 or host, and a node that has it.")
	}
	if m.TPM {
		add(look, "It has a TPM. What that holds stays at the source.", "If its disks are encrypted with BitLocker, have the recovery key at hand.")
	}
	if windows && by != "" && vmware {
		todo := "Install the VirtIO drivers in it afterwards."
		if by == client.Offline && !vcenter && !from.SSH {
			converts, todo = false, "Turn SSH on for the host and fill it in under Connections, or install the VirtIO drivers in it afterwards."
		}
		if !converts || !vcenter && (by == client.Live || by == client.BootOver) {
			add(look, "It is a Windows and gets no drivers of Proxmox on the way. It starts with slow disks and a slow network.", todo)
		}
	}
	return out
}

// worst returns the highest level of some hints.
func worst(all []hint) (level int) {
	for _, h := range all {
		level = max(level, h.level)
	}
	return level
}

var marks = [...]string{fine: "✓", look: "!", stop: "✕"}

// hinting shows hints, the worst first.
func hinting(all []hint) {
	all = slices.Clone(all)
	slices.SortStableFunc(all, func(a, b hint) int { return b.level - a.level })
	for _, h := range all {
		ui.Row().Style(s.Gap(8), s.Align(s.Start), wide).Children(func() {
			mark := ui.Text(marks[h.level]).Style(s.FontWeight(s.Bold), s.Width(12), s.Shrink(0))
			if h.level == stop {
				mark.Style(warning)
			}
			ui.Column().Style(s.Grow(1), s.Basis(0), s.Gap(2)).Children(func() {
				ui.Text(h.text)
				if h.todo != "" {
					ui.Text(h.todo).Style(muted)
				}
				if h.fix != "" {
					ui.Row().Style(s.Padding(4, 0)).Children(func() { ui.Button(h.fix).OnClick(h.do) })
				}
			})
		})
	}
}
