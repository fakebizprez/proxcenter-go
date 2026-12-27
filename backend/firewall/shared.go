package firewall

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file has what the zones of backend/zones need.

const (
	// Mark starts the comment of everything that belongs to the zones.
	Mark = engineMark
	// Prefix starts the names of their sets and groups.
	Prefix = zonePrefix
	// WallMark starts the comment of everything that belongs to a wall of
	// backend/walls.
	WallMark = "[pc-wall]"
)

// IsMarked reports whether a comment says that something belongs to the zones.
func IsMarked(comment string) bool { return ofEngine(comment) }

func watchOf(k *api.Kit) *watch { return api.Shared(k, func() *watch { return newWatch(k) }) }
func gateOf(k *api.Kit) *gate   { return api.Shared(k, newGate) }

// Changed forgets what is known of the firewall of a guest, after a change.
func Changed(k *api.Kit, conn proxmox.Connection, kind, vmid string) {
	w := watchOf(k)
	w.options(conn.ID, kind, vmid)
	w.rules(conn.ID, kind, vmid)
}

// CardsChanged remembers that the firewall of all cards of a guest is on or off
// now, or forgets it when that is not so for all.
func CardsChanged(k *api.Kit, conn proxmox.Connection, kind, vmid string, on, all bool) {
	if w := watchOf(k); all {
		w.cardsSet(conn, kind, vmid, on)
	} else {
		w.options(conn.ID, kind, vmid)
	}
}

// GuestPath is where Proxmox keeps the firewall of a guest.
func GuestPath(kind, node, vmid string) string { return pathOf(kind, node, vmid) + "/firewall" }

// IsOn reads the switch of firewall options.
func IsOn(options map[string]any) bool { return turnedOn(options) }

// ClusterOn asks whether the firewall of a cluster is on. While it is off, no guest has one.
func ClusterOn(ctx context.Context, p *proxmox.Client, conn proxmox.Connection) (bool, error) {
	options, err := proxmox.Get[map[string]any](ctx, p, conn, "/cluster/firewall/options")
	return IsOn(options), err
}

// HasFilter reports whether the firewall of a network card is on.
func HasFilter(card string) bool { return filtered(card) }

// WithFilter returns a network card with its firewall on or off, and the rest as
// it is.
func WithFilter(card string, on bool) string {
	if on {
		return filteredCard(card)
	}
	options, at := firewallOption(card)
	if at < 0 {
		return card
	}
	options[at] = "firewall=0"
	return strings.Join(options, ",")
}

var portForm = regexp.MustCompile(`^([0-9]{1,5})(?::([0-9]{1,5}))?$`)

// CheckPorts takes a list such as "80,443,8000:8100". Proxmox counts a range as
// two, and takes 15.
func CheckPorts(list string) error {
	if list == "" {
		return nil
	}
	n := 0
	for part := range strings.SplitSeq(list, ",") {
		m := portForm.FindStringSubmatch(part)
		if m == nil {
			return bad(fmt.Sprintf("“%s” is no port. Write them as 80,443,8000:8100", part))
		}
		from, _ := strconv.Atoi(m[1])
		to := from
		if n++; m[2] != "" {
			n++
			to, _ = strconv.Atoi(m[2])
		}
		if from < 1 || to > 65535 || from > to {
			return bad(fmt.Sprintf("“%s” is no port", part))
		}
	}
	if n > 15 {
		return bad("Proxmox takes 15 ports in one line, and a range counts as two. Make another line")
	}
	return nil
}

// Level is a level of the log, as a number.
func Level(name string) int { return levels[name] }

// Packet is a line that a rule of a guest wrote into the log.
type Packet = logRow

// Unread says why a part of the logs is missing.
type Unread = warning

// Packets reads the logs of all nodes since a time, and returns the lines that
// rules of guests wrote at one level about what came in, the newest first. cut
// says that there were more.
func Packets(ctx context.Context, c *api.Call, conn proxmox.Connection, since time.Time, level int) (lines []Packet, missing []Unread, cut bool, err error) {
	c = &api.Call{Kit: c.Kit, W: c.W, R: c.R.WithContext(ctx), Caller: c.Caller}
	v := &logView{request: &request{Call: c, conn: conn}, gate: gateOf(c.Kit), since: since, rows: []logRow{}, warnings: []warning{}}
	err = v.everyNode(func(p line) bool {
		return p.vmid > 0 && p.level == level && !p.policy && p.direction == "in" && p.action != ""
	})
	slices.SortStableFunc(v.rows, func(a, b logRow) int { return cmp.Compare(b.Time, a.Time) })
	return v.rows, v.warnings, v.cut, err
}
