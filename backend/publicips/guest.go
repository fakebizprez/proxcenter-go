package publicips

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// mostCards is how many network cards a guest can have.
const mostCards = 32

// sight is how a guest is.
type sight struct {
	next   object // its configuration after its next start
	runs   object // the one it runs with, or nil when it is off
	since  time.Time
	paused bool
}

// work is a card with its guest, its pool and its cluster.
type work struct {
	*engine
	plug
	pool pool
	conn proxmox.Connection
	sight
	// unsure says that a change was sent and nobody could look what became of it.
	unsure bool
	wrote  bool // the configuration was changed
	// around returns the guests of the cluster, for the job, which reads them once.
	around func() ([]object, error)
}

// open gets ready to work on a card. The row may still have to be written.
func (e *engine) open(ctx context.Context, p plug) (*work, error) {
	w := &work{engine: e, plug: p}
	var err error
	if w.pool, err = poolByID(ctx, e.DB, p.Pool, ""); err != nil {
		return nil, err
	}
	if w.conn, err = connection(ctx, e.Kit, p.Connection); err == nil && !p.Owned {
		// The tenant reads what goes wrong.
		w.conn.HideHosts, err = e.Loader.HiddenHosts(ctx, p.Tenant)
	}
	return w, err
}

func (w *work) guest() walls.Guest {
	return walls.Guest{Conn: w.conn, Kind: w.Kind, Node: w.Node, VMID: w.VMID}
}

func (w *work) path(rest string) string {
	return "/nodes/" + proxmox.Escape(w.Node) + "/" + w.Kind + "/" + strconv.Itoa(w.VMID) + rest
}

func (w *work) wall(rest string) string {
	return firewall.GuestPath(w.Kind, w.Node, strconv.Itoa(w.VMID)) + rest
}

// who is for whom the wall lets the address through.
func (w *work) who(agreed bool) walls.For {
	return walls.For{Kind: walls.Public, ID: w.IP, Agreed: agreed}
}

func single(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// onNetwork is the address with the prefix of its network.
func (w *work) onNetwork() string {
	return netip.PrefixFrom(w.Address, w.pool.CIDR.Bits()).String()
}

var errGone = errors.New("the cluster does not list this guest")

// see reads the guest. When it has moved to another node, it is looked for there.
func (w *work) see(ctx context.Context) error {
	err := w.read(ctx)
	if w.Node == "" || guests.IsGone(err) {
		node, lost := guests.Locate(ctx, w.Proxmox, w.conn, w.Kind, strconv.Itoa(w.VMID))
		switch {
		case lost != nil:
			return lost
		case node == "":
			return errGone
		case node != w.Node:
			w.Node = node
			err = w.read(ctx)
		}
	}
	return err
}

func (w *work) read(ctx context.Context) error {
	if w.Node == "" {
		return nil
	}
	at := time.Now()
	state, err := proxmox.Get[object](ctx, w.Proxmox, w.conn, w.path("/status/current"))
	if err != nil {
		return err
	}
	s := sight{}
	for _, one := range []struct {
		path string
		to   *object
	}{{"/config", &s.next}, {"/config?current=1", &s.runs}} {
		if one.to == &s.runs && state["status"] == "stopped" {
			continue
		}
		if *one.to, err = proxmox.Get[object](ctx, w.Proxmox, w.conn, w.path(one.path)); err == nil && *one.to == nil {
			err = errors.New("the node shows no configuration of the guest")
		}
		if err != nil {
			return err
		}
	}
	if s.runs != nil {
		up, _ := loose.Numeric(state["uptime"])
		s.since = at.Add(-time.Duration(up) * time.Second)
		how := word(state["qmpstatus"])
		s.paused = w.Kind == "qemu" && how != "" && how != "running"
	}
	w.sight = s
	return nil
}

func nameOf(kind string, config object) string {
	if kind == "lxc" {
		return word(config["hostname"])
	}
	return word(config["name"])
}

// ours reports whether a configuration has the card with the hardware address that
// belongs to the public address.
func (w *work) ours(config object) bool {
	return macOf(w.Kind, loose.Text(config[w.Card])) == strings.ToUpper(w.MAC)
}

// there reports whether the guest has the card, now or after its next start.
func (w *work) there() bool { return w.ours(w.next) || w.ours(w.runs) }

// freeCard is the first name of a card that the guest has in neither configuration.
func (s sight) freeCard() (string, bool) {
	for n := range mostCards {
		if name := "net" + strconv.Itoa(n); s.next[name] == nil && s.runs[name] == nil {
			return name, true
		}
	}
	return "", false
}

func option(line, key string) string {
	for part := range strings.SplitSeq(line, ",") {
		if name, value, _ := strings.Cut(part, "="); strings.TrimSpace(name) == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func without(line, key string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(line, ","), func(part string) bool {
		name, _, _ := strings.Cut(part, "=")
		return strings.TrimSpace(name) == key
	}), ",")
}

// holds reports whether a line of a configuration has all that another one says, in
// whatever order. What Proxmox adds by itself does not matter, but VLANs that nobody
// wanted do.
func holds(line, want string) bool {
	for part := range strings.SplitSeq(want, ",") {
		key, value, _ := strings.Cut(part, "=")
		if !strings.EqualFold(option(line, key), value) {
			return false
		}
	}
	return option(line, "trunks") == ""
}

// addressKey is where the address of a card stands: in the line of cloud-init, or in that
// of the card itself.
func (w *work) addressKey(card string) string {
	if w.Kind == "lxc" {
		return card
	}
	return "ipconfig" + strings.TrimPrefix(card, "net")
}

var ciDrive = regexp.MustCompile(`(?:^|[:/])vm-[0-9]+-cloudinit(?:\.\w+)?(?:,|$)`)

// hasDrive reports whether a machine has a drive for cloud-init. Without one nothing in
// the machine reads the settings.
func hasDrive(config object) bool {
	for _, v := range config {
		if line, _ := v.(string); ciDrive.MatchString(line) {
			return true
		}
	}
	return false
}

// noGuest is said of every number that the caller may not know about.
var noGuest = refuse(http.StatusNotFound, "NOT_FOUND", "Guest not found")

func unfitting(text string) error { return refuse(http.StatusConflict, "PUBLIC_IP_GUEST", text) }

// unlocked refuses a guest that Proxmox changes right now, such as for a backup.
func unlocked(guest object) error {
	if lock := field(guest, "lock"); lock != "" {
		return unfitting("Other work goes on at this guest (" + lock + "). Try again when it has ended.")
	}
	return nil
}

// fits refuses a guest that cannot have the address now.
func (w *work) fits(ctx context.Context) error {
	if err := unlocked(w.next); err != nil {
		return err
	}
	switch {
	case loose.Truthy(w.next["template"]):
		return unfitting("A template cannot have a public address.")
	case w.paused:
		return unfitting("This machine is paused. Let it go on or switch it off first.")
	case marked.Identity(w.next) == "":
		return unfitting("This guest has nothing to be known by: a machine needs an identifier (smbios1), and a container a network card.")
	case slices.Contains(w.pool.MissingOn, w.Node):
		return refuse(http.StatusConflict, "PUBLIC_IP_NODE", "The host of this guest does not have the public network. Ask the provider.")
	}
	if err := w.unused(ctx); err != nil {
		return err
	}
	options, err := proxmox.Get[object](ctx, w.Proxmox, w.conn, "/cluster/firewall/options")
	if err != nil {
		return err
	}
	if !firewall.IsOn(options) {
		return refuse(http.StatusConflict, "CLUSTER_FIREWALL_OFF", "The firewall of the cluster is off, so nothing would protect this guest. Only the provider can switch it on.")
	}
	return nil
}

// unused refuses an address that somebody else uses, as far as the last look knows.
func (w *work) unused(ctx context.Context) error {
	if !w.pool.fresh() {
		// A machine that takes over from one on a node that is off has to get it all the same.
		var beside bool
		if w.Way == byShared {
			if err := w.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM public_ip_cards WHERE ip_id = $1 AND way = $2 AND NOT (connection_id = $3 AND vmid = $4))`, w.IP, byShared, w.Connection, w.VMID).Scan(&beside); err != nil {
				return fmt.Errorf("look for the other machine with a public address: %w", err)
			}
		}
		if !beside {
			return refuse(http.StatusServiceUnavailable, "PUBLIC_IP_PAUSED", "No public address can be put on a guest at the moment. Ask the provider.")
		}
	}
	if slices.ContainsFunc(w.pool.Found, func(f finding) bool { return f.Address == w.Address }) {
		return refuse(http.StatusConflict, "PUBLIC_IP_ELSEWHERE", "Something else in the network uses this address. Ask the provider.")
	}
	return nil
}

// after is a configuration once a form is written.
func after(config object, form proxmox.Form) object {
	out := maps.Clone(config)
	for _, f := range form {
		if f[0] != "delete" {
			out[f[0]] = f[1]
			continue
		}
		for key := range strings.SplitSeq(f[1], ",") {
			delete(out, key)
		}
	}
	return out
}

// describe names a card for the audit log of the tenant. The machines of an owner are not
// for it to see.
func (p plug) describe() object {
	if p.Owned {
		return object{"vdcId": p.VDC, "vdc": p.VDCName}
	}
	return object{"connectionId": p.Connection, "type": p.Kind, "vmid": p.VMID, "guest": p.Name, "card": p.Card, "way": p.Way, "vdcId": p.VDC, "vdc": p.VDCName}
}

func (p plug) String() string {
	return fmt.Sprintf("%s on %s/%d", p.Address, p.Kind, p.VMID)
}
