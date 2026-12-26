package portal

import (
	"cmp"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// The routes that every page of one machine asks to find it.
const (
	guestRoute = "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}"
	keyRoute   = "/api/v1/guests/{vmid}"
	oneAddress = "{connection}/{kind}/{number}"
)

func init() {
	add(area{path: "machines", title: "Machines", menu: compute, order: 10, words: machineWords,
		// A role can hold for a single machine, which is less than the open virtual
		// datacenter.
		when: func(v *visit) bool { return len(v.rights.ScopesFor("vm.view")) > 0 },
		pages: slices.Concat([]page{
			{show: showMachines, asks: []string{"GET /api/v1/vms"}},
			onMachine(page{show: showMachine, asks: machineAsks}),
		}, powerPages, sizePages, diskPages, cardPages, notePages, snapshotPages, copyPages, removePages, screenPages, firewallPages, wallPages),
	})
}

// onMachine is a page about one machine. at is what comes after its address.
func onMachine(g page) page {
	g.at = strings.TrimSuffix(oneAddress+"/"+g.at, "/")
	g.asks = append([]string{"GET /api/v1/vms", "GET " + guestRoute + "/config", "GET " + guestRoute + "/status"}, g.asks...)
	return g
}

var machineWords = map[string]words{
	"Guest outside your vDC scope": {say: "This machine is not in your virtual datacenter any more, or it moves right now.", do: "Open it again.", sure: true, kind: asPage},
	"conflict":                     {say: "Somebody changed this meanwhile.", do: "Look at it again, and send the form once more.", sure: true, kind: asChanged},
	"too_long":                     {say: "This is too much.", do: "Notes can have about 8,000 letters.", sure: true},
	"gpu_check_unavailable":        {say: "The server cannot look at the graphics cards right now.", sure: true, kind: asPaused},
	"vm_running":                   {say: "This machine still runs.", do: "Shut it down first.", sure: true},
	"ZONED":                        {say: "The provider has put this machine into a zone.", do: "As long as it is there, the provider decides about its firewall.", sure: true, kind: asPage},
	"MANAGED_RULE":                 {say: "ProxCenter needs this rule, or one that stands in the way.", do: "Look at the rules again.", sure: true, kind: asPage},
	"TOO_MANY_RULES":               {say: "This machine has as many rules as it may have.", do: "Delete one that nobody needs any more.", sure: true},
	"NO_NAME_SERVERS":              {say: "No name server of this machine is known.", do: "Type them in, or say that there are none.", sure: true},
	"CLUSTER_FIREWALL_OFF":         {say: "The firewall of the whole cluster is off, so nothing would be blocked.", do: "Only the provider can switch it on.", sure: true, kind: asPage},
	"NOT_MANAGED":                  {say: "No network of this machine has addresses that are managed here.", do: "So there is nothing to hold it to.", sure: true, kind: asPage},
	"LIST_IN_THE_WAY":              {say: "Somebody made a list for a card of this machine by hand.", do: "Only the provider can take it away.", sure: true, kind: asPage},
	"VDC_PLACEMENT_UNAVAILABLE":    {say: "There is no room for another machine right now.", do: "Try again in a moment.", sure: true, kind: asPaused},
}

// machine is one of a virtual datacenter, as the list of machines has it.
type machine struct {
	Connection string `json:"connId"`
	Kind       string `json:"type"` // qemu or lxc
	Node       string
	ID         string `json:"vmid"`
	Name       string
	Status     string
	Lock       string
	Template   bool
	Pool       string
	Tags       []string
	Cores      *float64
	Sockets    *float64
	MemoryMB   *float64
	DiskGB     float64
	IPs        []string
	ConfigIPs  []string

	config config
	about  about
}

func (m machine) container() bool { return m.Kind == "lxc" }

// page is the address of its page, or of one below it.
func (m machine) page(below ...string) string {
	return address(append([]string{"machines", m.Connection, m.Kind, m.ID}, below...)...)
}

// path are the pieces of a route about it, for get and post.
func (m machine) path(rest ...string) []string {
	return append([]string{"/api/v1/connections/", m.Connection, "/guests/", m.Kind, "/", m.Node, "/", m.ID}, rest...)
}

// keyed is path for the routes that have it as one value.
func (m machine) keyed(rest ...string) []string {
	return append([]string{"/api/v1/guests/", strings.Join([]string{m.Connection, m.Kind, m.Node, m.ID}, ":")}, rest...)
}

// link leads back to its page.
func (m machine) link(word string) ui.Link { return ui.Link{Word: word, To: m.page()} }

func (m machine) guest() guest {
	return guest{Connection: m.Connection, Kind: m.Kind, Node: m.Node, ID: m.ID, Name: m.Name, Status: m.Status}
}

// addresses are what it says about itself, or else what was given to it.
func (m machine) addresses() []string {
	if len(m.IPs) > 0 {
		return m.IPs
	}
	return m.ConfigIPs
}

// mayTo reports whether somebody holds a right on a machine. It is only for what a
// page offers.
func (v *visit) mayTo(m machine, right string) bool {
	on := authz.VM(m.Connection, m.Node, m.Kind, m.ID)
	on.Tags, on.Pool = m.Tags, m.Pool
	return v.rights.Can(right, on)
}

// mayOnNode is mayTo for the routes that ask for the right on the host, such as
// that for a backup.
func (v *visit) mayOnNode(m machine, right string) bool {
	return v.rights.Can(right, authz.Node(m.Connection, m.Node))
}

// without says what the route would say, on a page whose form is of no use to
// somebody without a right.
func (v *visit) without(right string) templ.Component {
	return v.failed(&problem{status: http.StatusForbidden, kind: asPage, sure: true, say: "Your role does not allow this.", do: v.whoGives(right)})
}

// list asks for the machines of the open virtual datacenter.
func (v *visit) list(more ...string) (found []machine, partial bool, no *problem) {
	answer, no := ask[data[struct {
		VMs     []machine
		Partial bool
	}]](v, get("/api/v1/vms").where(append([]string{"connId", v.vdc.Connection}, more...)...))
	return answer.Data.VMs, answer.Data.Partial, no
}

// machine finds the machine of the address, with its configuration and its state.
// The address does not name its host, because that changes with each move. The list
// keeps what it read for a moment, but these two routes follow a machine, and say
// where it is now. What the list does not know yet is read once more.
func (v *visit) machine() (m machine, no *problem) {
	kind, number := v.param("kind"), v.param("number")
	gone := &problem{status: http.StatusNotFound, kind: asPage, say: "This is gone, or it is not yours.", link: v.back()}
	if kind != "qemu" && kind != "lxc" {
		return m, gone
	}
	for _, more := range [][]string{{"vmids", number}, {"vmids", number, "refresh", "list"}} {
		found, _, no := v.list(more...)
		if no != nil {
			return m, no
		}
		i := slices.IndexFunc(found, func(m machine) bool { return m.Kind == kind && m.ID == number })
		if i < 0 {
			continue
		}
		m = found[i]
		var (
			answer struct {
				Data    config
				MovedTo string
			}
			now data[about]
		)
		atOnce(
			func() {
				answer, no = ask[struct {
					Data    config
					MovedTo string
				}](v, get(m.path("/config")...))
			},
			// Without an answer, the state is that of the list.
			func() { now, _ = ask[data[about]](v, get(m.path("/status")...)) },
		)
		if no != nil {
			if no.status == http.StatusNotFound || no.status == http.StatusForbidden {
				continue // the list was old
			}
			return m, no
		}
		m.config, m.Node = answer.Data, cmp.Or(answer.MovedTo, m.Node)
		m.Lock, m.about = m.config.text("lock"), now.Data
		m.Status = cmp.Or(m.about.Status, m.Status)
		return m, nil
	}
	return m, gone
}

const machinesOnPage = 50

func showMachines(v *visit) templ.Component {
	all, partial, no := v.list()
	if no != nil {
		return v.failed(no)
	}
	slices.SortStableFunc(all, func(a, b machine) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	found := slices.Clone(all)
	q, state := strings.ToLower(strings.TrimSpace(v.query("q"))), v.query("state")
	found = slices.DeleteFunc(found, func(m machine) bool {
		fits := slices.ContainsFunc(slices.Concat([]string{m.Name, m.ID}, m.Tags, m.addresses()), func(text string) bool { return strings.Contains(strings.ToLower(text), q) })
		return !fits || state != "" && m.Status != state
	})
	few, pages := part(v, found, machinesOnPage)
	return machinesPage(v, few, pages, len(found), len(all), partial)
}

// part cuts the page out of a list that the address names, and leads to the ones
// beside it.
func part[T any](v *visit, all []T, size int) ([]T, ui.Pages) {
	last := max(0, (len(all)-1)/size)
	n, _ := strconv.Atoi(v.query("page"))
	at := min(max(n-1, 0), last)
	to := func(page int) string {
		q := url.Values{}
		for name, values := range v.r.URL.Query() {
			q[name] = values
		}
		q.Set("page", strconv.Itoa(page+1))
		return v.area.address() + "?" + q.Encode()
	}
	p := ui.Pages{From: at*size + 1, To: min((at+1)*size, len(all)), Of: len(all)}
	if at > 0 {
		p.Before = to(at - 1)
	}
	if at < last {
		p.After = to(at + 1)
	}
	return all[min(at*size, len(all)):p.To], p
}

// held reports whether something else is being done with a machine. One that
// sleeps is locked too, but a start wakes it.
func (m machine) held() bool { return m.Lock != "" && m.Lock != "suspended" }

// state is how a machine is, in one word.
func (m machine) state() templ.Component {
	busy := map[string]string{"backup": "Being backed up", "snapshot": "Snapshot being made", "snapshot-delete": "Snapshot being deleted", "rollback": "Going back",
		"clone": "Being copied", "migrate": "Being moved", "create": "Being made", "suspending": "Falling asleep", "suspended": "Asleep"}
	switch {
	case m.Lock == "suspended":
		return ui.State(ui.Off, busy[m.Lock])
	case busy[m.Lock] != "":
		return ui.State(ui.Busy, busy[m.Lock])
	case m.Lock != "":
		return ui.State(ui.Busy, "Busy")
	case m.Template:
		return ui.State(ui.Off, "Template")
	case m.about.Paused, m.Status == "paused":
		return ui.State(ui.Care, "Paused")
	case m.Status == "running":
		return ui.State(ui.On, "Running")
	case m.Status == "stopped":
		return ui.State(ui.Off, "Off")
	}
	return ui.State(ui.Care, "Not known")
}

// inUnits writes MiB in the unit that reads best.
func inUnits(mb float64, write func(float64) string) string {
	switch {
	case mb >= gib*gib:
		return write(mb/gib/gib) + " TiB"
	case mb >= gib:
		return write(mb/gib) + " GiB"
	}
	return write(mb) + " MiB"
}

// sizeWord writes MiB as people read them.
func sizeWord(mb float64) string { return inUnits(mb, figure) }

// roomWord is sizeWord for what is left. It never says more than there is.
func roomWord(mb float64) string {
	return inUnits(mb, func(n float64) string { return figure(math.Floor(n*10) / 10) })
}

func cores(n float64) string { return count(n, "core") }

// processors are the cores of all its sockets, or 0 when nobody said.
func (m machine) processors() float64 {
	if m.Cores == nil && m.Sockets == nil {
		return 0
	}
	one := func(n *float64) float64 {
		if n == nil {
			return 1
		}
		return *n
	}
	return one(m.Cores) * one(m.Sockets)
}

func machineRows(v *visit, list []machine) (rows []ui.Row) {
	for _, m := range list {
		known := func(ok bool, text string) templ.Component {
			if !ok {
				return ui.Unknown()
			}
			return ui.Text(text)
		}
		var from templ.Component
		if all := m.addresses(); len(all) > 0 {
			from = ui.Mono(all[:min(len(all), 3)]...)
		}
		var megabytes float64
		if m.MemoryMB != nil {
			megabytes = *m.MemoryMB
		}
		row := ui.Row{Of: m.Name, Cells: []templ.Component{
			ui.Name(m.page(), m.Name, strings.Join(m.Tags, ", ")), m.state(), from,
			known(m.processors() > 0, figure(m.processors())), known(megabytes > 0, sizeWord(megabytes)), known(m.DiskGB > 0, figure(m.DiskGB)+" GiB"),
		}}
		if b, may := v.screenButton(m); may {
			row.Acts = append(row.Acts, b)
		}
		if m.Status == "stopped" && !m.held() && !m.Template && v.mayTo(m, "vm.start") {
			row.Acts = append(row.Acts, ui.Button{Word: "Start", Post: v.sends(m.page("start"))})
		}
		rows = append(rows, row)
	}
	return rows
}

func howMany(found, all int, where string) string {
	if found == all {
		return fmt.Sprintf("%d in %s", all, where)
	}
	return fmt.Sprintf("%d of %d in %s", found, all, where)
}
