package balancers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// This file is what a tenant sees and asks for. No answer has a node, a number or a name
// of a machine, and no words of Proxmox about them.

// port is a listener as the routes take and show it. What only an answer has is taken
// too, so that an answer can be sent back with a change.
type port struct {
	ID            string         `json:"id"`
	Port          int            `json:"port"`
	Protocol      string         `json:"protocol"`
	Certificates  []string       `json:"certificates"`
	Redirect      bool           `json:"redirect"`
	Sources       []netip.Prefix `json:"sources"`
	Limit         int            `json:"limit"`
	IdleSeconds   int            `json:"idleSeconds"`
	Method        string         `json:"method"`
	ProxyProtocol bool           `json:"proxyProtocol"`
	Check         check          `json:"check"`
	Targets       []aim          `json:"targets"`
}

// aim is a target there.
type aim struct {
	ID      int        `json:"id,string"`
	VMID    int        `json:"vmid,omitempty"`
	Name    string     `json:"name"` // of the guest
	Address netip.Addr `json:"address"`
	Port    int        `json:"port"`
	Weight  int        `json:"weight"`
	State   string     `json:"state"`
	Why     string     `json:"why"`
}

func (p *port) listener() listener {
	l := listener{ID: p.ID, Port: p.Port, Protocol: p.Protocol, Certificates: p.Certificates, Redirect: p.Redirect, Sources: p.Sources, Limit: p.Limit, IdleSeconds: p.IdleSeconds, Method: p.Method, ProxyProtocol: p.ProxyProtocol, Check: p.Check}
	for _, t := range p.Targets {
		l.Targets = append(l.Targets, target{ID: t.ID, VMID: t.VMID, Address: t.Address, Port: t.Port, Weight: t.Weight})
	}
	return l
}

// step and labor are the last work on a balancer, without its log.
type step struct {
	Title  string `json:"title"`
	Status string `json:"status"`
}

type labor struct {
	Title       string `json:"title"`
	Status      string `json:"status"`
	CanContinue bool   `json:"canContinue"`
	Steps       []step `json:"steps"`
}

type named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	CIDR string `json:"cidr"`
}

// shown is a balancer as its tenant sees it.
type shown struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Note             string    `json:"note"`
	Version          int       `json:"version"`
	State            string    `json:"state"`
	Problem          string    `json:"problem"`
	PublicAddress    object    `json:"publicAddress"`
	Network          named     `json:"network"`
	PrivateAddresses []string  `json:"privateAddresses"`
	Size             string    `json:"size"`
	Machines         int       `json:"machines"`
	Serving          int       `json:"serving"`
	SameHost         bool      `json:"sameHost"` // both machines stand on one node
	Newer            bool      `json:"newer"`    // a newer template is there
	CheckedAt        *web.Time `json:"checkedAt"`
	Work             *labor    `json:"work"`
	Listeners        []port    `json:"listeners"`

	// Change is there when somebody asks what other listeners would do, see lookAtChange.
	Change *changeAhead `json:"change,omitempty"`
}

// The states that the last work on a balancer brings with it.
const (
	changing = "changing"
	deleting = "deleting"
	failed   = "failed"
)

// withWork says how a balancer is with its last work: one on which
// somebody works, or whose work stopped, is not as it was seen last.
func (b *balancer) withWork(v *k8sruns.View) (state, problem string) {
	state, problem = b.State, b.Problem
	switch {
	case v == nil && b.DeletingAt != nil: // the work was forgotten
		return failed, "Its deletion did not come to an end. Delete it once more."
	case v == nil && b.ServedAt == nil:
		return failed, "Its making did not come to an end. Delete it, and make another one."
	case v == nil:
		return state, problem
	}
	making := v.Kind == makeRun
	switch {
	case v.Status == k8sruns.Running && b.DeletingAt != nil:
		return deleting, ""
	case b.DeletingAt != nil:
		return failed, "Its deletion stopped" + at(v) + ". Let it go on, or ask the provider."
	case v.Status == k8sruns.Running && making:
		return building, ""
	case v.Status == k8sruns.Running:
		return changing, ""
	case making && v.Status != k8sruns.Done:
		return failed, "Its making stopped" + at(v) + ". Let it go on, or ask the provider."
	}
	return state, problem
}

// at names the step where some work stopped.
func at(v *k8sruns.View) string {
	for _, s := range v.Steps {
		if s.Status != "waiting" && s.Status != k8sruns.Done {
			return " at “" + s.Title + "”"
		}
	}
	return ""
}

// show makes the views of some balancers of one virtual datacenter. guests are those that
// the caller may see, by their number.
func show(ctx context.Context, k *api.Kit, all []balancer, connection string, guests map[int]string) ([]shown, error) {
	templates, err := templatesOf(ctx, k.DB, `WHERE connection_id = $1`, connection)
	if err != nil {
		return nil, err
	}
	out := []shown{}
	for i := range all {
		s, err := all[i].show(ctx, k, templates, guests)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func (b *balancer) show(ctx context.Context, k *api.Kit, templates []template, guests map[int]string) (s shown, err error) {
	s = shown{ID: b.ID, Name: b.Name, Note: b.Note, Version: b.Version, PublicAddress: object{"id": b.PublicIP}, PrivateAddresses: []string{}, Size: b.Size, Machines: b.Machines, Listeners: []port{}}
	var address string
	if err := k.DB.QueryRow(ctx, `SELECT n.id, coalesce(nullif(n.display_name, ''), n.pve_name), coalesce(shared.cidr, s.cidr, ''), coalesce((SELECT address FROM public_ips WHERE id = $2), '')
		FROM vdc_vnets n LEFT JOIN vdc_subnets s ON s.vnet_id = n.id LEFT JOIN tenant_network_members m ON m.vnet_id = n.id LEFT JOIN vdc_subnets shared ON shared.tenant_network_id = m.tenant_network_id
		WHERE n.id = $1`, b.Network, b.PublicIP).Scan(&s.Network.ID, &s.Network.Name, &s.Network.CIDR, &address); err != nil {
		return s, fmt.Errorf("read where a balancer is: %w", err)
	}
	s.PublicAddress["address"] = address
	for _, c := range b.Corners {
		if c.Address.IsValid() {
			s.PrivateAddresses = append(s.PrivateAddresses, c.Address.String())
		}
	}
	if b.CheckedAt != nil {
		s.CheckedAt = &web.Time{Time: *b.CheckedAt}
	}
	machines, err := machinesOf(ctx, k.DB, b.ID)
	if err != nil {
		return s, err
	}
	nodes, old := map[string]bool{}, false
	for _, m := range machines {
		if b.Seen.Machines[m.Corner].How == serves {
			s.Serving++
		}
		if old = old || m.Old; m.Old {
			continue
		}
		nodes[m.Node] = true
		if t, there := templateFor(templates, m.Node); there && t.ID != m.Template {
			s.Newer = true
		}
	}
	s.SameHost = s.Machines == 2 && len(machines) == 2 && len(nodes) == 1

	var v *k8sruns.View
	if b.Run != "" {
		if v, err = k8sruns.Of(k).Read(ctx, b.Run, 0); err != nil && !api.IsRefusal(err) {
			return s, err
		}
	}
	s.State, s.Problem = b.withWork(v)
	if old = old && s.State != changing && b.DeletingAt == nil; old && s.Problem == "" {
		s.Problem = "Not all of its machines are replaced yet. Let the work go on, or renew it again."
	}
	// Work that failed is over once the balancer serves again and nothing is left to do.
	if v != nil && (v.Status == k8sruns.Running || v.Status == k8sruns.Done || s.State != serving || old && v.Kind == renewRun) {
		s.Work = &labor{Title: v.Title, Status: v.Status, CanContinue: v.CanGoOn, Steps: []step{}}
		for _, one := range v.Steps {
			s.Work.Steps = append(s.Work.Steps, step{one.Title, one.Status})
		}
	}
	for _, l := range b.Listeners {
		s.Listeners = append(s.Listeners, b.port(l, guests))
	}
	return s, nil
}

func (b *balancer) port(l listener, guests map[int]string) port {
	p := port{ID: l.ID, Port: l.Port, Protocol: l.Protocol, Certificates: l.Certificates, Redirect: l.Redirect, Sources: l.Sources, Limit: l.Limit, IdleSeconds: l.IdleSeconds, Method: l.Method, ProxyProtocol: l.ProxyProtocol, Check: l.Check, Targets: []aim{}}
	checked := b.Seen.Targets[l.ID]
	for _, t := range l.Targets {
		c, known := checked[t.ID]
		if !known {
			c = condition{"unknown", ""}
		}
		p.Targets = append(p.Targets, aim{ID: t.ID, VMID: t.VMID, Name: guests[t.VMID], Address: t.Address, Port: t.Port, Weight: t.Weight, State: c.State, Why: c.Why})
	}
	return p
}

// namesFor returns the names of the guests of a virtual datacenter that the caller may see,
// if a target needs one. Without an answer of the cluster there are no names.
func namesFor(c *api.Call, home vdc.Place, all []balancer) map[int]string {
	out := map[int]string{}
	if !slices.ContainsFunc(all, func(b balancer) bool {
		return slices.ContainsFunc(b.Listeners, func(l listener) bool {
			return slices.ContainsFunc(l.Targets, func(t target) bool { return t.VMID != 0 })
		})
	}) {
		return out
	}
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	conn, err := c.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), home.Connection)
	var guests []member
	if err == nil {
		guests, err = proxmox.Get[[]member](ctx, c.Proxmox, conn, "/cluster/resources?type=vm")
	}
	if err != nil {
		c.Log.Warn("cannot read the names of targets", "connection", home.Connection, "error", err)
	}
	for _, g := range guests {
		if g.Pool != home.Pool || g.Pool == "" {
			continue
		}
		on := authz.VM(home.Connection, g.Node, g.Type, strconv.Itoa(g.VMID))
		on.Pool, on.Tags = g.Pool, tenant.Tags(g.Tags)
		if c.Can("vm.view", on) == nil {
			out[g.VMID] = g.Name
		}
	}
	return out
}

// answer shows one balancer.
func answer(c *api.Call, status int, home vdc.Place, id string) error {
	b, err := balancerIn(c.Context(), c.DB, home.ID, id, "")
	if err != nil {
		return err
	}
	all, err := show(c.Context(), c.Kit, []balancer{b}, home.Connection, namesFor(c, home, []balancer{b}))
	if err != nil {
		return err
	}
	return c.JSON(status, data{all[0]})
}

func showBalancer(c *api.Call, home vdc.Place) error {
	b, err := balancerIn(c.Context(), c.DB, home.ID, c.Param("balancer"), "")
	if err != nil {
		return err
	}
	change, err := lookAtChange(c, home, &b)
	if err != nil {
		return err
	}
	all, err := show(c.Context(), c.Kit, []balancer{b}, home.Connection, namesFor(c, home, []balancer{b}))
	if err != nil {
		return err
	}
	all[0].Change = change
	return c.JSON(http.StatusOK, data{all[0]})
}

func listBalancers(c *api.Call, home vdc.Place) error {
	ctx := c.Context()
	all, err := balancersOf(ctx, c.DB, `WHERE b.vdc_id = $1 ORDER BY b.name, b.id`, home.ID)
	if err != nil {
		return err
	}
	out, err := show(ctx, c.Kit, all, home.Connection, namesFor(c, home, all))
	if err != nil {
		return err
	}
	p, _, err := platformOf(ctx, c.DB, home.Connection)
	if err != nil {
		return err
	}
	templates, err := templatesOf(ctx, c.DB, `WHERE connection_id = $1`, home.Connection)
	if err != nil {
		return err
	}
	most, err := mostIn(ctx, c.DB, home.ID, p)
	if err != nil {
		return err
	}
	networks, err := networksFor(ctx, c.DB, home.ID)
	if err != nil {
		return err
	}
	why := ""
	if no := p.offers(templates); no != nil {
		why = no.Error()
	}
	answer := object{"balancers": out, "limit": most, "sizes": sizes, "networks": networks, "offered": why == "", "why": why}
	if answer["price"], err = priceFor(c, home); err != nil {
		return err
	}
	if ahead, err := lookAtOrder(c, home); err != nil {
		return err
	} else if ahead != nil {
		answer["order"] = ahead
	}
	return c.JSON(http.StatusOK, data{answer})
}

// offers says why a tenant cannot make a balancer now, or nil. It names no node.
func (p *platform) offers(templates []template) error {
	switch {
	case p.Paused:
		return refuse(http.StatusConflict, "BALANCERS_PAUSED", "Load balancers rest until the provider has compared them with an imported configuration. Those that serve go on.")
	case !p.Offered:
		return refuse(http.StatusConflict, "NOT_OFFERED", "The provider does not offer load balancers here.")
	case p.why(templates) != "":
		return errNotReady
	}
	return nil
}

var errNotReady = refuse(http.StatusConflict, "NOT_READY", "Load balancers cannot be made here at the moment. Ask the provider.")

func mostIn(ctx context.Context, db authz.Querier, vdc string, p platform) (most int, err error) {
	err = db.QueryRow(ctx, `SELECT coalesce((SELECT most FROM balancer_limits WHERE vdc_id = $1), $2)`, vdc, p.Most).Scan(&most)
	return most, err
}

// networksFor are the networks of a virtual datacenter that a balancer could stand in.
func networksFor(ctx context.Context, db authz.Querier, vdc string) ([]named, error) {
	rows, err := db.Query(ctx, `SELECT n.id, coalesce(nullif(n.display_name, ''), n.pve_name), s.cidr FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id JOIN vdc_subnets s ON s.vnet_id = n.id
		WHERE n.vdc_id = $1 AND s.ipam_enabled AND coalesce(nullif(n.zone_name, ''), nullif(v.sdn_zone_name, '')) IS NOT NULL ORDER BY 2, 1`, vdc)
	if err != nil {
		return nil, fmt.Errorf("list the networks for balancers: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[named])
	if err != nil {
		return nil, fmt.Errorf("list the networks for balancers: %w", err)
	}
	return slices.DeleteFunc(append([]named{}, all...), func(n named) bool {
		p, err := netip.ParsePrefix(n.CIDR)
		return err != nil || !p.Addr().Is4() || p.Bits() > 29
	}), nil
}

const (
	longestTitle = 64
	longestNote  = 1000
)

func called(name, note string) error {
	control := func(s string, but string) bool {
		return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && !strings.ContainsRune(but, r) })
	}
	switch {
	case name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > longestTitle || control(name, ""):
		return wrong("name", "A name is one line of up to 64 characters")
	case !utf8.ValidString(note) || utf8.RuneCountInString(note) > longestNote || control(note, "\n\t"):
		return wrong("note", "A note has up to 1000 characters")
	}
	return nil
}

// asField says a mistake in a listener as the routes say theirs.
func asField(err error) error {
	if f := (*fault)(nil); errors.As(err, &f) {
		return wrong(f.field, f.text)
	}
	return err
}

func refusedAs(err error, status int) bool {
	no := (*api.Refusal)(nil)
	return errors.As(err, &no) && no.Status == status
}

// untouched finds a target that nobody changed, as it is stored. Its guest may be gone by
// now, and that must not keep people from changing the rest.
func untouched(before []listener, listener string, t target) (target, bool) {
	for _, l := range before {
		for _, old := range l.Targets {
			if l.ID == listener && old.ID == t.ID && old.VMID == t.VMID && old.Port == t.Port && old.Weight == t.Weight && (t.VMID != 0 || old.Address == t.Address) {
				return old, true
			}
		}
	}
	return target{}, false
}

// kept says whether a listener is the one that is stored, whatever its targets are by now.
func kept(before []listener, l listener) (bool, error) {
	at := slices.IndexFunc(before, func(old listener) bool { return old.ID == l.ID })
	if at < 0 {
		return false, nil
	}
	l.Targets = slices.Clone(l.Targets)
	for i, t := range l.Targets {
		if old, same := untouched(before, l.ID, t); same {
			l.Targets[i] = old
		}
	}
	return alike(before[at:at+1], []listener{l})
}

// atField says which of several values a refusal is about.
func atField(err error, field string) error {
	no := (*api.Refusal)(nil)
	if !errors.As(err, &no) || no.Status != http.StatusBadRequest {
		return err
	}
	body, _ := no.Body.(object)
	text, _ := body["error"].(string)
	return wrong(field, text)
}

// wished checks the listeners that somebody asks for, and gives what is new its
// identifiers. before are those that the balancer has.
func wished(c *api.Call, f *field, before []listener, asked []port) ([]listener, error) {
	all := []listener{}
	for i := range asked {
		l := asked[i].listener()
		l.fill()
		all = append(all, l)
	}
	if err := fitTogether(all); err != nil {
		return nil, asField(err)
	}
	if err := keepNumbers(before, all); err != nil {
		return nil, asField(err)
	}
	for i := range all {
		same, err := kept(before, all[i])
		if err != nil {
			return nil, err
		}
		for j := range all[i].Targets {
			t := &all[i].Targets[j]
			old, stayed := untouched(before, all[i].ID, *t)
			err := f.settle(c, t)
			if stayed && refusedAs(err, http.StatusBadRequest) {
				// Nobody opens a guest further that he may not choose. A target that is none for
				// anybody any more gets nothing, so it may stay whatever else changes.
				if now := old; same || !errors.Is(err, errUnseen) && !f.serves(c.Context(), &now) {
					*t, err = old, nil
				} else {
					err = errKeptOnly
				}
			}
			if err != nil {
				return nil, atField(err, fmt.Sprintf("listeners[%d].targets[%d]", i, j))
			}
		}
	}
	return all, nil
}

var errCertificateOfNobody = wrong("certificates", "There is no such certificate in this virtual datacenter")

// certified locks the certificates that listeners name, so that nobody deletes them
// meanwhile. One of another virtual datacenter is not there.
func certified(ctx context.Context, tx pgx.Tx, vdc string, all []listener) error {
	want := certificatesIn(all)
	rows, err := tx.Query(ctx, `SELECT id FROM balancer_certificates WHERE vdc_id = $1 AND id = ANY($2) ORDER BY id FOR KEY SHARE`, vdc, want)
	if err != nil {
		return err
	}
	there, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err == nil && len(there) < len(want) {
		err = errCertificateOfNobody
	}
	return err
}

// shaped checks the size of the machines and their number.
func shaped(size string, machines int) error {
	if machines != 1 && machines != 2 {
		return wrong("machines", "A load balancer has one machine or two")
	}
	if _, known := sizeOf(size); !known {
		return wrong("size", "A size is small, medium or large")
	}
	return nil
}

// order is what a tenant asks for.
type order struct {
	Name      string `json:"name"`
	Note      string `json:"note"`
	Network   string `json:"networkId"`
	Pool      string `json:"publicPool"`
	Address   string `json:"publicAddressId"`
	Machines  int    `json:"machines"`
	Size      string `json:"size"`
	Listeners []port `json:"listeners"`
}

// check says what is wrong with an order, except for what only its transaction can know. It
// returns the network, the listeners to store, and the nodes where a machine could stand.
func (in *order) check(c *api.Call, home vdc.Place) (f *field, listeners []listener, nodes []string, err error) {
	ctx := c.Context()
	p, _, err := platformOf(ctx, c.DB, home.Connection)
	if err != nil {
		return nil, nil, nil, err
	}
	templates, err := templatesOf(ctx, c.DB, `WHERE connection_id = $1`, home.Connection)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := p.offers(templates); err != nil {
		return nil, nil, nil, err
	}
	in.Name, in.Note = strings.TrimSpace(in.Name), strings.TrimSpace(in.Note)
	if err := called(in.Name, in.Note); err != nil {
		return nil, nil, nil, err
	}
	if (in.Pool == "") == (in.Address == "") {
		return nil, nil, nil, wrong("publicPool", "Name a pool of public addresses, or an address that you have already")
	}
	if err := shaped(in.Size, in.Machines); err != nil {
		return nil, nil, nil, err
	}
	if f, err = fieldOf(ctx, c.Kit, home.ID, in.Network); err != nil {
		return nil, nil, nil, err
	}
	if err := f.fits(netip.Prefix{}); err != nil {
		return nil, nil, nil, err
	}
	if err := f.room(); err != nil {
		return nil, nil, nil, err
	}
	if listeners, err = wished(c, f, nil, in.Listeners); err != nil {
		return nil, nil, nil, err
	}
	if on, err := firewallOn(ctx, c.Kit, f.conn); err != nil {
		return nil, nil, nil, err
	} else if !on {
		return nil, nil, nil, errFirewallOff
	}
	nodes, err = p.standing(ctx, c.Kit, f.conn, templates, f.Bridge)
	return f, listeners, nodes, err
}

func createBalancer(c *api.Call, home vdc.Place) error {
	var in order
	if err := read(c, &in); err != nil {
		return err
	}
	ctx := c.Context()
	f, listeners, nodes, err := in.check(c, home)
	if err != nil {
		return err
	}
	b := in.balancer(home, f, listeners)
	_, err = k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: b.Run, Kind: makeRun, Title: "Make the balancer", Target: b.Name, Tenant: home.Tenant, Lock: lockOf(b.ID), Plan: b.ID, Steps: makeSteps}, func(tx pgx.Tx) error {
		a, err := b.order(ctx, tx, home, f, nodes, in, c.Caller.UserID)
		if err != nil {
			return err
		}
		return told(c, tx, home, audit.Entry{Action: "create", ResourceType: "balancer", ResourceID: b.ID, ResourceName: b.Name,
			Details: object{"vdcId": home.ID, "vdc": home.Name, "publicAddress": a.IP.String(), "networkId": f.ID, "machines": b.Machines, "size": b.Size, "listeners": summary(b.Listeners)}})
	})
	if err != nil {
		return err
	}
	return answer(c, http.StatusAccepted, home, b.ID)
}

// balancer is a new one as somebody ordered it.
func (in *order) balancer(home vdc.Place, f *field, listeners []listener) balancer {
	return balancer{ID: ids.UUID(), VDC: home.ID, Network: f.ID, Name: in.Name, Note: in.Note, Size: in.Size, Machines: in.Machines, Listeners: listeners, Run: ids.UUID()}
}

// order stores a new balancer and takes its public address, or says why it cannot be had.
// nodes are those where a machine could stand.
func (b *balancer) order(ctx context.Context, tx pgx.Tx, home vdc.Place, f *field, nodes []string, in order, by string) (publicips.Address, error) {
	none := publicips.Address{}
	if err := oneMore(ctx, tx, home); err != nil {
		return none, err
	}
	a, err := publicips.Take(ctx, tx, publicips.Wish{VDC: home.ID, ID: in.Address, Pool: in.Pool, By: by}, b.owner())
	if err != nil {
		return none, err
	}
	b.PublicIP = a.ID
	site, err := publicips.SiteOf(ctx, tx, a.ID)
	if err != nil {
		return none, err
	}
	if err := f.fits(site.Network); err != nil {
		return none, err
	}
	if !slices.ContainsFunc(nodes, func(node string) bool { return !slices.Contains(site.MissingOn, node) }) {
		return none, errNotReady
	}
	if err := certified(ctx, tx, home.ID, b.Listeners); err != nil {
		return none, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, note, size, machines, listeners, mac_a, mac_b, state, run_id, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, nullif($14, ''), $15, $15)`,
		b.ID, b.VDC, b.Network, b.PublicIP, b.Name, b.Note, b.Size, b.Machines, b.Listeners, ipam.NewMAC(), ipam.NewMAC(), building, b.Run, by, now()); duplicate(err) {
		return none, errNameTaken
	} else if err != nil {
		return none, err
	}
	return a, nil
}

var (
	errNameTaken   = refuse(http.StatusConflict, "NAME_TAKEN", "Another load balancer of this virtual datacenter has this name")
	errFirewallOff = refuse(http.StatusConflict, "CLUSTER_FIREWALL_OFF", "The firewall of the cluster is off, so nothing would protect a load balancer. Only the provider can switch it on.")
)

func lockOf(balancer string) string { return "balancer:" + balancer }

// oneMore makes sure, for the rest of a transaction, that one more balancer may be made in a
// virtual datacenter.
func oneMore(ctx context.Context, tx pgx.Tx, home vdc.Place) error {
	// Two requests for the last place wait for each other here.
	if _, err := tx.Exec(ctx, `SELECT FROM vdcs WHERE id = $1 FOR NO KEY UPDATE`, home.ID); err != nil {
		return err
	}
	var p platform
	if err := p.scan(tx.QueryRow(ctx, `SELECT `+platformColumns+` FROM balancer_platforms WHERE connection_id = $1 FOR SHARE`, home.Connection)); err != nil {
		return err
	}
	if p.Paused || !p.Offered {
		return p.offers(nil)
	}
	most, err := mostIn(ctx, tx, home.ID, p)
	if err != nil {
		return err
	}
	var has int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM balancers WHERE vdc_id = $1`, home.ID).Scan(&has); err != nil {
		return err
	}
	if has >= most {
		return refuse(http.StatusConflict, "BALANCER_LIMIT", fmt.Sprintf("This virtual datacenter may have %d load balancers, and has them all.", most))
	}
	return nil
}

// summary says in the audit log what a balancer opens, and to whom.
func summary(all []listener) (out []object) {
	for _, l := range all {
		targets := []string{}
		for _, t := range l.Targets {
			targets = append(targets, socket{t.Address, t.Port}.word())
		}
		out = append(out, object{"port": l.Port, "protocol": l.Protocol, "sources": l.Sources, "targets": targets, "certificates": l.Certificates})
	}
	return out
}

// goOn lets the last work on a balancer go on.
func goOn(c *api.Call, home vdc.Place) error {
	ctx := c.Context()
	b, err := balancerIn(ctx, c.DB, home.ID, c.Param("balancer"), "")
	if err != nil {
		return err
	}
	if err := awake(ctx, c.DB, home.Connection); err != nil {
		return err
	}
	runs := k8sruns.Of(c.Kit)
	v, err := runs.Read(ctx, b.Run, 0)
	if err != nil && !api.IsRefusal(err) {
		return err
	}
	switch {
	case v != nil && v.Status == k8sruns.Running:
		return errWorks
	case v == nil || !v.CanGoOn:
		return refuse(http.StatusConflict, "NOTHING_TO_CONTINUE", "No work on this load balancer has stopped")
	}
	if err := runs.GoOn(c, v.ID, false); errors.Is(err, k8sruns.ErrBusy) {
		return errWorks
	} else if err != nil {
		return err
	}
	return answer(c, http.StatusAccepted, home, b.ID)
}

var errWorks = refuse(http.StatusConflict, "BUSY", "Work on this load balancer still goes on. Wait for its end.")
