package k8sbuild

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The roles of machines.
const (
	server = "server"
	worker = "worker"
)

// Layout is a cluster as someone wants it.
type Layout struct {
	Name       string `json:"name"`
	Connection string `json:"connectionId"`
	Version    string `json:"version"` // of k3s, the stable one when empty
	// Storage is for the disks, Images for the image they are made from. Snippets
	// takes the host key of a machine to its first start. Without it the first key
	// that answers is trusted, which TrustFirst must allow.
	Storage    string `json:"storage"`
	Images     string `json:"imageStorage"`
	Snippets   string `json:"snippetStorage,omitempty"`
	TrustFirst bool   `json:"acceptFirstKey,omitempty"`

	Bridge  string   `json:"bridge"`
	VLAN    int      `json:"vlan,omitempty"`
	CIDR    string   `json:"cidr"` // the network of the machines
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns,omitempty"`
	// VIP is the address of the API server when there are several servers.
	VIP string `json:"vip,omitempty"`

	Servers  Size    `json:"servers"`
	Workers  Size    `json:"workers"`
	Machines []Place `json:"machines,omitempty"`

	Pods     string   `json:"podCidr,omitempty"`
	Services string   `json:"serviceCidr,omitempty"`
	Disable  []string `json:"disable,omitempty"` // parts of k3s to leave out
	Keys     string   `json:"sshKeys,omitempty"` // of people who may sign in to the machines

	AddOns []k8sbricks.Request `json:"addOns,omitempty"`

	// Set here, not by the caller.
	Sum   string `json:"sum,omitempty"`   // the SHA-256 of k3s
	Login string `json:"login,omitempty"` // the public key of ProxCenter
}

// Size is how large machines are.
type Size struct {
	Cores  int `json:"cores"`
	Memory int `json:"memory"` // MiB
	Disk   int `json:"disk"`   // GiB
}

// Place is one machine.
type Place struct {
	Role    string `json:"role"`
	Node    string `json:"node"`
	Address string `json:"address"`
	VMID    int    `json:"vmid,omitempty"` // chosen here when 0
	Name    string `json:"name,omitempty"` // set here
}

const (
	mostWorkers = 50
	mostAtOnce  = 5 // workers in one change of a cluster
)

var (
	nameForm    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`) // room for the names of its nodes
	storageForm = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,99}$`)
	nodeForm    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	bridgeForm  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	parts       = []string{"servicelb", "local-storage", "traefik", "metrics-server"}
)

func wrong(field string) error {
	return refuse(400, "invalid_layout", map[string]any{"field": field})
}

func (s *Size) check(field string, standard Size) error {
	if *s == (Size{}) {
		*s = standard
	}
	if s.Cores < 1 || s.Cores > 512 || s.Memory < 2048 || s.Memory > 4<<20 || s.Disk < 10 || s.Disk > 64<<10 {
		return wrong(field)
	}
	return nil
}

func network(text string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(text))
	return p.Masked(), err == nil && p.Addr().Is4()
}

// host reads an address that a machine in a network can have.
func host(text string, in netip.Prefix) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(text))
	return a, err == nil && a.Is4() && in.Contains(a) && a != in.Addr() && in.Contains(a.Next()) && !k8s.Blocked(a)
}

// check checks what needs no look at Proxmox, and sets what was left out.
func (l *Layout) check() error {
	l.Name, l.Sum, l.Login = strings.TrimSpace(l.Name), "", ""
	switch {
	case !nameForm.MatchString(l.Name):
		return wrong("name")
	case !storageForm.MatchString(l.Storage):
		return wrong("storage")
	case !storageForm.MatchString(l.Images):
		return wrong("imageStorage")
	case l.Snippets != "" && !storageForm.MatchString(l.Snippets):
		return wrong("snippetStorage")
	case l.Snippets == "" && !l.TrustFirst:
		return bad("first_key_unconfirmed")
	case !bridgeForm.MatchString(l.Bridge):
		return wrong("bridge")
	case l.VLAN < 0 || l.VLAN > 4094:
		return wrong("vlan")
	}
	if _, ok := parseVersion(l.Version); l.Version != "" && !ok {
		return wrong("version")
	}
	in, ok := network(l.CIDR)
	if !ok || in.Bits() < 8 || in.Bits() > 30 {
		return wrong("cidr")
	}
	l.CIDR = in.String()
	if err := l.Servers.check("servers", Size{2, 4096, 20}); err != nil {
		return err
	}
	if err := l.Workers.check("workers", Size{2, 4096, 40}); err != nil {
		return err
	}
	servers, workers := 0, 0
	for i := range l.Machines {
		switch m := &l.Machines[i]; m.Role {
		case server:
			servers++
			m.Name = l.Name + "-cp-" + strconv.Itoa(servers)
		case worker:
			workers++
			m.Name = l.Name + "-worker-" + strconv.Itoa(workers)
		default:
			return wrong("machines")
		}
	}
	// etcd needs a majority, so an even number is no safer than one less.
	if servers != 1 && servers != 3 && servers != 5 || workers > mostWorkers {
		return wrong("machines")
	}
	if servers > 1 && l.VIP == "" {
		return wrong("vip")
	}
	if servers == 1 {
		l.VIP = ""
	}
	if err := l.places(in, l.Machines, nil); err != nil {
		return err
	}
	for i, d := range l.DNS {
		a, err := netip.ParseAddr(strings.TrimSpace(d))
		if err != nil || i > 2 {
			return wrong("dns")
		}
		l.DNS[i] = a.String()
	}
	if len(l.DNS) == 0 {
		l.DNS = []string{l.Gateway}
	}
	ranges := []netip.Prefix{in}
	for _, r := range []struct {
		text  *string
		is    string
		field string
	}{{&l.Pods, "10.42.0.0/16", "podCidr"}, {&l.Services, "10.43.0.0/16", "serviceCidr"}} {
		if *r.text == "" {
			*r.text = r.is
		}
		p, ok := network(*r.text)
		if !ok || p.Bits() > 22 || slices.ContainsFunc(ranges, p.Overlaps) {
			return wrong(r.field)
		}
		*r.text, ranges = p.String(), append(ranges, p)
	}
	for _, d := range l.Disable {
		if !slices.Contains(parts, d) {
			return wrong("disable")
		}
	}
	l.Keys = strings.TrimSpace(l.Keys)
	for line := range strings.Lines(l.Keys) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if _, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line)); err != nil || len(options) > 0 || len(l.Keys) > 16<<10 {
			return wrong("sshKeys")
		}
	}
	return l.addOns()
}

func (l *Layout) addOns() error {
	seen := map[string]bool{}
	for _, a := range l.AddOns {
		var o map[string]any
		if seen[a.Brick] || !slices.Contains([]string{"csi", "metallb", "kyverno"}, a.Brick) || json.Unmarshal(a.Options, &o) != nil {
			return wrong("addOns")
		}
		if o["pastedToken"] != nil { // it would be in the plan
			return wrong("addOns")
		}
		seen[a.Brick] = true
	}
	if seen["metallb"] && !slices.Contains(l.Disable, "servicelb") {
		l.Disable = append(l.Disable, "servicelb") // both would take the same Services
	}
	return nil
}

// places checks the addresses of machines, which must be free of each other and of
// others that are taken.
func (l *Layout) places(in netip.Prefix, all []Place, taken []string) error {
	seen := map[netip.Addr]bool{}
	add := func(text, field string, needed bool) (string, error) {
		if text == "" && !needed {
			return "", nil
		}
		a, ok := host(text, in)
		if !ok || seen[a] {
			return "", refuse(400, "invalid_layout", map[string]any{"field": field, "address": text})
		}
		seen[a] = true
		return a.String(), nil
	}
	for _, t := range taken {
		if a, err := netip.ParseAddr(t); err == nil {
			seen[a] = true
		}
	}
	var err error
	if l.Gateway, err = add(l.Gateway, "gateway", true); err != nil {
		return err
	}
	if l.VIP, err = add(l.VIP, "vip", false); err != nil {
		return err
	}
	for i := range all {
		if !nodeForm.MatchString(all[i].Node) || all[i].VMID != 0 && (all[i].VMID < 100 || all[i].VMID > 999999999) {
			return wrong("machines")
		}
		if all[i].Address, err = add(all[i].Address, "machines", true); err != nil {
			return err
		}
	}
	return nil
}

func (l *Layout) names() (out []string) {
	for _, m := range l.Machines {
		out = append(out, m.Name)
	}
	return out
}

func (l *Layout) size(role string) Size {
	if role == server {
		return l.Servers
	}
	return l.Workers
}

type storage struct {
	Storage string `json:"storage"`
	Content string `json:"content"`
	Active  int    `json:"active"`
}

func (s storage) holds(kind string) bool { return slices.Contains(strings.Split(s.Content, ","), kind) }

// fits checks the layout against Proxmox, and gives numbers to the machines.
func (l *Layout) fits(c *api.Call) error {
	conn, err := c.PVE(l.Connection)
	if err != nil {
		return err
	}
	nodes, err := onlineNodes(c, conn)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, m := range l.Machines {
		if seen[m.Node] {
			continue
		}
		seen[m.Node] = true
		if !nodes[m.Node] {
			return refuse(409, "node_offline", map[string]any{"node": m.Node})
		}
		all, err := proxmox.Get[[]storage](c.Context(), c.Proxmox, conn, "/nodes/"+url.PathEscape(m.Node)+"/storage?enabled=1")
		if err != nil {
			return err
		}
		for _, want := range [][3]string{{l.Storage, "images", "storage"}, {l.Images, "import", "imageStorage"}, {l.Snippets, "snippets", "snippetStorage"}} {
			if want[0] != "" && !slices.ContainsFunc(all, func(s storage) bool { return s.Storage == want[0] && s.Active == 1 && s.holds(want[1]) }) {
				return refuse(409, "storage_unusable", map[string]any{"node": m.Node, "storage": want[0], "content": want[1], "field": want[2]})
			}
		}
	}
	return number(c, conn, l.Connection, l.Machines)
}

// number gives a free number to each machine without one, and checks the others.
func number(c *api.Call, conn proxmox.Connection, connection string, all []Place) error {
	used, err := numbers(c, conn, connection)
	if err != nil {
		return err
	}
	for _, m := range all {
		if m.VMID != 0 {
			if used[m.VMID] {
				return refuse(409, "vmid_taken", map[string]any{"vmid": m.VMID})
			}
			used[m.VMID] = true
		}
	}
	next, err := nextNumber(c, conn)
	if err != nil {
		return err
	}
	for i := range all {
		if all[i].VMID != 0 {
			continue
		}
		for used[next] {
			next++
		}
		all[i].VMID, used[next] = next, true
	}
	return nil
}

// numbers are those of the guests on a connection, and of machines that a run is
// about to make.
func numbers(c *api.Call, conn proxmox.Connection, connection string) (map[int]bool, error) {
	guests, err := proxmox.Get[[]struct {
		VMID int `json:"vmid"`
	}](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT vmid FROM k8s_machines WHERE connection_id = $1`, connection)
	if err != nil {
		return nil, err
	}
	ours, err := pgx.CollectRows(rows, pgx.RowTo[int])
	used := map[int]bool{}
	for _, g := range guests {
		used[g.VMID] = true
	}
	for _, id := range ours {
		used[id] = true
	}
	return used, err
}

func nextNumber(c *api.Call, conn proxmox.Connection) (int, error) {
	next, err := proxmox.Get[json.RawMessage](c.Context(), c.Proxmox, conn, "/cluster/nextid")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.Trim(string(next), `"`))
}

func onlineNodes(c *api.Call, conn proxmox.Connection) (map[string]bool, error) {
	all, err := proxmox.Get[[]struct{ Node, Status string }](c.Context(), c.Proxmox, conn, "/nodes")
	out := map[string]bool{}
	for _, n := range all {
		out[n.Node] = n.Status == "online"
	}
	return out, err
}

// keyPair is an SSH key.
type keyPair struct {
	Private string `json:"private"`
	Public  string `json:"public"` // as in authorized_keys
}

func newKey(comment string) (k keyPair, err error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return k, err
	}
	block, err := ssh.MarshalPrivateKey(private, comment)
	if err != nil {
		return k, err
	}
	p, err := ssh.NewPublicKey(public)
	if err != nil {
		return k, err
	}
	return keyPair{string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p))) + " " + comment}, nil
}

// fingerprint is that of a public key.
func fingerprint(public string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(public))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(key)
}

func newHostKeys(names []string) (firstKeys, error) {
	out := firstKeys{}
	for _, name := range names {
		k, err := newKey(name)
		if err != nil {
			return nil, err
		}
		out[name] = k
	}
	return out, nil
}

// word is a random text of n bytes, as hexadecimal digits.
func word(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // it never fails
	return hex.EncodeToString(b)
}

// offer is what a Proxmox node has for machines.
type offer struct {
	Node     string   `json:"node"`
	Online   bool     `json:"online"`
	Disks    []string `json:"disks"`    // storages for disks
	Images   []string `json:"images"`   // storages an image can be downloaded to
	Snippets []string `json:"snippets"` // storages for the first settings of a machine
	Bridges  []string `json:"bridges"`
}

// showPlaces shows what the nodes of a connection have, for the form.
func showPlaces(c *api.Call) error {
	connection := c.R.URL.Query().Get("connection")
	if err := provisions(c, connection); err != nil {
		return err
	}
	conn, err := c.PVE(connection)
	if err != nil {
		return err
	}
	nodes, err := onlineNodes(c, conn)
	if err != nil {
		return err
	}
	// Without SSH, nothing can write a snippet.
	var withSSH bool
	if err := c.DB.QueryRow(c.Context(), `SELECT "sshEnabled" FROM "Connection" WHERE id = $1`, connection).Scan(&withSSH); err != nil {
		return err
	}
	out := []offer{}
	for _, name := range slices.Sorted(maps.Keys(nodes)) {
		o := offer{Node: name, Online: nodes[name], Disks: []string{}, Images: []string{}, Snippets: []string{}, Bridges: []string{}}
		if o.Online {
			all, err := proxmox.Get[[]storage](c.Context(), c.Proxmox, conn, "/nodes/"+url.PathEscape(name)+"/storage?enabled=1")
			if err != nil {
				return err
			}
			for _, s := range all {
				for content, to := range map[string]*[]string{"images": &o.Disks, "import": &o.Images, "snippets": &o.Snippets} {
					if s.Active == 1 && s.holds(content) && (content != "snippets" || withSSH) {
						*to = append(*to, s.Storage)
					}
				}
			}
			bridges, err := proxmox.Get[[]struct{ Iface string }](c.Context(), c.Proxmox, conn, "/nodes/"+url.PathEscape(name)+"/network?type=any_bridge")
			if err != nil {
				return err
			}
			for _, b := range bridges {
				if bridgeForm.MatchString(b.Iface) {
					o.Bridges = append(o.Bridges, b.Iface)
				}
			}
		}
		out = append(out, o)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"nodes": out, "ssh": withSSH}})
}
