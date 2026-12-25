package k8sbuild

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The image of every machine. A new one means a new checksum.
const (
	imageURL  = "https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img"
	imageSum  = "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2"
	imageFile = "ubuntu-24.04-server-cloudimg-amd64-20261213.qcow2" // Proxmox does not import a file named .img
)

// user is who ProxCenter is on the machines. cloud-init lets it use sudo.
const user = "proxcenter"

// The states of a machine.
const (
	planned = "planned" // it may be there, if the answer to its creation was lost
	made    = "made"
	started = "started" // it was signed in to, and its host key is pinned
	joined  = "joined"
)

type machine struct {
	ID, Run, Connection, Node string
	VMID                      int
	Name, Role, Address, UUID string
	HostKey                   *string // the fingerprint
	State                     string
}

// plan stores machines that a run is about to make. Their identifiers are chosen
// here, before anything is made.
func plan(ctx context.Context, tx pgx.Tx, build, run string, l *Layout, all []Place) error {
	for _, m := range all {
		if _, err := tx.Exec(ctx, `INSERT INTO k8s_machines (id, build_id, run_id, connection_id, node, vmid, name, role, address, uuid, state, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'planned', $11)`,
			ids.CUID(), build, run, l.Connection, m.Node, m.VMID, m.Name, m.Role, m.Address, ids.UUID(), time.Now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

// site is a cluster that a run works on, with its machines.
type site struct {
	*k8sruns.Run
	build    string
	cluster  string // "" until it was added to ProxCenter
	layout   Layout
	secrets  secrets
	machines []*machine // servers first, then by name
	conn     proxmox.Connection
	net      *Network
}

var errNoRecord = errors.New("ProxCenter has no record any more of how this cluster was built")

// open reads a cluster that was built here.
func open(r *k8sruns.Run, build string) (*site, error) {
	s := &site{Run: r, build: build, net: NetworkOf(r.Kit)}
	var sealed string
	var cluster *string
	err := r.DB.QueryRow(r.Context(), `SELECT cluster_id, layout, secret_enc FROM k8s_builds WHERE id = $1 AND tenant_id = $2`, build, r.Caller.Tenant).Scan(&cluster, &s.layout, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoRecord
	}
	if err != nil {
		return nil, err
	}
	if cluster != nil {
		s.cluster = *cluster
	}
	text, err := r.Keys.Decrypt(sealed)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(text), &s.secrets); err != nil {
		return nil, err
	}
	r.Hide(s.secrets.Key)
	r.Hide(s.secrets.Token)
	if s.machines, err = machinesOf(r.Context(), r, build); err != nil {
		return nil, err
	}
	s.conn, err = r.PVE(s.layout.Connection)
	return s, err
}

func machinesOf(ctx context.Context, r *k8sruns.Run, build string) ([]*machine, error) {
	rows, err := r.DB.Query(ctx, `SELECT id, run_id, connection_id, node, vmid, name, role, address, uuid, host_key, state FROM k8s_machines WHERE build_id = $1 ORDER BY role, length(name), name`, build)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToAddrOfStructByPos[machine])
}

func (s *site) servers() []*machine {
	return slices.DeleteFunc(slices.Clone(s.machines), func(m *machine) bool { return m.Role != server })
}

// of returns the machines that a run plans to make.
func (s *site) of(run string) []*machine {
	return slices.DeleteFunc(slices.Clone(s.machines), func(m *machine) bool { return m.Run != run })
}

func (s *site) named(name string) *machine {
	if i := slices.IndexFunc(s.machines, func(m *machine) bool { return m.Name == name }); i >= 0 {
		return s.machines[i]
	}
	return nil
}

func (s *site) save(m *machine) error {
	_, err := s.DB.Exec(s.Through(), `UPDATE k8s_machines SET node = $2, vmid = $3, host_key = $4, state = $5, uuid = $6 WHERE id = $1`, m.ID, m.Node, m.VMID, m.HostKey, m.State, m.UUID)
	return err
}

func (s *site) nodes() (map[string]bool, error) { return onlineNodes(s.Call, s.conn) }

func (s *site) pve(method, path string, form proxmox.Form) (json.RawMessage, error) {
	q := proxmox.Request{Method: method, Path: path}
	if form != nil {
		q.Body = form
	}
	return s.Proxmox.PVE(s.Through(), s.conn, q)
}

// done waits for the task in an answer. The task goes on when the run is stopped,
// and the next look finds what it did.
func (s *site) done(node string, raw json.RawMessage, within time.Duration) error {
	var task string
	if _ = json.Unmarshal(raw, &task); task == "" {
		return nil
	}
	return s.Proxmox.WaitForTask(s.Context(), s.conn, node, task, proxmox.TaskWait{Timeout: within, Interval: min(3*time.Second, s.net.Pause), AcceptWarnings: true})
}

// images puts the image on every node that needs it.
func (s *site) images(all []*machine) error {
	seen := map[string]bool{}
	for _, m := range all {
		if seen[m.Node] {
			continue
		}
		seen[m.Node] = true
		if err := s.image(m.Node); err != nil {
			return err
		}
	}
	return nil
}

func (s *site) volume() string { return s.layout.Images + ":import/" + imageFile }

func (s *site) image(node string) error {
	at := "/nodes/" + url.PathEscape(node) + "/storage/" + url.PathEscape(s.layout.Images)
	has := func() (bool, error) {
		files, err := proxmox.Get[[]struct{ VolID string }](s.Context(), s.Proxmox, s.conn, at+"/content?content=import")
		return slices.ContainsFunc(files, func(f struct{ VolID string }) bool { return f.VolID == s.volume() }), err
	}
	if there, err := has(); there || err != nil {
		if there {
			s.Say("%s has the image.", node)
		}
		return err
	}
	s.Say("%s downloads %s.", node, imageURL)
	raw, err := s.pve(http.MethodPost, at+"/download-url", proxmox.Form{{"content", "import"}, {"filename", imageFile}, {"url", imageURL}, {"checksum", imageSum}, {"checksum-algorithm", "sha256"}})
	if refused, ok := errors.AsType[*proxmox.StatusError](err); ok && refused.Status == http.StatusForbidden {
		return fmt.Errorf("Proxmox does not let the account of the connection download to “%s”. It needs Datastore.AllocateTemplate on /storage/%s, and Sys.AccessNetwork on /nodes/%s or Sys.Audit and Sys.Modify on /", s.layout.Images, s.layout.Images, node)
	}
	if err != nil && !proxmox.MaybeDone(err) {
		return err
	}
	if err == nil {
		if err := s.done(node, raw, 30*time.Minute); err != nil {
			return err
		}
	}
	return s.Until(time.Minute, s.net.Pause, "the image did not arrive on "+node, has)
}

// guest is a machine as Proxmox has it now.
type guest struct {
	node, status, lock string
	config             map[string]any
}

func (g *guest) text(key string) string { s, _ := g.config[key].(string); return s }

// errOther says that a number belongs to a machine that is not the one of the run.
var errOther = errors.New("another machine has its number now")

// find returns a machine of ours, or nil when nothing has its number. It fails
// with errOther when the machine there does not have the name and the identifier
// that were stored before ours was made.
func (s *site) find(m *machine) (*guest, error) {
	all, err := proxmox.Get[[]struct {
		VMID               int `json:"vmid"`
		Node, Type, Status string
	}](s.Through(), s.Proxmox, s.conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	if all == nil {
		return nil, errors.New("Proxmox listed no machines")
	}
	for _, g := range all {
		if g.VMID != m.VMID {
			continue
		}
		if g.Type != "qemu" {
			return nil, errOther
		}
		config, err := proxmox.Get[map[string]any](s.Through(), s.Proxmox, s.conn, fmt.Sprintf("/nodes/%s/qemu/%d/config", url.PathEscape(g.Node), m.VMID))
		if err != nil {
			return nil, err
		}
		found := &guest{node: g.Node, status: g.Status, config: config}
		found.lock = found.text("lock")
		if found.text("name") != m.Name || !strings.EqualFold(uuidOf(found.text("smbios1")), m.UUID) {
			return nil, errOther
		}
		return found, nil
	}
	return nil, nil
}

// uuidOf reads the identifier in the smbios1 line of a machine.
func uuidOf(line string) string {
	for part := range strings.SplitSeq(line, ",") {
		if id, ok := strings.CutPrefix(strings.TrimSpace(part), "uuid="); ok {
			return id
		}
	}
	return ""
}

func (s *site) at(node string, m *machine) string {
	return "/nodes/" + url.PathEscape(node) + "/qemu/" + strconv.Itoa(m.VMID)
}

// make makes the machines that are not there yet, and starts them.
func (s *site) make(all []*machine) error {
	for _, m := range all {
		if err := s.Check(); err != nil {
			return err
		}
		if err := s.makeOne(m); err != nil {
			return fmt.Errorf("%s: %w", m.Name, err)
		}
	}
	return nil
}

func (s *site) makeOne(m *machine) error {
	if m.State != planned && m.State != made {
		return nil
	}
	found, err := s.settled(m)
	if errors.Is(err, errOther) && m.State == planned {
		// Nothing of ours has the number, because ours would have the identifier.
		old := m.VMID
		used, err := numbers(s.Call, s.conn, m.Connection)
		if err != nil {
			return err
		}
		for m.VMID = old + 1; used[m.VMID]; m.VMID++ {
		}
		s.Warn("Another machine has the number %d by now. %s gets %d.", old, m.Name, m.VMID)
		if err := s.save(m); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	disk := "scsi0"
	if found != nil && found.text(disk) == "" { // its creation broke off
		s.Warn("The machine %d has no disk, so it is made again.", m.VMID)
		if err := s.destroyOne(m); err != nil {
			return err
		}
		found = nil
	}
	if found == nil {
		if err := s.create(m); err != nil {
			return err
		}
		if found, err = s.settled(m); err != nil {
			return err
		}
		if found == nil || found.text(disk) == "" {
			return errors.New("Proxmox did not make the machine")
		}
	}
	size := s.layout.size(m.Role)
	if m.State == planned {
		raw, err := s.pve(http.MethodPut, s.at(found.node, m)+"/resize", proxmox.Form{{"disk", disk}, {"size", strconv.Itoa(size.Disk) + "G"}})
		if err != nil {
			return err
		}
		if err := s.done(found.node, raw, 0); err != nil {
			return err
		}
	}
	m.State, m.Node = made, found.node
	if err := s.save(m); err != nil {
		return err
	}
	if found.status == "running" {
		return nil
	}
	raw, err := s.pve(http.MethodPost, s.at(found.node, m)+"/status/start", nil)
	if err != nil {
		return err
	}
	if err := s.done(found.node, raw, 0); err != nil {
		return err
	}
	s.Say("%s runs on %s as %d, with the address %s.", m.Name, m.Node, m.VMID, m.Address)
	return nil
}

// settled is find, once Proxmox is done with what it does to the machine.
func (s *site) settled(m *machine) (found *guest, err error) {
	var failed error
	err = s.Until(15*time.Minute, s.net.Pause, "Proxmox was not done with the machine", func() (bool, error) {
		found, failed = s.find(m)
		return failed != nil || found == nil || found.lock == "", nil
	})
	return found, cmp.Or(failed, err)
}

func (s *site) create(m *machine) error {
	size, prefix := s.layout.size(m.Role), s.layout.CIDR[strings.LastIndex(s.layout.CIDR, "/"):]
	card := "virtio,bridge=" + s.layout.Bridge
	if s.layout.VLAN > 0 {
		card += ",tag=" + strconv.Itoa(s.layout.VLAN)
	}
	keys := s.layout.Login
	if s.layout.Keys != "" {
		keys += "\n" + s.layout.Keys
	}
	form := proxmox.Form{
		{"vmid", strconv.Itoa(m.VMID)}, {"name", m.Name}, {"tags", "proxcenter;" + s.layout.Name}, {"description", "Node of the Kubernetes cluster " + s.layout.Name + ", made by ProxCenter"},
		{"smbios1", "uuid=" + m.UUID}, {"ostype", "l26"}, {"cores", strconv.Itoa(size.Cores)}, {"sockets", "1"}, {"cpu", "x86-64-v2-AES"}, {"memory", strconv.Itoa(size.Memory)},
		{"scsihw", "virtio-scsi-single"}, {"scsi0", s.layout.Storage + ":0,import-from=" + s.volume() + ",discard=on,iothread=1"}, {"ide2", s.layout.Storage + ":cloudinit"}, {"boot", "order=scsi0"},
		{"serial0", "socket"}, {"vga", "serial0"}, {"agent", "enabled=1"}, {"onboot", "1"}, {"net0", card},
		{"ciuser", user}, {"sshkeys", proxmox.Escape(keys)}, {"ipconfig0", "ip=" + m.Address + prefix + ",gw=" + s.layout.Gateway}, {"nameserver", strings.Join(s.layout.DNS, " ")}, {"ciupgrade", "0"},
	}
	if s.layout.Snippets != "" {
		if err := s.snippet(m, m.Node, true); err != nil {
			return err
		}
		form = append(form, [2]string{"cicustom", "vendor=" + s.layout.Snippets + ":snippets/" + snippetOf(m)})
	}
	raw, err := s.pve(http.MethodPost, "/nodes/"+url.PathEscape(m.Node)+"/qemu", form)
	if proxmox.MaybeDone(err) {
		s.Warn("Proxmox did not answer whether it makes %s. Looking for it.", m.Name)
		return s.Until(2*time.Minute, s.net.Pause, "Proxmox did not make the machine", func() (bool, error) {
			found, err := s.find(m)
			return found != nil, err
		})
	}
	if err != nil {
		return err
	}
	return s.done(m.Node, raw, 30*time.Minute)
}

// destroy destroys machines, and only those that are provably ours. What it leaves
// is in the log. The rows go with the machines.
func (s *site) destroy(all []*machine) error {
	for _, m := range slices.Backward(all) {
		err := s.destroyOne(m)
		if errors.Is(err, errOther) {
			s.Warn("The machine %d is not touched: %s is not its name, or it does not have the identifier that %s got.", m.VMID, m.Name, m.Name)
		} else if err != nil {
			return fmt.Errorf("%s: %w", m.Name, err)
		}
		if _, err := s.DB.Exec(s.Through(), `DELETE FROM k8s_machines WHERE id = $1`, m.ID); err != nil {
			return err
		}
		if _, err := s.DB.Exec(s.Through(), `DELETE FROM kubernetes_cluster_nodes WHERE cluster_id = $1 AND connection_id = $2 AND vmid = $3`, s.cluster, m.Connection, m.VMID); err != nil {
			return err
		}
	}
	return nil
}

func (s *site) destroyOne(m *machine) error {
	found, err := s.settled(m)
	if err != nil {
		return err
	}
	if s.layout.Snippets != "" && (m.State == planned || m.State == made) {
		if err := s.snippet(m, m.Node, false); err != nil {
			s.Warn("The file %s stays in %s of %s: %s", snippetOf(m), s.layout.Snippets, m.Node, err)
		}
	}
	if found == nil {
		s.Say("There is no machine %d.", m.VMID)
		return nil
	}
	if found.status != "stopped" {
		raw, err := s.pve(http.MethodPost, s.at(found.node, m)+"/status/stop", nil)
		if err != nil && !proxmox.MaybeDone(err) {
			return err
		}
		if err := s.done(found.node, raw, 0); err != nil {
			return err
		}
	}
	// It is looked at once more, right before it goes. Its own disks go with it, and
	// none that merely has its number in its name.
	if found, err = s.settled(m); err != nil || found == nil {
		return err
	}
	raw, err := s.pve(http.MethodDelete, s.at(found.node, m)+"?purge=1&destroy-unreferenced-disks=0", nil)
	if err != nil && !proxmox.MaybeDone(err) {
		return err
	}
	if err == nil {
		if err := s.done(found.node, raw, 0); err != nil {
			return err
		}
	}
	err = s.Until(2*time.Minute, s.net.Pause, "Proxmox did not destroy the machine", func() (bool, error) {
		now, err := s.find(m)
		return errors.Is(err, errOther) || err == nil && now == nil, nil // someone may be quick to take the number
	})
	if err != nil {
		return err
	}
	if err := ipam.ReleaseGuest(s.Through(), s.DB, m.Connection, m.VMID); err != nil {
		s.Log.Error("cannot release the addresses of a destroyed machine", "vmid", m.VMID, "error", err)
	}
	s.Say("Destroyed %s, the machine %d on %s.", m.Name, m.VMID, found.node)
	return nil
}

// snippetOf names the file with the first start of a machine.
func snippetOf(m *machine) string {
	return "pxc-k8s-" + strings.ReplaceAll(m.UUID, "-", "") + ".yaml"
}

// firstStart is what cloud-init reads besides the settings of Proxmox: the host key
// of the machine, so that the first connection to it can be checked.
func firstStart(k keyPair) string {
	return "#cloud-config\nssh_deletekeys: true\nssh_genkeytypes: []\nssh_keys:\n  ed25519_private: |\n    " + strings.ReplaceAll(strings.TrimSpace(k.Private), "\n", "\n    ") + "\n  ed25519_public: " + k.Public + "\n"
}

// snippet writes that file to a node, or deletes it. Proxmox has no other way in
// than SSH. The key goes in as input, never in the command.
func (s *site) snippet(m *machine, node string, write bool) error {
	config, err := proxmox.Get[map[string]any](s.Through(), s.Proxmox, s.conn, "/storage/"+url.PathEscape(s.layout.Snippets))
	if err != nil {
		return err
	}
	root, _ := config["path"].(string)
	folder := "snippets"
	dirs, _ := config["content-dirs"].(string)
	for part := range strings.SplitSeq(dirs, ",") {
		if own, ok := strings.CutPrefix(strings.TrimSpace(part), "snippets="); ok {
			folder = own
		}
	}
	if root == "" {
		return fmt.Errorf("the storage “%s” has no folder on the node", s.layout.Snippets)
	}
	put, remove, err := nodessh.SnippetCommands(path.Join(root, folder), snippetOf(m))
	if err != nil {
		return err
	}
	command := nodessh.Command{Op: nodessh.OpSnippet, Line: remove}
	if write {
		var keys firstKeys
		if err := s.Secret(&keys); err != nil {
			return err
		}
		k, ok := keys[m.Name]
		if !ok {
			return errors.New("the run has no host key for it")
		}
		command.Line, command.Stdin = put, firstStart(k)
	}
	conn := nodessh.Connection{ID: s.conn.ID, BaseURL: s.conn.BaseURL, BehindProxy: s.conn.BehindProxy}
	at, err := s.SSHNodes.Endpoint(s.Context(), conn, node)
	if err != nil {
		return err
	}
	if err := s.SSH.VerifyTarget(s.Context(), conn, node, at.Target); err != nil {
		return err
	}
	result, err := s.SSH.Run(s.Through(), s.conn.ID, at.Target, command)
	if err != nil {
		return err
	}
	if !result.Success {
		return fmt.Errorf("ProxCenter cannot write to the node %s over SSH: %s. Set up SSH in the connection, or build the cluster without a storage for snippets", node, cmp.Or(result.Error, "no answer"))
	}
	return nil
}

// boot waits until the machines have started, pins their host keys and takes the
// file of the first start away.
func (s *site) boot(all []*machine) error {
	var keys firstKeys
	if s.layout.Snippets != "" {
		if err := s.Secret(&keys); err != nil {
			return err
		}
	}
	for _, m := range all {
		if m.State != made {
			continue
		}
		pinned := fingerprint(keys[m.Name].Public)
		if s.layout.Snippets != "" && pinned == "" {
			return fmt.Errorf("the run has no host key for %s", m.Name)
		}
		if m.HostKey != nil {
			pinned = *m.HostKey
		}
		var last error
		others := 0
		err := s.Until(15*time.Minute, s.net.Pause, m.Name+" did not start", func() (bool, error) {
			var g *nodessh.Guest
			if g, last = s.dial(m, pinned); last != nil {
				// A machine may have another key until it has read its settings.
				if strings.HasPrefix(last.Error(), nodessh.HostKeyMismatch) {
					others++
				}
				if others > 24 {
					return false, fmt.Errorf("what answers at %s is not %s: its host key is another one. %w", m.Address, m.Name, last)
				}
				return false, nil
			}
			defer g.Close()
			if m.HostKey == nil {
				m.HostKey = &g.HostKey
				if err := s.save(m); err != nil {
					return false, err
				}
				if pinned == "" {
					s.Warn("%s showed the host key %s, which is taken as it is and trusted from now on.", m.Name, g.HostKey)
				}
				pinned = g.HostKey
			}
			name, err := g.Do(s.Context(), settle, "")
			if err != nil {
				last = err
				return false, nil
			}
			if name = strings.TrimSpace(name); name != m.Name {
				return false, fmt.Errorf("the machine at %s calls itself “%s”, not “%s”", m.Address, name, m.Name)
			}
			return true, nil
		})
		if err != nil {
			if last != nil && s.Check() == nil {
				return fmt.Errorf("%w. The last try said: %s. ProxCenter must reach %s with SSH", err, last, m.Address)
			}
			return err
		}
		if s.layout.Snippets != "" {
			// The host key is on the machine now, and nowhere else.
			at := s.at(m.Node, m)
			if _, err := s.pve(http.MethodPut, at+"/config", proxmox.Form{{"delete", "cicustom"}}); err != nil {
				return err
			}
			if raw, err := s.pve(http.MethodPut, at+"/cloudinit", nil); err != nil {
				s.Warn("The drive with the first settings of %s still has its host key: %s", m.Name, err)
			} else if err := s.done(m.Node, raw, 0); err != nil {
				return err
			}
			if err := s.snippet(m, m.Node, false); err != nil {
				return err
			}
		}
		m.State = started
		if err := s.save(m); err != nil {
			return err
		}
		s.Say("%s has started. Its host key is %s.", m.Name, *m.HostKey)
	}
	return nil
}

func (s *site) dial(m *machine, pinned string) (*nodessh.Guest, error) {
	to, port := s.net.SSH(m.Address)
	return nodessh.DialGuest(s.Context(), nodessh.GuestAccess{Host: to, Port: port, User: user, Key: s.secrets.Key, HostKey: pinned}, 20*time.Second)
}

// answering returns the addresses where something is already.
func (s *site) answering(addresses []string) []string {
	used := make([]bool, len(addresses))
	k8sfind.Each(len(addresses), 8, func(i int) { used[i] = s.net.Taken(s.Context(), addresses[i]) })
	var out []string
	for i, a := range addresses {
		if used[i] {
			out = append(out, a)
		}
	}
	return out
}

// taken reports whether something answers at an address, even with a refusal.
func taken(ctx context.Context, address string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(address, "22"))
	if err == nil {
		_ = conn.Close()
	}
	return err == nil || errors.Is(err, syscall.ECONNREFUSED)
}

// onMachine is a machine that ProxCenter is signed in to.
type onMachine struct {
	*machine
	s *site
	g *nodessh.Guest
}

func (o *onMachine) do(script nodessh.Script, input string, args ...string) (string, error) {
	out, err := o.g.Do(o.s.Through(), script, input, args...)
	if err != nil {
		if why, ok := strings.CutPrefix(err.Error(), script.Name+": "); ok {
			return out, fmt.Errorf("it could not %s: %s", tasks[script.Name], why)
		}
	}
	return out, err
}

// on signs in to a machine whose host key is pinned.
func (s *site) on(m *machine, f func(*onMachine) error) error {
	if m.HostKey == nil {
		return fmt.Errorf("the host key of %s is not known", m.Name)
	}
	g, err := s.dial(m, *m.HostKey)
	if err != nil {
		return fmt.Errorf("%s: %w", m.Name, err)
	}
	defer g.Close()
	if err := f(&onMachine{m, s, g}); err != nil {
		return fmt.Errorf("%s: %w", m.Name, err)
	}
	return nil
}
