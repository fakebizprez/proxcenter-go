package migrations

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The checks of a whole batch before it starts. They read the source and the
// target with the stored credentials, so the caller must be allowed to view
// both, besides migrating between them.

var (
	nodeForm     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	machineForm  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	endpointLine = regexp.MustCompile(`(?m)^ep-\d+=`)
	adapterForm  = regexp.MustCompile(`^vmk\d{1,3}$`)
)

const (
	mostNodes    = 64
	mostMachines = 500
)

// batchVM is a machine in the body of a check.
type batchVM struct {
	ID, Name string
	Node     string
	Estimate float64
}

// batchOf reads what the checks have in common, and needs a machine at least.
func batchOf(c *api.Call) (o loose.Object, source, target string, vms []batchVM, valid bool, err error) {
	if _, err := may(c); err != nil {
		return nil, "", "", nil, false, err
	}
	if o, err = input(c); err != nil {
		return nil, "", "", nil, false, err
	}
	list, _ := o["vms"].([]any)
	valid = len(list) > 0 && len(list) <= mostMachines
	for _, v := range list {
		m, _ := v.(map[string]any)
		vm := batchVM{Estimate: estimate(m["diskBytes"])}
		vm.ID, _ = m["sourceVmId"].(string)
		vm.Node, _ = m["targetNode"].(string)
		if vm.Name = vm.ID; loose.Truthy(m["sourceVmName"]) {
			vm.Name = loose.Text(m["sourceVmName"])
		}
		valid = valid && machineForm.MatchString(vm.ID)
		vms = append(vms, vm)
	}
	return o, o.String("sourceConnectionId"), o.String("targetConnectionId"), vms, valid, nil
}

// estimate reads a number of bytes, and takes 0 for anything odd.
func estimate(v any) float64 {
	n, ok := loose.Numeric(v)
	if !ok || n < 0 || n >= 1<<53 {
		return 0
	}
	return math.Floor(n)
}

// admit checks the rights for a batch and loads the target.
func admit(c *api.Call, source, target string, nodes []string) (proxmox.Connection, error) {
	if err := owns(c, source, target); err != nil {
		return proxmox.Connection{}, err
	}
	for _, id := range []string{source, target} {
		if err := c.Can("connection.view", authz.Connection(id)); err != nil {
			return proxmox.Connection{}, err
		}
	}
	if err := mayMove(c, source, target, nodes...); err != nil {
		return proxmox.Connection{}, err
	}
	if _, err := kindOf(c, source); err != nil {
		return proxmox.Connection{}, err
	}
	return c.PVE(target)
}

// nodesOf reads the list of nodes.
func nodesOf(o loose.Object) (nodes []string, valid bool) {
	list, _ := o["nodes"].([]any)
	for _, v := range list {
		name, _ := v.(string)
		if !nodeForm.MatchString(name) {
			return nil, false
		}
		nodes = append(nodes, name)
	}
	return nodes, len(nodes) > 0 && len(nodes) <= mostNodes
}

// shortage is a storage that is too small for a batch, or cannot be read.
type shortage struct {
	Storage   string  `json:"storage"`
	Node      *string `json:"node"` // nil for a storage that all nodes share
	Available float64 `json:"availableBytes"`
	Required  float64 `json:"requiredBytes"`
	Error     string  `json:"error,omitempty"`
	Estimated bool    `json:"estimated,omitempty"`
	Message   string  `json:"message"`
}

func (s shortage) worded() shortage {
	where := s.Storage
	if s.Node != nil {
		where += " (" + *s.Node + ")"
	}
	switch {
	case s.Error != "":
		s.Message = "Cannot read free space on " + where + ": " + s.Error
	case s.Estimated:
		s.Message = fmt.Sprintf("Maybe not enough space on %s: %s GB free, this batch needs about %s GB plus a 10%% margin (estimated from the source's used space)", where, gib(s.Available), gib(s.Required))
	default:
		s.Message = fmt.Sprintf("Not enough space on %s: %s GB free, this batch needs %s GB plus a 10%% margin", where, gib(s.Available), gib(s.Required))
	}
	return s
}

// load is what goes to a storage. Exact counts only the machines whose size
// is known, and Rough also the estimates.
type load struct {
	Exact, Rough float64
	Estimated    bool
}

func (l *load) add(m load) {
	l.Exact += m.Exact
	l.Rough += m.Rough
	l.Estimated = l.Estimated || m.Estimated
}

// spaces says whether a storage holds a batch. Only an exact size that does not
// fit, or a storage that cannot be read, is a problem. An estimate only warns.
type spaces struct {
	OK       bool       `json:"ok"`
	Problems []shortage `json:"problems"`
	Warnings []shortage `json:"warnings"`
}

func (s *spaces) judge(storage string, node *string, status storageStatus, l load) {
	if available, enough := status.holds(l.Exact); l.Exact > 0 && !enough {
		s.Problems = append(s.Problems, shortage{Storage: storage, Node: node, Available: available, Required: l.Exact}.worded())
		return
	}
	if available, enough := status.holds(l.Rough); l.Estimated && !enough {
		s.Warnings = append(s.Warnings, shortage{Storage: storage, Node: node, Available: available, Required: l.Rough, Estimated: true}.worded())
	}
}

// fit compares a batch with the storage of the same name on each node. sizes
// has nil for a machine whose size is not known.
func fit(storage string, vms []batchVM, sizes []*float64, read func(node string) (storageStatus, error)) spaces {
	s := spaces{Problems: []shortage{}, Warnings: []shortage{}}
	var nodes []string
	loads := map[string]*load{}
	var total load
	for i, vm := range vms {
		if loads[vm.Node] == nil {
			nodes, loads[vm.Node] = append(nodes, vm.Node), &load{}
		}
		l := load{Rough: vm.Estimate, Estimated: vm.Estimate > 0}
		if sizes[i] != nil {
			l = load{Exact: *sizes[i], Rough: *sizes[i]}
		}
		loads[vm.Node].add(l)
		total.add(l)
	}
	for _, node := range nodes {
		l := *loads[node]
		if l.Rough == 0 {
			continue
		}
		status, err := read(node)
		if err != nil {
			need := l.Exact
			if need == 0 {
				need = l.Rough
			}
			s.Problems = append(s.Problems, shortage{Storage: storage, Node: &node, Required: need, Error: err.Error()}.worded())
			continue
		}
		if shared := status.Shared; shared == true || shared == 1.0 || shared == "1" {
			// The whole batch lands on it, whatever the node.
			s.judge(storage, nil, status, total)
			break
		}
		s.judge(storage, &node, status, l)
	}
	s.OK = len(s.Problems) == 0
	return s
}

const (
	sizeTime = 15 * time.Second
	atOnce   = 4
)

// sizesOf reads the exact size of machines, nil where it cannot.
func sizesOf(c *api.Call, source string, vms []batchVM) ([]*float64, error) {
	unknown := make([]*float64, len(vms))
	kind, err := kindOf(c, source)
	if err != nil || kind != "vmware" && kind != "xcpng" {
		return unknown, err
	}
	s, known, err := openSource(c, source, kind)
	if err != nil || !known {
		return unknown, err
	}
	ctx, cancel := context.WithTimeout(c.Context(), sizeTime)
	defer cancel()
	from, err := hypervisors.DialSizer(ctx, s)
	if err != nil {
		_, err = told(err)
		return unknown, err
	}
	if from == nil {
		return unknown, nil
	}
	defer from.Close(ctx)
	return each(ctx, vms, atOnce, func(ctx context.Context, vm batchVM) (float64, error) { return from.DiskBytes(ctx, vm.ID) }), nil
}

func checkSpace(c *api.Call) error {
	o, source, target, vms, valid, err := batchOf(c)
	if err != nil {
		return err
	}
	if source == "" || target == "" || len(vms) == 0 {
		return bad("Missing required fields")
	}
	storage, err := nodessh.StorageName(o.String("targetStorage"))
	if err != nil {
		return bad("Invalid targetStorage")
	}
	var nodes []string
	for _, vm := range vms {
		valid = valid && nodeForm.MatchString(vm.Node)
		nodes = append(nodes, vm.Node)
	}
	if !valid {
		return bad("Each VM needs a sourceVmId and a valid targetNode")
	}
	conn, err := admit(c, source, target, nodes)
	if err != nil {
		return err
	}
	sizes, err := sizesOf(c, source, vms)
	if err != nil {
		return err
	}
	return ok(c, fit(storage, vms, sizes, func(node string) (storageStatus, error) { return readStorage(c, conn, node, storage) }))
}

// reach says which ports of the address a copy uses are open from a node.
type reach struct {
	Address string          `json:"address"`
	Ports   map[string]bool `json:"ports"`
	OK      bool            `json:"ok"`
	Error   string          `json:"error,omitempty"` // the node could not be asked
	VCenter *vcenterReach   `json:"vcenter,omitempty"`
	Device  string          `json:"device,omitempty"`
}

// vcenterReach is about the vCenter that the node signs in to for a copy.
type vcenterReach struct {
	Host     string `json:"host"`
	Resolved bool   `json:"resolved"`
	Open     bool   `json:"open"`
}

// copyPath is where a copy reads from. A vCenter takes the login, and otherwise
// the host itself does on the port of its API.
type copyPath struct {
	Address string
	VCenter string // "" for a host alone
}

func (p copyPath) ports() []int {
	if p.VCenter != "" {
		return []int{902}
	}
	return []int{902, 443}
}

// probe tries the path from a node.
func (n node) probe(ctx context.Context, p copyPath) (reach, error) {
	r := reach{Address: p.Address, Ports: map[string]bool{}}
	if !hypervisors.Address.MatchString(p.Address) {
		r.Error = "invalid address"
		return r, nil
	}
	if p.VCenter != "" && !hypervisors.Address.MatchString(p.VCenter) {
		r.Error = "invalid vCenter address"
		return r, nil
	}
	line, steps := "", 0
	for _, port := range p.ports() {
		line, steps = join(line, portProbe(p.Address, port, fmt.Sprint("port-", port))), steps+1
	}
	if p.VCenter != "" {
		line, steps = join(line, nameProbe(p.VCenter, "vcenter-resolve")+portProbe(p.VCenter, 443, "vcenter-443")), steps+2
	}
	result, err := n.run(ctx, line, time.Duration(probeTime*steps+10)*time.Second)
	if err != nil {
		return reach{}, err
	}
	if !result.Success && !strings.Contains(result.Output, "port-") {
		r.Error = said(result, "probe failed")
		return r, nil
	}
	r.OK = true
	for _, port := range p.ports() {
		label := fmt.Sprint(port)
		r.Ports[label] = prints(result.Output, "port-"+label+"=open")
		r.OK = r.OK && r.Ports[label]
	}
	if p.VCenter != "" {
		r.VCenter = &vcenterReach{p.VCenter, !prints(result.Output, "vcenter-resolve=fail"), prints(result.Output, "vcenter-443=open")}
		r.OK = r.OK && r.VCenter.Open
	}
	return r, nil
}

func join(line, more string) string {
	if line == "" {
		return more
	}
	return line + "; " + more
}

// closed lists the ports that did not answer.
func (r reach) closed() []int {
	list := []int{}
	for _, port := range []int{443, 902} {
		if open, asked := r.Ports[fmt.Sprint(port)]; asked && !open {
			list = append(list, port)
		}
	}
	return list
}

// vcenterClosed is about a vCenter that did not answer, or nil.
func (r reach) vcenterClosed() *vcenterReach {
	if r.VCenter == nil || r.VCenter.Open {
		return nil
	}
	return r.VCenter
}

// copySource is the adapter that a machine is copied through.
type copySource struct {
	Host, Device string
	copyPath
}

// adapterOf picks the adapter with a name, or the usual one without a name. ok
// is false when it has no address.
func adapterOf(at hypervisors.CopyInterfaces, device string) (vmk hypervisors.VMK, ok bool) {
	if device == "" {
		device = at.Default
	}
	i := slices.IndexFunc(at.Adapters, func(a hypervisors.VMK) bool { return a.Device == device })
	if i < 0 || at.Adapters[i].Address == "" {
		return hypervisors.VMK{Device: device}, false
	}
	return at.Adapters[i], true
}

const (
	adapterTime = 20 * time.Second
	copyTime    = 30 * time.Second
)

// copySources reads the adapter of each machine, nil where it cannot.
func copySources(c *api.Call, source, device string, vms []batchVM) ([]*copySource, error) {
	unknown := make([]*copySource, len(vms))
	s, known, err := openSource(c, source, "vmware")
	if err != nil || !known {
		return unknown, err
	}
	ctx, cancel := context.WithTimeout(c.Context(), adapterTime)
	defer cancel()
	v, err := hypervisors.DialVSphere(ctx, s)
	if err != nil {
		_, err = told(err)
		return unknown, err
	}
	defer v.Close(ctx)
	return each(ctx, vms, atOnce, func(ctx context.Context, vm batchVM) (copySource, error) {
		at, err := v.CopyInterfaces(ctx, vm.ID)
		if err != nil {
			return copySource{}, err
		}
		a, ok := adapterOf(at, device)
		if !ok {
			return copySource{}, fmt.Errorf("adapter %s has no address", a.Device)
		}
		return copySource{at.Host, a.Device, copyPath{a.Address, vcenterOf(s, v.VCenter)}}, nil
	}), nil
}

// vcenterOf is the host of a vCenter, or "" for a host alone.
func vcenterOf(s hypervisors.Source, vcenter bool) string {
	if !vcenter {
		return ""
	}
	return proxmox.Hostname(s.BaseURL)
}

// probePair is a path to try from a node.
type probePair struct {
	node string
	copyPath
}

func probePairs(c *api.Call, conn proxmox.Connection, pairs []probePair) (map[probePair]reach, error) {
	ctx, cancel := context.WithTimeout(c.Context(), copyTime)
	defer cancel()
	found := each(ctx, pairs, atOnce, func(ctx context.Context, p probePair) (reach, error) {
		n, err := runNode(c, conn, p.node)
		if err != nil {
			return reach{}, err
		}
		return n.probe(ctx, p.copyPath)
	})
	if err := c.Context().Err(); err != nil {
		return nil, err
	}
	out := map[probePair]reach{}
	for i, p := range pairs {
		out[p] = reach{Address: p.Address, Error: "probe timed out"}
		if found[i] != nil {
			out[p] = *found[i]
		}
	}
	return out, nil
}

// unreachable is a node that was asked for and does not reach the copy network
// of some machines.
type unreachable struct {
	Kind    string        `json:"kind"`
	Node    string        `json:"node"`
	Host    string        `json:"host"`
	Device  string        `json:"device"`
	Address string        `json:"address"`
	Ports   []int         `json:"ports"`
	VMs     []string      `json:"vms"`
	Error   string        `json:"error,omitempty"`
	VCenter *vcenterReach `json:"vcenter,omitempty"`
	Message string        `json:"message"`
}

func (u unreachable) worded() string {
	if u.Error != "" {
		return fmt.Sprintf("%s could not probe %s %s (host %s): %s", u.Node, u.Device, u.Address, u.Host, u.Error)
	}
	text := ""
	if v := u.VCenter; v != nil && !v.Resolved {
		text = u.Node + " cannot resolve the vCenter name " + v.Host
	} else if v != nil {
		text = fmt.Sprintf("%s cannot reach the vCenter %s on port 443", u.Node, v.Host)
	}
	if len(u.Ports) > 0 {
		text = join(text, fmt.Sprintf("%s cannot reach %s %s (host %s) on port %s", u.Node, u.Device, u.Address, u.Host, words(u.Ports)))
	}
	return text
}

func words(ports []int) string {
	text := ""
	for i, p := range ports {
		if i > 0 {
			text += " and "
		}
		text += fmt.Sprint(p)
	}
	return text
}

// noNode is a machine that no node can copy.
type noNode struct {
	Kind    string        `json:"kind"`
	VM      string        `json:"vm"`
	Host    string        `json:"host"`
	Device  string        `json:"device"`
	Address string        `json:"address"`
	VCenter *vcenterReach `json:"vcenter,omitempty"`
	Message string        `json:"message"`
}

func (n noNode) worded() string {
	switch v := n.VCenter; {
	case v == nil:
		return fmt.Sprintf("No target node can reach the copy network of %s: %s %s (host %s)", n.VM, n.Device, n.Address, n.Host)
	case v.Resolved:
		return fmt.Sprintf("No target node can reach the vCenter %s on port 443, needed to copy %s", v.Host, n.VM)
	default:
		return fmt.Sprintf("No target node can resolve the vCenter name %s, needed to copy %s", v.Host, n.VM)
	}
}

// copyInfo is a machine that only some nodes can copy.
type copyInfo struct {
	VM       string   `json:"vm"`
	Nodes    []string `json:"nodes"`
	Excluded []string `json:"excluded"`
}

// copyPlan says where each machine goes.
type copyPlan struct {
	Assignment map[string]*string `json:"assignment"` // nil when no node can copy it
	Problems   []any              `json:"problems"`
	Infos      []copyInfo         `json:"infos"`
	Unchecked  []string           `json:"unchecked"` // their adapter is not known
}

// placement is what planCopies decides on. With auto, a machine goes to the
// node with the fewest of those that reach it, and otherwise to its own node.
type placement struct {
	VMs     []batchVM
	Sources []*copySource
	Nodes   []string
	Auto    bool
	Reach   map[probePair]reach
}

func planCopies(p placement) copyPlan {
	plan := copyPlan{map[string]*string{}, []any{}, []copyInfo{}, []string{}}
	count := map[string]int{}
	least := func(among []string) string {
		best := among[0]
		for _, n := range among {
			if count[n] < count[best] {
				best = n
			}
		}
		return best
	}
	var order []probePair
	stuck := map[probePair]*unreachable{}
	for i, vm := range p.VMs {
		from := p.Sources[i]
		if from == nil {
			node := vm.Node
			if p.Auto {
				node = least(p.Nodes)
			}
			count[node]++
			plan.Assignment[vm.ID] = &node
			plan.Unchecked = append(plan.Unchecked, vm.ID)
			continue
		}
		if !p.Auto {
			key := probePair{vm.Node, from.copyPath}
			plan.Assignment[vm.ID] = &key.node
			r := p.Reach[key]
			if r.OK {
				continue
			}
			u := stuck[key]
			if u == nil {
				u = &unreachable{"unreachable", key.node, from.Host, from.Device, from.Address, r.closed(), nil, r.Error, r.vcenterClosed(), ""}
				u.Message = u.worded()
				order, stuck[key] = append(order, key), u
			}
			u.VMs = append(u.VMs, vm.Name)
			continue
		}
		var can, cannot []string
		var vcenters []*vcenterReach
		for _, node := range p.Nodes {
			r := p.Reach[probePair{node, from.copyPath}]
			if r.OK {
				can = append(can, node)
				continue
			}
			cannot = append(cannot, node)
			if v := r.vcenterClosed(); v != nil {
				vcenters = append(vcenters, v)
			}
		}
		if can == nil {
			plan.Assignment[vm.ID] = nil
			n := noNode{Kind: "noNode", VM: vm.Name, Host: from.Host, Device: from.Device, Address: from.Address}
			// When every node fails at the vCenter, the copy network is not to blame.
			if len(vcenters) == len(p.Nodes) {
				n.VCenter = vcenters[0]
			}
			n.Message = n.worded()
			plan.Problems = append(plan.Problems, n)
			continue
		}
		node := least(can)
		count[node]++
		plan.Assignment[vm.ID] = &node
		if cannot != nil {
			plan.Infos = append(plan.Infos, copyInfo{vm.Name, can, cannot})
		}
	}
	var first []any
	for _, key := range order {
		first = append(first, *stuck[key])
	}
	plan.Problems = append(first, plan.Problems...)
	if plan.Problems == nil {
		plan.Problems = []any{}
	}
	return plan
}

func checkCopy(c *api.Call) error {
	o, source, target, vms, valid, err := batchOf(c)
	if err != nil {
		return err
	}
	if source == "" || target == "" {
		return bad("Missing required fields")
	}
	nodes, known := nodesOf(o)
	if !known {
		return bad("nodes must list between 1 and 64 node names")
	}
	if !valid {
		return bad("vms must list between 1 and 500 VMs")
	}
	device := o.String("copyVmk")
	if v := o["copyVmk"]; v != nil && v != "" && !adapterForm.MatchString(device) {
		return bad(`copyVmk must be a VMkernel device ("vmk0")`)
	}
	conn, err := admit(c, source, target, nodes)
	if err != nil {
		return err
	}
	for i := range vms {
		vms[i].Node = nodes[0]
	}
	plan, err := placeCopies(c, conn, source, device, vms, nodes, o["auto"] == true)
	if err != nil {
		return err
	}
	return ok(c, plan)
}

// placeCopies tries which nodes reach the adapters that machines are copied
// through.
func placeCopies(c *api.Call, conn proxmox.Connection, source, device string, vms []batchVM, nodes []string, auto bool) (copyPlan, error) {
	sources, err := copySources(c, source, device, vms)
	if err != nil {
		return copyPlan{}, err
	}
	var pairs []probePair
	for i, s := range sources {
		if s == nil {
			continue
		}
		candidates := nodes
		if !auto {
			candidates = []string{vms[i].Node}
		}
		for _, node := range candidates {
			if p := (probePair{node, s.copyPath}); !slices.Contains(pairs, p) {
				pairs = append(pairs, p)
			}
		}
	}
	found, err := probePairs(c, conn, pairs)
	if err != nil {
		return copyPlan{}, err
	}
	return planCopies(placement{vms, sources, nodes, auto, found}), nil
}

// endpointReach is an address that disks are downloaded from, seen from a node.
type endpointReach struct {
	hypervisors.Endpoint
	Resolved bool `json:"resolved"`
	Open     bool `json:"open"`
}

func (e endpointReach) down() bool { return !e.Resolved || !e.Open }

// reaches tries every address from the node in one session.
func (n node) reaches(ctx context.Context, all []hypervisors.Endpoint) (found []endpointReach, failure string, err error) {
	if len(all) == 0 {
		return nil, "", nil
	}
	n.op = nodessh.OpMigrateCommon
	line, within := probeDownloads(all)
	result, err := n.run(ctx, line, within)
	if err != nil {
		return nil, "", err
	}
	found, failure = readDownloads(all, result)
	return found, failure, nil
}

func probeDownloads(all []hypervisors.Endpoint) (line string, within time.Duration) {
	for i, e := range all {
		label := fmt.Sprint("ep-", i)
		line = join(line, nameProbe(e.Host, label+"-resolve")+portProbe(e.Host, e.Port, label))
	}
	return line, time.Duration(probeTime*2*len(all)+10) * time.Second
}

func readDownloads(all []hypervisors.Endpoint, r nodessh.Result) (found []endpointReach, failure string) {
	if !endpointLine.MatchString(r.Output) {
		return nil, said(r, "probe failed")
	}
	for i, e := range all {
		label := fmt.Sprint("ep-", i)
		found = append(found, endpointReach{e, !prints(r.Output, label+"-resolve=fail"), prints(r.Output, label+"=open")})
	}
	return found, ""
}

// MayDownload tries from a node, with run, the addresses that disks are
// downloaded from. closed says which it cannot reach, and failure why that
// could not be found out.
func MayDownload(node string, all []hypervisors.Endpoint, run func(line string, within time.Duration) nodessh.Result) (closed, failure string) {
	if len(all) == 0 {
		return "", ""
	}
	found, failure := readDownloads(all, run(probeDownloads(all)))
	if down := downIn(found); len(down) > 0 {
		closed = cannotDownload(node, down)
	}
	return closed, failure
}

func cannotDownload(node string, down []endpointReach) string {
	list := ""
	for i, e := range down {
		if i > 0 {
			list += ", "
		}
		if e.Resolved {
			list += e.String()
		} else {
			list += e.Host + " (name not resolved on the node)"
		}
	}
	return "The Proxmox node " + node + " cannot reach " + list + ", where the source disks are downloaded from. " +
		"The download runs on the Proxmox node, not on ProxCenter: allow the node's IP on the vCenter side " +
		"(for a hosted vCenter, its allowed IPs) and in every firewall in between."
}

func downIn(found []endpointReach) []endpointReach {
	return slices.DeleteFunc(slices.Clone(found), func(e endpointReach) bool { return !e.down() })
}

const (
	poweredOff = "poweredOff"
	exportTime = time.Minute
	mostHosts  = 8 // exports tried for a batch
)

type downloadProblem struct {
	Node      string          `json:"node"`
	Endpoints []endpointReach `json:"endpoints"`
	VMs       []string        `json:"vms"`
	Message   string          `json:"message"`
}

type nodeError struct {
	Node  string `json:"node"`
	Error string `json:"error"`
}

type downloads struct {
	Problems  []downloadProblem `json:"problems"`
	Unchecked []string          `json:"unchecked"`
	Errors    []nodeError       `json:"errors"`
}

// checkSource says whether each node reaches the addresses a vCenter gives for
// the disks of machines. One machine that is off is asked for on each host.
func checkSource(c *api.Call) error {
	o, source, target, vms, valid, err := batchOf(c)
	if err != nil {
		return err
	}
	if source == "" || target == "" {
		return bad("Missing required fields")
	}
	nodes, known := nodesOf(o)
	if !known {
		return bad("nodes must list between 1 and 64 node names")
	}
	if !valid {
		return bad("vms must list between 1 and 500 VMs")
	}
	conn, err := admit(c, source, target, nodes)
	if err != nil {
		return err
	}
	d := downloads{Problems: []downloadProblem{}, Unchecked: []string{}, Errors: []nodeError{}}
	hosts, err := d.hosts(c, source, vms)
	if err != nil {
		return err
	}
	var all []hypervisors.Endpoint
	for _, h := range hosts {
		for _, e := range h.from {
			if !slices.Contains(all, e) && len(all) < mostHosts {
				all = append(all, e)
			}
		}
	}
	if len(all) == 0 {
		return ok(c, d)
	}
	for _, name := range nodes {
		n, err := runNode(c, conn, name)
		if err != nil {
			return err
		}
		found, failure, err := n.reaches(c.Context(), all)
		if err != nil {
			return err
		}
		if failure != "" {
			d.Errors = append(d.Errors, nodeError{name, failure})
			continue
		}
		d.blame(name, hosts, found)
	}
	return ok(c, d)
}

// exportHost is a host with the machines of a batch on it.
type exportHost struct {
	vms   []string // names
	first string   // id of the machine to try
	from  []hypervisors.Endpoint
}

// blame adds the machines whose disks a node cannot download, together when
// the same addresses are the reason.
func (d *downloads) blame(node string, hosts []exportHost, found []endpointReach) {
	at := map[string]int{}
	for _, h := range hosts {
		var down []endpointReach
		key := ""
		for _, e := range h.from {
			i := slices.IndexFunc(found, func(f endpointReach) bool { return f.Endpoint == e })
			if i >= 0 && found[i].down() {
				down, key = append(down, found[i]), key+e.String()+","
			}
		}
		if down == nil {
			continue
		}
		i, known := at[key]
		if !known {
			i, at[key] = len(d.Problems), len(d.Problems)
			d.Problems = append(d.Problems, downloadProblem{node, down, nil, cannotDownload(node, down)})
		}
		d.Problems[i].VMs = append(d.Problems[i].VMs, h.vms...)
	}
}

// hosts groups the machines that are off by host and asks each host where the
// disks would come from. The others go to Unchecked.
func (d *downloads) hosts(c *api.Call, source string, vms []batchVM) ([]exportHost, error) {
	skip := func(list []batchVM) {
		for _, vm := range list {
			d.Unchecked = append(d.Unchecked, vm.Name)
		}
	}
	s, known, err := openSource(c, source, "vmware")
	if err != nil || !known {
		skip(vms)
		return nil, err
	}
	ctx, cancel := context.WithTimeout(c.Context(), exportTime)
	defer cancel()
	v, err := hypervisors.DialVSphere(ctx, s)
	if err != nil {
		skip(vms)
		_, err = told(err)
		return nil, err
	}
	defer v.Close(ctx)
	if !v.VCenter {
		skip(vms)
		return nil, nil
	}
	places := each(ctx, vms, atOnce, func(ctx context.Context, vm batchVM) (string, error) {
		power, host, err := v.PowerAndHost(ctx, vm.ID)
		if power != poweredOff {
			host = ""
		}
		return host, err
	})
	var hosts []exportHost
	at := map[string]int{}
	for i, vm := range vms {
		if places[i] == nil || *places[i] == "" {
			skip(vms[i : i+1])
			continue
		}
		k, known := at[*places[i]]
		if !known {
			k, at[*places[i]] = len(hosts), len(hosts)
			hosts = append(hosts, exportHost{first: vm.ID})
		}
		hosts[k].vms = append(hosts[k].vms, vm.Name)
	}
	if len(hosts) > mostHosts {
		for _, h := range hosts[mostHosts:] {
			d.Unchecked = append(d.Unchecked, h.vms...)
		}
		hosts = hosts[:mostHosts]
	}
	found := each(ctx, hosts, 2, func(ctx context.Context, h exportHost) ([]hypervisors.Endpoint, error) {
		return v.ExportEndpoints(ctx, h.first)
	})
	var out []exportHost
	for i, h := range hosts {
		if found[i] == nil || len(*found[i]) == 0 {
			d.Unchecked = append(d.Unchecked, h.vms...)
			continue
		}
		h.from = *found[i]
		out = append(out, h)
	}
	return out, nil
}

// checkOneSource is the same for one machine and one node.
func checkOneSource(c *api.Call, conn proxmox.Connection, source, vm, name string) (any, error) {
	failure := func(text string) (any, error) {
		return object{"status": "error", "node": name, "error": text}, nil
	}
	lost := func(err error) (any, error) {
		text, err := told(err)
		if err != nil {
			return nil, err
		}
		return failure(text)
	}
	s, known, err := openSource(c, source, "vmware")
	if err != nil {
		return nil, err
	}
	if !known {
		return failure("VMware connection not found")
	}
	v, err := hypervisors.DialVSphere(c.Context(), s)
	if err != nil {
		return lost(err)
	}
	defer v.Close(c.Context())
	if !v.VCenter {
		return object{"status": "skipped", "reason": "notVcenter"}, nil
	}
	power, _, err := v.PowerAndHost(c.Context(), vm)
	if err != nil {
		return lost(err)
	}
	if power != poweredOff {
		return object{"status": "skipped", "reason": "poweredOn"}, nil
	}
	from, err := v.ExportEndpoints(c.Context(), vm)
	if err != nil {
		return lost(err)
	}
	n, err := runNode(c, conn, name)
	if err != nil {
		return nil, err
	}
	found, problem, err := n.reaches(c.Context(), from)
	switch down := downIn(found); {
	case err != nil:
		return nil, err
	case problem != "":
		return failure(problem)
	case len(found) == 0:
		return failure("the export lease listed no download URL")
	case len(down) > 0:
		return object{"status": "blocked", "node": name, "endpoints": found, "message": cannotDownload(name, down)}, nil
	}
	return object{"status": "ok", "node": name, "endpoints": found}, nil
}
