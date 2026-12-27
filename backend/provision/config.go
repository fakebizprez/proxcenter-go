package provision

import (
	"context"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/clusters"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// show answers GET config. The configuration has what the guest will use after
// its next start, and "pending" the part of it that it does not use yet.
// "pendingDelete" is what the configuration has no more and the guest uses until
// then, such as a card that is still connected.
func (p *progress) show(c *api.Call) error {
	if err := tenant.CheckGuestPath(c.Param("type"), c.Param("node"), c.Param("vmid")); err != nil {
		return err
	}
	if err := c.Can("vm.view", onPath(c)); err != nil {
		return err
	}
	g, err := open(c, true)
	if err != nil {
		return err
	}
	var moved *string
	config, err := g.config(c)
	if guests.IsGone(err) {
		node, e := guests.Locate(c.Context(), c.Proxmox, g.conn, g.kind, g.vmid)
		switch {
		case e != nil || node == g.node:
			return err
		case node == "":
			return api.Refuse(http.StatusNotFound, "Guest not found")
		}
		g.node, moved = node, &node
		if err := c.Can("vm.view", authz.VM(g.conn.ID, node, g.kind, g.vmid)); err != nil {
			return err
		}
		if err := g.inside(c, false); err != nil {
			return err
		}
		config, err = g.config(c)
	}
	if err != nil {
		return err
	}
	running, err := g.running(c)
	if err != nil {
		running = nil
	}
	for _, one := range []object{config, running} {
		notes, ok := one["description"].(string)
		if !ok {
			continue
		}
		if notes, err = guests.ShowNotes(c, g.kind, g.node, g.vmid, g.conn.ID, notes); err != nil {
			return err
		}
		if one["description"] = notes; notes == "" {
			delete(one, "description")
		}
	}
	out, pending := object{}, object{}
	for key, v := range config {
		out[key] = v
		if running != nil && key != "digest" && key != "pending" && !reflect.DeepEqual(v, running[key]) {
			pending[key] = v
		}
	}
	goes := object{}
	for key, v := range running {
		if _, stays := config[key]; !stays && key != "digest" && key != "pending" {
			goes[key] = v
		}
	}
	delete(out, "pending")
	if len(pending) > 0 {
		out["pending"] = pending
	}
	if len(goes) > 0 {
		out["pendingDelete"] = goes
	}
	return c.JSON(http.StatusOK, struct {
		Data  object  `json:"data"`
		Moved *string `json:"movedTo"`
		State *state  `json:"provisioning,omitempty"`
	}{out, moved, p.state(g.conn.ID, g.vmid)})
}

// running returns the configuration a guest runs with.
func (g guest) running(c *api.Call) (object, error) {
	return proxmox.Get[object](c.Context(), c.Proxmox, g.conn, g.path("/config?current=1"))
}

var (
	// What the route passes on. Everything else is dropped. "unprivileged" of a
	// container is left out on purpose.
	machineKeys = tenant.NewSet("name", "description", "tags", "onboot", "protection", "startup",
		"cores", "sockets", "cpu", "vcpus", "cpulimit", "cpuunits", "numa", "memory", "balloon", "shares",
		"boot", "bootdisk", "bios", "machine", "agent", "scsihw", "vga",
		"ostype", "hotplug", "tablet", "localtime", "freeze", "kvm", "acpi", "startdate", "vmstatestorage", "args",
		"ciuser", "cipassword", "sshkeys", "nameserver", "searchdomain", "citype", "cicustom", "delete", "revert")
	boxKeys = tenant.NewSet("hostname", "description", "tags", "onboot", "protection", "startup",
		"cores", "cpulimit", "cpuunits", "memory", "swap", "features", "delete", "revert")
	machineDevice = regexp.MustCompile(`^(?:(?:net|scsi|virtio|ide|sata|unused|hostpci|usb|ipconfig|efidisk|tpmstate|serial|audio)[0-9]+|rng0)$`)
	boxDevice     = regexp.MustCompile(`^(?:net|unused)[0-9]+$`)
	quiet         = regexp.MustCompile(`^(?:unused|ipconfig)[0-9]+$`) // not named in the audit log

	bootKeys       = []string{"boot", "bootdisk", "bios", "machine"}
	hardwareKeys   = []string{"cores", "sockets", "cpu", "vcpus", "cpulimit", "cpuunits", "numa", "memory", "balloon", "shares", "swap", "scsihw", "vga", "rng0"}
	hardwareDevice = regexp.MustCompile(`^(?:virtio|unused|hostpci|usb|efidisk|tpmstate|serial|audio)[0-9]+$`)
	discSlot       = regexp.MustCompile(`^(?:ide|sata|scsi)[0-9]+$`)
	listBreaks     = regexp.MustCompile(`[\x00,;\s]+`)
	checksum       = regexp.MustCompile(`(?i)checksum mismatch`)
	otherByNow     = regexp.MustCompile(`(?i)detected modified configuration`)
)

func passes(key, kind string) bool {
	if kind == "lxc" {
		return boxKeys.Has(key) || boxDevice.MatchString(key)
	}
	return machineKeys.Has(key) || machineDevice.MatchString(key)
}

var errChanged = api.Refuse(http.StatusConflict, "VM configuration changed; reload before saving")

// change answers PUT config.
func change(c *api.Call) error {
	g := guest{kind: c.Param("type"), node: c.Param("node"), vmid: c.Param("vmid")}
	if err := tenant.CheckGuestPath(g.kind, g.node, g.vmid); err != nil {
		return err
	}
	if err := c.Can("vm.view", onPath(c)); err != nil {
		return err
	}
	v, err := readJSON(c)
	body, ok := v.(map[string]any)
	if err != nil || !ok {
		return bad("Invalid JSON body")
	}
	if g, err = open(c, false); err != nil {
		return err
	}
	now, err := g.config(c)
	if err != nil {
		return err
	}
	e := &edit{guest: g, body: body, now: now, digest: body["digest"], base: body["baseTags"]}
	e.seen, _ = body["seen"].(string)
	if err := e.read(c); err != nil {
		return err
	}
	if err := e.allowed(c); err != nil {
		return err
	}
	if err := e.keepAddress(c); err != nil {
		return err
	}
	if err := e.keepWall(c); err != nil {
		return err
	}
	if e.tags != nil && e.onlyTags() && slices.Equal(e.tags, clusters.SplitTags(now["tags"])) {
		return c.JSON(http.StatusOK, e.answer("")) // some guests of many had the tag
	}
	pinned, err := e.checkDiscs()
	if err != nil {
		return err
	}
	if e.seen != "" {
		if e.seen != text(now["digest"]) {
			return errChanged
		}
		pinned = e.seen
	}
	var hold quota.Hold
	defer hold.Release()
	if err := e.checkDatacenter(c, &hold); err != nil {
		return err
	}
	if err := checkVolumes(c, g.conn, g.kind, g.vmid, body, now); err != nil {
		return err
	}
	if e.body.Has("cicustom") {
		if err := CheckUserData(c, g.conn.ID, body["cicustom"]); err != nil {
			return err
		}
	}
	form := e.form()
	if len(form) == 0 {
		return bad("No valid fields to update")
	}
	if pinned != "" {
		pveform.Set(&form, "digest", pinned)
	}
	undo := func() {}
	if g.kind == "qemu" {
		if undo, err = e.addresses(c, &form); err != nil {
			return err
		}
	}
	if err := e.keepWay(c, form); err != nil {
		undo()
		return err
	}
	var wall *walls.Change
	if e.changesNetwork() {
		wall, err = walls.Begin(c.Context(), c.Kit, g.walled(), e.after(form))
	}
	if err != nil {
		undo()
		wall.End(c.Context(), false, err)
		return err
	}
	task, running, err := c.Proxmox.WriteGuestConfig(c.Context(), g.conn, g.kind, g.node, g.vmid, form)
	if running {
		hold.Settle(c.Kit, g.conn, g.node, task, nil)
	} else {
		hold.Settle(c.Kit, g.conn, g.node, "", err)
	}
	if err != nil && !running && !proxmox.MaybeDone(err) {
		undo()
	}
	wall.End(c.Context(), running, err)
	if err == nil && !running && e.public != nil && e.changesNetwork() {
		if err := publicips.Changed(context.WithoutCancel(c.Context()), c.Kit, e.walled()); err != nil {
			c.Log.Warn("the public address of a guest could not follow a change", "connection", g.conn.ID, "vmid", g.vmid, "error", err) // the job does
		}
	}
	if err != nil {
		if e.tags != nil && checksum.MatchString(err.Error()) || e.seen != "" && otherByNow.MatchString(err.Error()) {
			return errChanged
		}
		return err
	}
	fields := []string{}
	for _, key := range pveform.Keys(e.body) {
		if !quiet.MatchString(key) {
			fields = append(fields, key)
		}
	}
	var upid any
	if task != "" {
		upid = task
	}
	if err := g.record(c, "update", object{"upid": upid, "fields": fields}); err != nil {
		return err
	}
	out := e.answer(task)
	if !running {
		return c.JSON(http.StatusOK, out)
	}
	out["pending"], out["upid"], out["node"] = true, task, proxmox.TaskNode(task)
	return c.JSON(http.StatusAccepted, out)
}

// keepWall sees to it that nobody sheds the wall of a guest with a change. The
// identifier of a machine is how its wall is known again.
func (e *edit) keepWall(c *api.Call) (err error) {
	if e.hasWall, err = walls.Has(c.Context(), c.Kit, e.walled()); err != nil {
		return err
	}
	if gone := slices.Concat(listed(e.body["delete"]), listed(e.body["revert"])); e.hasWall && e.kind == "qemu" && has(gone, "smbios1") {
		return api.Refuse(http.StatusConflict, "This machine is held to its own addresses, and is known by its identifier (smbios1), so that cannot go")
	}
	if e.kind != "lxc" {
		return nil
	}
	return walls.CheckBox(c.Context(), c.Kit, e.walled(), e.now, e.after(e.form()))
}

// changesNetwork reports whether the change is about what a wall goes by: a card, its
// address or the name servers.
func (e *edit) changesNetwork() bool {
	return slices.ContainsFunc(slices.Concat(pveform.Keys(e.body), listed(e.body["delete"]), listed(e.body["revert"])), func(key string) bool {
		return isCard(key) || strings.HasPrefix(key, "ipconfig") || key == "nameserver"
	})
}

// after is the configuration of the guest once a form is written.
func (e *edit) after(form proxmox.Form) object {
	out := object{}
	for key, v := range e.now {
		out[key] = v
	}
	for _, f := range form {
		if f[0] != "delete" && f[0] != "revert" && f[0] != "digest" {
			out[f[0]] = f[1]
		}
	}
	for _, key := range listed(e.body["delete"]) {
		delete(out, key)
	}
	for _, key := range listed(e.body["revert"]) {
		if v, known := e.runs[key]; known {
			out[key] = v
		}
	}
	return out
}

// edit is a change of a configuration.
type edit struct {
	guest
	hasWall      bool
	public       *held.Card // that of its public address, or nil
	body         loose.Object
	now          object // the configuration to change
	runs         object // the one the guest runs with, read only for a revert
	digest, base any
	seen         string   // the digest of the configuration that the caller saw
	tags         []string // the tags after the change, when it came with its base
}

func (e *edit) answer(task string) object {
	out := object{"data": nil, "success": true}
	if task != "" {
		out["data"] = task
	}
	if e.tags != nil {
		out["tags"] = e.tags
	}
	return out
}

func (e *edit) onlyTags() bool {
	for key, v := range e.body {
		if key != "tags" && (key != "delete" || v != "tags") {
			return false
		}
	}
	return true
}

// read brings the request into the form the checks need.
func (e *edit) read(c *api.Call) error {
	for key := range e.body {
		if !passes(key, e.kind) {
			delete(e.body, key)
		}
	}
	for _, key := range []string{"delete", "revert"} {
		if !e.body.Has(key) {
			continue
		}
		list, ok := e.body[key].(string)
		if !ok {
			return bad(key + " must be a comma-separated list")
		}
		e.body[key] = strings.Trim(listBreaks.ReplaceAllString(list, ","), ",")
	}
	if e.base != nil {
		base, ok1 := e.base.(string)
		wanted, ok2 := e.body["tags"].(string)
		if !ok1 || !ok2 || has(listed(e.body["delete"]), "tags") {
			return bad("baseTags must be a tag list sent with tags")
		}
		e.tags = mergeTags(e.now["tags"], base, wanted)
		if e.body["tags"] = strings.Join(e.tags, ";"); len(e.tags) == 0 {
			// Proxmox ignores an empty text.
			delete(e.body, "tags")
			e.body["delete"] = strings.TrimPrefix(text(e.body["delete"])+",tags", ",")
		}
	}
	return e.keepNotes(c)
}

// keepNotes keeps the sealed part of the notes unless the request brings one.
func (e *edit) keepNotes(c *api.Call) error {
	before, _ := e.now["description"].(string)
	if v := e.body["description"]; v != nil {
		notes, ok := v.(string)
		if !ok {
			return bad("description must be a string")
		}
		if err := guests.CheckNotes(notes); err != nil {
			return err
		}
		kept, err := guests.KeepNotes(c, e.kind, e.node, e.vmid, e.conn.ID, before, notes)
		e.body["description"] = kept
		return err
	}
	keys, sealed := listed(e.body["delete"]), guests.SealedNotes(before)
	if sealed == "" || !has(keys, "description") {
		return nil
	}
	e.body["description"] = sealed
	keys = slices.DeleteFunc(keys, func(key string) bool { return key == "description" })
	if e.body["delete"] = strings.Join(keys, ","); len(keys) == 0 {
		delete(e.body, "delete")
	}
	return nil
}

// mergeTags makes the change from base to wanted on the tags a guest has now.
func mergeTags(now any, base, wanted string) []string {
	have, shown, next := clusters.SplitTags(now), clusters.SplitTags(base), clusters.SplitTags(wanted)
	slices.Sort(shown)
	shown = slices.Compact(shown)
	out := []string{}
	if len(have) == len(shown) && !slices.ContainsFunc(have, func(tag string) bool { return !has(shown, tag) }) {
		return append(out, next...)
	}
	for _, tag := range have {
		if (has(next, tag) || !has(shown, tag)) && !has(out, tag) {
			out = append(out, tag)
		}
	}
	for _, tag := range next {
		if !has(shown, tag) && !has(out, tag) {
			out = append(out, tag)
		}
	}
	return out
}

// right returns the permission it takes to give a key a value.
func (e *edit) right(key string, value any) (string, error) {
	switch {
	case discSlot.MatchString(key):
		if changesDisc(e.now[key], value) {
			return "vm.config.media", nil
		}
		return hardware, nil
	case isCard(key):
		link, err := linkOnly(text(e.now[key]), text(value))
		if link {
			return "vm.config.nic.link", err
		}
		return "vm.config.nic", err
	case has(bootKeys, key):
		return "vm.config.boot", nil
	case has(hardwareKeys, key), hardwareDevice.MatchString(key):
		return hardware, nil
	}
	return "vm.config", nil
}

// allowed checks every permission the change takes.
func (e *edit) allowed(c *api.Call) error {
	ours := c.Caller.Tenant == authz.DefaultTenant
	if !ours && revertsCard(e.body) {
		var err error
		if e.runs, err = e.running(c); err != nil {
			return err
		}
		if loose.Truthy(e.now["digest"]) && e.runs["digest"] != e.now["digest"] {
			return errChanged
		}
	}
	var rights []string
	need := func(key string, value any) error {
		right, err := e.right(key, value)
		if !has(rights, right) {
			rights = append(rights, right)
		}
		return err
	}
	for _, key := range pveform.Keys(e.body) {
		if key != "delete" && key != "revert" {
			if err := need(key, e.body[key]); err != nil {
				return err
			}
		}
	}
	for _, key := range slices.Concat(listed(e.body["delete"]), listed(e.body["revert"])) {
		value := e.now[key]
		if discSlot.MatchString(key) {
			value = nil // a drive that goes is not a change of its disc
		}
		if err := need(key, value); err != nil {
			return err
		}
	}
	if !ours {
		more, err := CardRights(e.body, e.now, e.runs)
		if err != nil {
			return err
		}
		rights = append(rights, more...)
	}
	if len(rights) == 0 {
		rights = []string{"vm.config"}
	}
	on := authz.VM(e.conn.ID, e.node, e.kind, e.vmid)
	for _, right := range rights {
		ok, err := may(c, right, on)
		if err != nil {
			return err
		}
		if !ok && right == "vm.config.media" {
			right = hardware // who may change the drive may change its disc
		}
		if !ok {
			if err := c.Can(right, on); err != nil {
				return err
			}
		}
	}
	after, drops := e.body["tags"], has(listed(e.body["delete"]), "tags")
	if drops {
		after = nil
	}
	if e.body.Has("tags") || drops {
		return clusters.CheckTags(c, e.conn, e.now["tags"], after)
	}
	return nil
}

// checkDiscs returns the digest that a change of a disc is bound to: the right
// to change it was judged on what is in the drive.
func (e *edit) checkDiscs() (digest string, err error) {
	touched := slices.Concat(pveform.Keys(e.body), listed(e.body["delete"]), listed(e.body["revert"]))
	if e.kind != "qemu" || !slices.ContainsFunc(touched, func(key string) bool {
		return discSlot.MatchString(key) && (readDisc(e.now[key]) != nil || readDisc(e.body[key]) != nil)
	}) {
		return "", nil
	}
	now := text(e.now["digest"])
	if e.digest == nil {
		return now, nil
	}
	given, _ := e.digest.(string)
	switch {
	case given == "":
		return "", bad("Invalid configuration digest")
	case now != "" && given != now:
		return "", errChanged
	}
	return given, nil
}

// checkDatacenter holds a change to the rules and the limits of the caller's
// virtual datacenter, if it has one there.
func (e *edit) checkDatacenter(c *api.Call, hold *quota.Hold) error {
	d, err := quota.Of(c.Context(), c.DB, c.Caller.Tenant, e.conn.ID, e.node)
	if err != nil {
		return err
	}
	if d != nil && e.kind == "qemu" {
		if err := e.checkMachine(c, d); err != nil {
			return err
		}
	}
	if d != nil || e.hasWall {
		if err := keepFirewall(e.body, e.now, e.runs); err != nil {
			return err
		}
	}
	cards := object{}
	for key, v := range e.body {
		cards[key] = v
	}
	if e.runs != nil {
		for _, key := range listed(e.body["revert"]) {
			if isCard(key) && loose.Truthy(e.runs[key]) {
				cards[key] = e.runs[key]
			}
		}
	}
	if err := checkNetworks(c, e.conn.ID, cards); err != nil {
		return err
	}
	mine, err := cluster(c, e.conn.ID)
	if err != nil || mine == nil {
		return err
	}
	more, err := checkDrives(c, mine, e.kind, e.vmid, e.body)
	if err != nil {
		return err
	}
	if d == nil {
		return nil
	}
	if err := more.measure(c, e.conn, e.node); err != nil {
		return err
	}
	add := quota.Amount{Storage: more.all, ByStorage: more.on}
	sizes := []string{"cores", "sockets", "memory"}
	if e.kind == "lxc" {
		sizes = append(sizes, "cpulimit")
	}
	drops := listed(e.body["delete"])
	if slices.ContainsFunc(sizes, func(key string) bool { return loose.Truthy(e.body[key]) || has(drops, key) }) {
		after := object{}
		for key, v := range e.now {
			after[key] = v
		}
		for _, key := range sizes {
			if has(drops, key) {
				delete(after, key)
			} else if loose.Truthy(e.body[key]) {
				after[key] = e.body[key]
			}
		}
		had, err := processors(c, d, e.conn, e.node, e.kind, e.now)
		if err != nil {
			return err
		}
		will, err := processors(c, d, e.conn, e.node, e.kind, after)
		if err != nil {
			return err
		}
		add.VCPUs = max(0, will-had)
		add.Memory = max(0, Memory(after)-Memory(e.now))
	}
	if add.VCPUs == 0 && add.Memory == 0 && add.Storage == 0 {
		return nil
	}
	return d.Reserve(c, e.conn, e.node, e.vmid, add, hold)
}

// checkMachine checks the processor and the devices of a virtual machine.
func (e *edit) checkMachine(c *api.Call, d *quota.Datacenter) error {
	policy := d.CPU
	if text(e.body["cpu"]) == "" && !has(slices.Concat(listed(e.body["delete"]), listed(e.body["revert"])), "cpu") {
		policy.Mode = "" // no need to ask the node for its models
	}
	model, _ := CPUModel(text(e.now["cpu"]))
	if err := CPUsOf(c, e.conn, e.node, policy).Check(e.body, model); err != nil {
		return err
	}
	written, previous := object{}, object{}
	for key, v := range gpu.HostPCI(e.body) {
		if text(v) == "" || text(v) == text(e.now[key]) {
			continue
		}
		written[key] = v
		if old, there := e.now[key]; there {
			previous[key] = old
		}
	}
	if len(written) == 0 {
		return nil
	}
	held, err := gpu.HeldDevices(c, e.conn, e.node, e.vmid)
	if err != nil {
		return err
	}
	return gpu.RefuseCards(c, e.conn, e.node, written, previous, held)
}

// form is what Proxmox gets.
func (e *edit) form() proxmox.Form {
	form := proxmox.Form{}
	if digest := text(e.now["digest"]); digest != "" && (changesCard(e.body) || e.tags != nil) {
		form.Add("digest", digest) // the checks were made on this one
	}
	for _, key := range pveform.Keys(e.body) {
		switch v := e.body[key]; {
		case v == nil:
		case key == "sshkeys":
			form.Add(key, proxmox.Escape(text(v))) // Proxmox wants it encoded twice
		case key == "memory" && e.kind == "qemu":
			form.Add(key, keepMemory(e.now[key], v))
		default:
			form.Add(key, text(v))
		}
	}
	return form
}

// keepMemory keeps the other settings in the memory of a machine when only the
// size changes.
func keepMemory(now, next any) string {
	_, extras := memory(now)
	mb, more := memory(text(next))
	if len(extras) == 0 || len(more) > 0 || mb != mb {
		return text(next)
	}
	return "current=" + strconv.FormatFloat(mb, 'f', -1, 64) + "," + strings.Join(extras, ",")
}

// addresses makes the stored addresses of the guest match the change, and adds
// to form what that changes for cloud-init.
func (e *edit) addresses(c *api.Call, form *proxmox.Form) (undo func(), err error) {
	vmid, err := strconv.Atoi(e.vmid)
	if err != nil {
		return nil, bad("Invalid vmid")
	}
	after := object{}
	for key, v := range e.now {
		after[key] = v
	}
	for key, v := range e.body {
		after[key] = v
	}
	for _, key := range listed(e.body["delete"]) {
		if isCard(key) {
			delete(after, key) // Node keeps the address of a card that goes
		}
	}
	var host *string
	if name, ok := after["name"].(string); ok {
		host = &name
	} else if name, ok := e.now["name"].(string); ok {
		host = &name
	}
	fixes, undo, err := e.pool(c).Sync(c.Context(), vmid, host, e.now, after)
	if err != nil {
		return nil, unavailable(err)
	}
	if err := e.oneWay(c.Context(), c.Kit, e.now, fixes); err != nil {
		undo()
		return nil, err
	}
	for _, key := range sorted(fixes) {
		pveform.Set(form, key, fixes[key])
	}
	return undo, nil
}
