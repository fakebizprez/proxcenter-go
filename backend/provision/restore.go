package provision

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/clusters"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

var (
	fraction   = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.\d{1,6}Z$`)
	configLine = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*):\s*(.*)$`)
)

// restore answers POST restore: it makes a guest from a backup, or replaces one.
func restore(c *api.Call) error {
	id, node := c.Param("id"), c.Param("node")
	for _, right := range []string{"vm.backup", "backup.restore"} {
		if err := c.Can(right, authz.Node(id, node)); err != nil {
			return err
		}
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	if !loose.Truthy(body["vmid"]) {
		return bad("VMID is required")
	}
	r := &restoration{guest: guest{kind: "qemu", node: node, vmid: text(body["vmid"])}, body: body}
	if body["type"] == "lxc" {
		r.kind = "lxc"
	}
	if err := tenant.CheckGuestPath(r.kind, node, r.vmid); err != nil {
		return err
	}
	if r.mine, err = cluster(c, id); err != nil {
		return err
	}
	if r.mine != nil {
		if r.vdc, err = quota.Of(c.Context(), c.DB, c.Caller.Tenant, id, node); err != nil {
			return err
		}
		if r.vdc == nil {
			return forbidden("No vDC on this connection — restore not allowed")
		}
	}
	if r.conn, err = c.PVE(id); err != nil {
		return err
	}
	if r.mine != nil {
		if err := CheckNode(c, r.conn, node); err != nil {
			return err
		}
	}
	if loose.Truthy(body["force"]) {
		if err := r.mayReplace(c); err != nil {
			return err
		}
	}
	if err := r.findArchive(c); err != nil {
		return err
	}
	if err := r.findStorage(c); err != nil {
		return err
	}
	if err := r.checkIdentity(c); err != nil {
		return err
	}
	followed := false
	defer func() {
		if !followed {
			r.claim.Free()
		}
	}()
	if err := r.expectPublic(c); err != nil {
		return err
	}
	var hold quota.Hold
	defer hold.Release()
	unlock, err := r.reserve(c, &hold)
	if err != nil {
		return err
	}
	if r.wall, err = walls.Expect(c.Context(), c.Kit, r.walled(), nil, nil); err != nil {
		unlock()
		return err
	}
	if r.wall.Keeps() && loose.Truthy(body["live"]) && r.kind != "lxc" {
		err := api.Refuse(http.StatusConflict, "This machine has a wall, and starts only when that is there again. Restore it without a live start")
		unlock()
		r.wall.Failed(c.Context(), err)
		return err
	}
	raw, err := post(c, r.conn, nodePath(node, "/"+r.kind), r.form())
	task := taskOf(raw)
	hold.Settle(c.Kit, r.conn, node, task, err)
	unlock()
	if r.pools && (err == nil && task == "" || proxmox.MaybeDone(err)) {
		followed = true
		go r.unanswered(audit.Later(c.R).Context(), c.Kit)
	}
	if err != nil {
		r.wall.Failed(c.Context(), err)
		return err
	}
	if task != "" {
		followed = true
		go r.finish(audit.Later(c.R).Context(), c.Kit, task)
	}

	details := object{"node": node, "connectionId": id, "archive": r.archive, "type": or(body["type"], "qemu")}
	if r.storage != "" {
		details["storage"] = r.storage
	}
	if r.dropsTags() {
		details["restoreTags"] = false
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "restore", Category: "backups", ResourceType: "vm", ResourceID: r.vmid, Details: details}); err != nil {
		return err
	}
	what := "VM"
	if r.kind == "lxc" {
		what = "CT"
	}
	return c.JSON(http.StatusOK, started{true, raw, "Restore of " + what + " " + r.vmid + " started"})
}

func or(v, otherwise any) any {
	if v == nil {
		return otherwise
	}
	return v
}

// restoration is a guest that comes from a backup.
type restoration struct {
	guest
	body     loose.Object
	mine     *tenant.Cluster   // nil without virtual datacenters
	vdc      *quota.Datacenter // set together with mine
	replaced *guest            // the guest that has the number now
	archive  string
	storage  string // where the disks go, "" for where they were
	differs  bool   // the backup is of another guest than the one it replaces
	saved    object // the configuration in the backup, once read
	wall     *walls.New
	pool     string             // the resource pool of the guest that is replaced
	pools    bool               // the cluster has public addresses
	brought  *publicips.Brought // the public card that the guest does not have now, or nil
	claim    *held.Claim        // on the one it has, or nil
}

func (r *restoration) dropsTags() bool { return r.body["restoreTags"] == false }

// mayReplace checks that the caller may delete the guest that has the number
// now, because a forced restore destroys it.
func (r *restoration) mayReplace(c *api.Call) error {
	rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, r.conn, "/cluster/resources?type=vm")
	if err != nil || rows == nil {
		return api.Refuse(http.StatusServiceUnavailable, "Unable to check the guest the restore would overwrite")
	}
	at := slices.IndexFunc(rows, func(row object) bool { return loose.Text(row["vmid"]) == r.vmid })
	if at < 0 {
		return nil
	}
	old := guest{r.conn, text(rows[at]["type"]), text(rows[at]["node"]), r.vmid}
	if err := c.Can("vm.delete", authz.VM(old.conn.ID, old.node, old.kind, old.vmid)); err != nil {
		return err
	}
	r.replaced, r.pool = &old, text(rows[at]["pool"])
	return old.inside(c, false)
}

// findArchive sets the backup to read. The request names it as Proxmox does, or
// by its place on a Backup Server.
func (r *restoration) findArchive(c *api.Call) error {
	r.archive, _ = r.body["archive"].(string)
	if from, ok := r.body["pbsBackup"].(map[string]any); r.archive == "" && ok {
		if err := r.findOnServer(c, from); err != nil {
			return err
		}
	}
	if r.archive == "" {
		return bad("archive (or pbsBackup) is required")
	}
	r.archive = fraction.ReplaceAllString(r.archive, "${1}Z") // Proxmox refuses parts of a second
	if r.mine != nil {
		if storage, _, _ := strings.Cut(r.archive, ":"); !r.mine.Storages.Has(storage) {
			return forbidden(`Archive storage "` + storage + `" is not authorised for this tenant.`)
		}
	}
	return nil
}

func (r *restoration) findOnServer(c *api.Call, from object) error {
	id, _ := from["pbsId"].(string)
	store, _ := from["datastore"].(string)
	path, _ := from["backupPath"].(string)
	space, _ := from["namespace"].(string)
	space = strings.TrimSpace(space)
	if id == "" || store == "" || path == "" {
		return bad("pbsBackup requires pbsId, datastore, and backupPath")
	}
	if c.Caller.Kind == principal.Token {
		visible, err := c.Tokens.Visible(c.Context(), c.Caller)
		if err != nil {
			return err
		}
		if !visible[id] {
			return &api.Refusal{Status: http.StatusForbidden, Body: object{"error": "Connection not in token scope", "connection": id}}
		}
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	spaces, all, err := infra.CheckBackupServer(id)
	if err != nil {
		return err
	}
	if !all && !slices.Contains(spaces, tenant.Namespace{Datastore: store, Namespace: space}) {
		return forbidden("PBS backup source is not authorised for this tenant")
	}
	var address, fingerprint string
	err = c.DB.QueryRow(c.Context(), `SELECT "baseUrl", coalesce(fingerprint, '') FROM "Connection" WHERE id = $1`, id).Scan(&address, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && address == "" {
		return api.Refuse(http.StatusNotFound, "PBS connection not found")
	}
	if err != nil {
		return err
	}
	storages, err := proxmox.Get[[]struct {
		Type    string
		Storage any
	}](c.Context(), c.Proxmox, r.conn, nodePath(r.node, "/storage?content=backup"))
	if err != nil {
		c.Log.Warn("cannot list the backup storages of a node", "connection", r.conn.ID, "node", r.node, "error", err)
	}
	for _, s := range storages {
		name := text(s.Storage)
		if strings.ToLower(s.Type) != "pbs" || name == "" {
			continue
		}
		// The list has only the names.
		config, err := proxmox.Get[object](c.Context(), c.Proxmox, r.conn, "/storage/"+proxmox.Escape(name))
		if err == nil && guests.SameBackupServer(address, fingerprint, config) && text(config["datastore"]) == store && strings.TrimSpace(text(config["namespace"])) == space {
			r.archive = name + ":" + path
			return nil
		}
	}
	where := ""
	if space != "" {
		where = fmt.Sprintf(` and namespace "%s"`, space)
	}
	return api.Refuse(http.StatusConflict, fmt.Sprintf(`No PBS storage on node "%s" reaches this backup server with datastore "%s"%s. The storage ID can be any name, but its server (address or certificate fingerprint), datastore and namespace must match.`, r.node, store, where))
}

// read returns the configuration in the backup. Snapshots are left out.
func (r *restoration) read(c *api.Call) (object, error) {
	if r.saved != nil {
		return r.saved, nil
	}
	raw, err := proxmox.Get[any](c.Context(), c.Proxmox, r.conn, nodePath(r.node, "/vzdump/extractconfig?volume="+proxmox.Escape(r.archive)))
	if err != nil {
		return nil, err
	}
	all, ok := raw.(string)
	if !ok {
		return nil, errors.New("the backup has no configuration")
	}
	out := object{}
	for line := range strings.SplitSeq(all, "\n") {
		if strings.HasPrefix(line, "[") {
			break
		}
		if m := configLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			out[m[1]] = m[2]
		}
	}
	r.saved = out
	return out, nil
}

// findStorage sets where the disks go. Proxmox puts those of a container on
// "local" when nobody says where, so they go back to where they were.
func (r *restoration) findStorage(c *api.Call) error {
	r.storage, _ = r.body["storage"].(string)
	if r.kind == "lxc" && r.storage == "" {
		config, err := r.read(c)
		if err != nil {
			c.Log.Error("cannot read the configuration of a backup", "connection", r.conn.ID, "error", err)
		}
		volume, _, _ := strings.Cut(text(config["rootfs"]), ",")
		storage, _, ok := strings.Cut(strings.TrimSpace(volume), ":")
		if !ok || storage == "" || strings.HasPrefix(storage, "/") {
			return bad("Choose a target storage: the original storage of this container backup could not be determined.")
		}
		usable, err := proxmox.Get[[]struct{ Storage any }](c.Context(), c.Proxmox, r.conn, nodePath(r.node, "/storage?content=rootdir&enabled=1"))
		if err != nil {
			c.Log.Error("cannot list the storages of a node", "connection", r.conn.ID, "node", r.node, "error", err)
		}
		if !slices.ContainsFunc(usable, func(s struct{ Storage any }) bool { return text(s.Storage) == storage }) {
			return bad(fmt.Sprintf(`Choose a target storage: "%s", where this container was backed up from, is not available for containers on node "%s".`, storage, r.node))
		}
		r.storage = storage
	}
	if r.mine != nil && r.storage != "" {
		return checkTarget(r.mine, r.storage, `Target storage "`+r.storage+`" is not authorised for this tenant.`)
	}
	return nil
}

func uid(meta any) string {
	for part := range strings.SplitSeq(text(meta), ",") {
		if key, value, _ := strings.Cut(part, "="); strings.TrimSpace(key) == "uid" && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// checkIdentity refuses the backup of another guest over an existing one, unless
// the request allows it. Proxmox would refuse it too, but only in the task.
func (r *restoration) checkIdentity(c *api.Call) error {
	if r.replaced == nil {
		return nil
	}
	now, err := r.replaced.config(c)
	mine := uid(now["meta"])
	if err != nil || mine == "" {
		return nil
	}
	saved, err := r.read(c)
	theirs := uid(saved["meta"])
	if err != nil || theirs == "" || theirs == mine {
		return nil
	}
	r.differs = true
	if r.body["allowIdentityMismatch"] == true {
		return nil
	}
	return &api.Refusal{Status: http.StatusConflict, Body: object{
		"error": "The backup belongs to another guest: VM " + r.vmid + " has its own identity. Allow restoring a backup of another guest to overwrite it anyway.",
		"code":  "BACKUP_OF_ANOTHER_GUEST", "context": object{"backupUid": theirs, "guestUid": mine},
	}}
}

// reserve holds the restored guest to the limits of the caller's virtual
// datacenter. unlock is as in forCopy.
func (r *restoration) reserve(c *api.Call, hold *quota.Hold) (unlock func(), err error) {
	none := func() {}
	if r.vdc == nil {
		return none, nil
	}
	saved, err := r.read(c)
	if err != nil {
		c.Log.Warn("cannot read the configuration of a backup", "connection", r.conn.ID, "error", err)
		return none, unverifiable
	}
	will := object{}
	for key, v := range saved {
		will[key] = v
	}
	for _, key := range []string{"cores", "sockets", "memory"} {
		if loose.Truthy(r.body[key]) {
			will[key] = r.body[key]
		}
	}
	disks := object{}
	for key, v := range will {
		if d, problem := parseDrive(text(v)); problem != "" || d.option("media") != "cdrom" {
			disks[key] = v // a disc is not in the backup
		}
	}
	more, err := sizes(disks, r.kind)
	if err != nil {
		return none, err
	}
	if r.storage == "" {
		if err := r.checkOrigins(saved); err != nil {
			return none, err
		}
	}
	more = more.onto(r.storage)
	vcpus, err := processors(c, r.vdc, r.conn, r.node, r.kind, will)
	if err != nil {
		return none, err
	}
	err = r.vdc.Reserve(c, r.conn, r.node, r.vmid, quota.Amount{
		VCPUs: vcpus, Memory: Memory(will), Storage: more.all, ByStorage: more.on, VMs: 1,
	}, hold)
	if err != nil || r.kind != "qemu" {
		return none, err
	}
	replaced := ""
	if r.replaced != nil {
		replaced = r.vmid
	}
	return r.admit(c, r.vdc, gpu.HostPCI(saved), replaced, hold)
}

// checkOrigins checks the storages the disks go back to when the request names
// none. The small ones count for no limit but are written too, and Proxmox
// makes a new drive for cloud-init.
func (r *restoration) checkOrigins(saved object) error {
	for _, key := range sorted(saved) {
		if !isDisk(key, r.kind) || takenOff.MatchString(key) {
			continue
		}
		d, problem := parseDrive(text(saved[key]))
		switch {
		case d.option("media") == "cdrom" && !strings.Contains(d.volume, "cloudinit"), problem == "" && d.storage == "":
			continue // a disc is not in the backup
		case problem != "":
			return unverifiable
		}
		if err := checkTarget(r.mine, d.storage, `Target storage "`+d.storage+`" is not authorised for this tenant.`); err != nil {
			return err
		}
	}
	return nil
}

// form is what Proxmox gets. A restore is a creation with a backup.
func (r *restoration) form() proxmox.Form {
	form := proxmox.Form{{"vmid", r.vmid}}
	set := func(name string, v any) {
		if loose.Truthy(v) {
			form.Add(name, pveform.Text(v))
		}
	}
	flag := func(name string, on bool) {
		if on {
			form.Add(name, "1")
		}
	}
	if r.kind == "lxc" {
		form.Add("ostemplate", r.archive)
		form.Add("restore", "1")
	} else {
		form.Add("archive", r.archive)
	}
	set("storage", r.storage)
	set("bwlimit", r.body["bwlimit"])
	flag("unique", loose.Truthy(r.body["unique"]))
	flag("start", loose.Truthy(r.body["start"]) && !r.waits())
	flag("live-restore", loose.Truthy(r.body["live"]) && r.kind != "lxc")
	flag("force", loose.Truthy(r.body["force"]))
	flag("allow-identity-mismatch", r.differs) // older versions do not know it
	if r.dropsTags() {
		// The guest never has its tags, not even while it is being restored.
		form.Add("tags", "")
	}
	if r.vdc != nil {
		form.Add("pool", r.vdc.Pool)
	}
	for _, key := range []string{"name", "memory", "cores", "sockets"} {
		set(key, r.body[key])
	}
	return form
}

// finish does what is left when the restore has ended. Each part is tried even
// if another failed, and the guest always stays.
func (r *restoration) finish(ctx context.Context, k *api.Kit, task string) {
	failed := func(what string, err error) {
		if err != nil {
			k.Log.Error("a restored guest is not finished", "connection", r.conn.ID, "vmid", r.vmid, "step", what, "error", err)
		}
	}
	defer r.claim.Free()
	var err error
	if r.pools {
		err = guests.Ended(ctx, k.Proxmox, r.conn, r.kind, r.node, r.vmid, task)
	} else {
		err = k.Proxmox.WaitForTask(ctx, r.conn, r.node, task, proxmox.TaskWait{})
	}
	failed("task", err)
	var ended *proxmox.TaskError
	warned := errors.As(err, &ended) && strings.HasPrefix(ended.Exit, "WARNINGS")
	// It goes by what the guest has now, whatever was expected before.
	public := publicips.TakeOut(ctx, k, r.walled(), r.brought)
	failed("public card", public)
	if r.dropsTags() {
		failed("tags", r.clearTags(ctx, k)) // the guest may be there in spite of a warning
	}
	if ended != nil && !warned {
		r.wall.Failed(ctx, err)
	}
	if err != nil && !(warned && (r.brought != nil || r.claim != nil)) {
		if errors.Is(err, guests.ErrUnseen) {
			failed("start", r.begin(ctx, k, err))
		}
		return // the job looks after the wall of a guest that is there all the same
	}
	if r.vdc != nil {
		failed("firewall", r.filterCards(ctx, k))
	}
	// It goes by the addresses of the guest, so it comes after them.
	defer func() {
		err := r.wall.Protect(ctx)
		failed("walls", err)
		if err == nil {
			err = publicips.Restored(ctx, k, r.claim)
			failed("public address", err)
		}
		failed("start", r.begin(ctx, k, errors.Join(public, err)))
	}()
	if r.kind == "lxc" {
		return
	}
	if r.mine != nil && len(r.mine.Policies) > 0 {
		failed("limits", guests.WriteLimits(ctx, k.Proxmox, r.conn, r.kind, r.node, r.vmid, r.mine.Policies))
	}
	config, err := proxmox.Get[object](ctx, k.Proxmox, r.conn, r.path("/config"))
	if err == nil {
		name, _ := r.body["name"].(string)
		err = r.syncAddresses(ctx, k, name, config)
	}
	failed("addresses", r.orRelease(ctx, k, err))
}

// clearTags removes the empty line that a restore without tags leaves, and any
// tag that came back all the same.
func (r *restoration) clearTags(ctx context.Context, k *api.Kit) error {
	config, err := proxmox.Get[object](ctx, k.Proxmox, r.conn, r.path("/config"))
	if guests.IsGone(err) || err == nil && (config["tags"] == nil || loose.Truthy(config["lock"])) {
		return nil
	}
	if err != nil {
		return err
	}
	if kept := clusters.SplitTags(config["tags"]); len(kept) > 0 {
		k.Log.Error("Proxmox restored the tags of a guest although it was told not to", "connection", r.conn.ID, "vmid", r.vmid, "tags", kept)
	}
	return r.put(ctx, k, proxmox.Form{{"delete", "tags"}})
}

// filterCards turns the firewall of every card on: the provider decides about it,
// not the backup.
func (r *restoration) filterCards(ctx context.Context, k *api.Kit) error {
	config, err := proxmox.Get[object](ctx, k.Proxmox, r.conn, r.path("/config"))
	if err != nil {
		return err
	}
	form := proxmox.Form{}
	for _, key := range pveform.Keys(config) {
		if line := text(config[key]); isCard(key) && !filtered(line) {
			form.Add(key, Filtered(line, true))
		}
	}
	if len(form) == 0 {
		return nil
	}
	return r.put(ctx, k, form)
}
