package templates

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/provision"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// longest is how long a deployment may take: a download and an import wait ten
// minutes each for their task.
const longest = tenant.LongestDeployment

// runLater makes the guest after the request was answered.
func (j *job) runLater() {
	j.R = audit.Later(j.R)
	j.made = new(false)
	go func() {
		ctx, cancel := context.WithTimeout(j.Context(), longest)
		defer cancel()
		j.R = j.R.WithContext(ctx)
		defer func() {
			if p := recover(); p != nil {
				j.Log.Error("a deployment broke off", "deployment", j.id, "panic", p)
				j.fail(errors.New("Server error")) //nolint:staticcheck // shown to users
			}
			j.hold.Release()
		}()
		if err := j.run(); err != nil {
			j.fail(err)
		}
	}()
}

func (j *job) fail(err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(j.Context()), 30*time.Second)
	defer cancel()
	text := proxmox.HideHosts(err.Error(), j.conn.HideHosts)
	if j.keyed() && j.made != nil {
		j.config[guestMade] = *j.made
	}
	if _, err := j.DB.Exec(ctx, `UPDATE deployments SET status = 'failed', error = $2, config = $3, completed_at = $4, updated_at = $4 WHERE id = $1`, j.id, text, j.config, now()); err != nil {
		j.Log.Error("cannot store the end of a deployment", "deployment", j.id, "error", err)
	}
}

// at stores the step that a deployment has reached. The task it names stays.
func (j *job) at(step string) error {
	_, err := j.DB.Exec(j.Context(), `UPDATE deployments SET status = $2, current_step = $2, config = $3, updated_at = $4 WHERE id = $1`, j.id, step, j.config, now())
	return err
}

// waits stores the task that a deployment waits for, "" for none.
func (j *job) waits(task string) error {
	_, err := j.DB.Exec(j.Context(), `UPDATE deployments SET task_upid = nullif($2, ''), updated_at = $3 WHERE id = $1`, j.id, task, now())
	return err
}

func (j *job) complete(details map[string]any) error {
	var problem *string
	if j.HA {
		state := "stopped"
		if j.Start && !j.image.isISO() {
			state = "started"
		}
		// The guest is there, so this does not make the deployment a failure.
		if err := provision.AddHA(j.Context(), j.Proxmox, j.conn, "qemu", strconv.Itoa(j.VMID), state); err != nil {
			text := proxmox.HideHosts("VM deployed, but high availability could not be enabled: "+err.Error(), j.conn.HideHosts)
			problem = &text
		}
		details["ha"] = problem == nil
	}
	if _, err := j.DB.Exec(j.Context(), `UPDATE deployments SET status = 'completed', current_step = 'completed', task_upid = NULL, error = $2, completed_at = $3, updated_at = $3 WHERE id = $1`, j.id, problem, now()); err != nil {
		return err
	}
	details["imageSlug"], details["node"], details["connectionId"] = j.Image, j.Node, j.Connection
	if j.VDC != "" {
		details["targetVdcId"], details["targetTenantId"] = j.VDC, j.owner
	}
	_, err := j.Audit.Record(j.Context(), audit.Entry{Action: "create", Category: "templates", ResourceType: "vm", ResourceID: strconv.Itoa(j.VMID), ResourceName: j.name(), Details: details})
	if err != nil {
		j.Log.Error("cannot write the audit row of a deployment", "deployment", j.id, "error", err)
	}
	return nil
}

// name is what the guest is called.
func (j *job) name() string {
	if j.Name != "" {
		return j.Name
	}
	return j.image.Slug + "-" + strconv.Itoa(j.VMID)
}

func (j *job) run() error {
	if j.image.onStorage() {
		// Its owner may have changed it since the request was checked.
		now, err := j.findOwn()
		var refused *api.Refusal
		if errors.As(err, &refused) || err == nil && !j.image.sameSource(now) {
			return sourceChanged
		}
		if err != nil {
			return err
		}
		j.image = now
		if _, err := j.checkSource(); err != nil {
			return err
		}
	}
	if j.image.isISO() {
		return j.runISO()
	}
	volume, err := j.fetchImage()
	if err != nil {
		return err
	}
	if err := j.at("creating"); err != nil {
		return err
	}
	o, hw := j.order, j.Hardware
	mac, config, dns, err := j.takeAddress()
	if err != nil {
		return err
	}
	disk := cmp.Or(hw.Bus, "scsi") + "0"
	form := j.form(mac, proxmox.Form{
		{disk, j.limited(o.Storage + ":0,import-from=" + volume)},
		{"ide2", o.Storage + ":cloudinit"}, {"boot", "order=" + disk}, {"serial0", "socket"}, {"vga", cmp.Or(hw.Display, "std")},
	})
	if hw.Machine == "q35" {
		form = append(form, [2]string{"machine", "q35"})
	}
	if err := j.create(form); err != nil {
		return err
	}
	if err := errors.Join(j.waits(""), j.at("configuring")); err != nil {
		return err
	}
	if form := j.cloudInit(config, dns); len(form) > 0 {
		if _, err := j.send(http.MethodPut, "/config", form); err != nil {
			return err
		}
	}
	if j.diskGiB() > 0 {
		raw, err := j.send(http.MethodPut, "/resize", proxmox.Form{{"disk", disk}, {"size", hw.DiskSize}})
		j.hold.Settle(j.Kit, j.conn, j.Node, taskIn(raw), err)
		if err != nil {
			return err
		}
	}
	if err := j.protect(); err != nil {
		return err
	}
	if o.Start {
		if err := j.at("starting"); err != nil {
			return err
		}
		if _, err := j.send(http.MethodPost, "/status/start", nil); err != nil {
			return err
		}
	}
	return j.complete(map[string]any{"diskBus": cmp.Or(hw.Bus, "scsi"), "bios": cmp.Or(hw.BIOS, "seabios")})
}

// runISO makes a guest with an empty disk and the ISO in its drive. The user
// installs it by hand, so it stays off.
func (j *job) runISO() error {
	hw, storage := j.Hardware, j.ISOStorage
	j.config["downloadStorage"] = storage
	if err := j.at("downloading"); err != nil {
		return err
	}
	var volume string
	if j.image.onStorage() {
		volume = *j.image.own.Volume
	} else {
		file := fileOf(j.image, "iso")
		if !strings.HasSuffix(strings.ToLower(file), ".iso") {
			file += ".iso"
		}
		config, err := j.storage(storage)
		if err != nil {
			return err
		}
		if content := config.String("content"); !holds(content, "iso") {
			return fmt.Errorf(`Storage '%s' is not configured for ISO images (content="%s"). Pick another ISO-capable storage in your vDC.`, storage, cmp.Or(content, "unknown"))
		}
		if err := j.download(storage, "iso", file); err != nil {
			return err
		}
		volume = storage + ":iso/" + file
	}
	if err := errors.Join(j.waits(""), j.at("creating")); err != nil {
		return err
	}
	mac, err := j.takeGivenAddress()
	if err != nil {
		return err
	}
	disk := cmp.Or(hw.Bus, "scsi") + "0"
	err = j.create(j.form(mac, proxmox.Form{
		{disk, j.limited(j.Storage + ":" + strings.TrimSuffix(hw.DiskSize, "G"))},
		{"ide2", volume + ",media=cdrom"}, {"boot", "order=ide2;" + disk}, {"vga", "std"}, {"machine", "q35"},
	}))
	if err != nil {
		return err
	}
	if err := j.protect(); err != nil {
		return err
	}
	return j.complete(map[string]any{"mode": "iso", "bios": cmp.Or(hw.BIOS, "seabios"), "tpm": hw.TPM})
}

// form is what every new guest has, and more.
func (j *job) form(mac string, more proxmox.Form) proxmox.Form {
	hw := j.Hardware
	card, agent := j.card(mac), "0"
	if j.filtered {
		card = provision.Filtered(card, true)
	}
	if hw.Agent {
		agent = "1"
	}
	form := append(proxmox.Form{
		{"vmid", strconv.Itoa(j.VMID)}, {"name", j.name()}, {"ostype", hw.OSType}, {"cores", strconv.Itoa(hw.Cores)}, {"sockets", strconv.Itoa(hw.Sockets)},
		{"memory", strconv.Itoa(hw.Memory)}, {"cpu", hw.CPU}, {"scsihw", hw.SCSI}, {"net0", card}, {"agent", agent},
	}, more...)
	if hw.BIOS == "ovmf" {
		form = append(form, proxmox.Form{{"bios", "ovmf"}, {"efidisk0", j.Storage + ":1,efitype=4m,pre-enrolled-keys=1"}}...)
	}
	if hw.TPM {
		form = append(form, [2]string{"tpmstate0", j.Storage + ":1,version=v2.0"})
	}
	if j.datacenter != nil {
		form = append(form, [2]string{"pool", j.datacenter.Pool})
	}
	return form
}

// limited adds the speed limits of the storage policy to a disk.
func (j *job) limited(line string) string {
	if j.mine == nil {
		return line
	}
	return guests.WithLimits(line, j.mine.Policies)
}

func taskIn(raw json.RawMessage) string {
	var task string
	_ = json.Unmarshal(raw, &task)
	return task
}

// send changes the guest.
func (j *job) send(method, path string, form proxmox.Form) (json.RawMessage, error) {
	q := proxmox.Request{Method: method, Path: j.onNode("/qemu/" + strconv.Itoa(j.VMID) + path)}
	if form != nil {
		q.Body = form
	}
	return j.Proxmox.PVE(j.Context(), j.conn, q)
}

// create makes the guest and waits until it is there. Its address goes back only
// when there is certainly no guest.
func (j *job) create(form proxmox.Form) (err error) {
	config := map[string]any{}
	for _, f := range form {
		config[f[0]] = f[1]
	}
	if j.wall, err = walls.Expect(j.Context(), j.Kit, walls.Guest{Conn: j.conn, Kind: "qemu", Node: j.Node, VMID: j.VMID}, config, nil); err != nil {
		j.giveBack()
		return err
	}
	j.made = nil // from here on nobody knows, until Proxmox has said it
	raw, err := j.Proxmox.PVE(j.Context(), j.conn, proxmox.Request{Method: http.MethodPost, Path: j.onNode("/qemu"), Body: form})
	if err != nil {
		if proxmox.MaybeDone(err) {
			j.address = nil
			j.hold.Settle(j.Kit, j.conn, j.Node, "", err)
		} else {
			j.made = new(false)
		}
		j.giveBack()
		j.wall.Failed(j.Context(), err)
		return err
	}
	task := taskIn(raw)
	if task == "" {
		j.made = new(true)
		return nil
	}
	if err = j.waits(task); err == nil {
		err = j.Proxmox.WaitForTask(j.Context(), j.conn, j.Node, task, proxmox.TaskWait{})
	}
	var ended *proxmox.TaskError
	switch {
	case err == nil:
		j.made = new(true)
	case errors.As(err, &ended):
		// With warnings the guest is there, and has the address.
		j.made = new(strings.HasPrefix(ended.Exit, "WARNINGS"))
		if !*j.made {
			j.giveBack()
			j.wall.Failed(j.Context(), err)
		}
	default: // it goes on
		j.hold.Settle(j.Kit, j.conn, j.Node, task, nil)
	}
	return err
}

// protect gives the guest its wall before it starts for the first time.
func (j *job) protect() error {
	if err := j.wall.Protect(j.Context()); err != nil {
		return fmt.Errorf("The VM was made, but not started, because it could not be held to its own addresses: %s", firewall.Said(err))
	}
	return nil
}

func (j *job) giveBack() {
	if j.address == nil {
		return
	}
	if err := ipam.Release(context.WithoutCancel(j.Context()), j.DB, j.address.subnet, j.address.ip); err != nil {
		j.Log.Error("cannot release an address", "deployment", j.id, "error", err)
	}
}

func (j *job) reserve(subnet *ipam.Subnet, mac, want string) (string, error) {
	host := j.Name
	if host == "" {
		host = "vm-" + strconv.Itoa(j.VMID)
	}
	ip, created, err := ipam.Pool{DB: j.DB, Proxmox: j.Proxmox, Conn: j.conn, Room: walls.Room(j.Kit, j.conn)}.Reserve(j.Context(), subnet, ipam.Card{MAC: mac, VMID: &j.VMID, Host: &host, Want: want})
	if created {
		j.address = &lease{subnet.ID, ip}
	}
	return ip, err
}

// takeAddress gives the guest an address when those of its network are managed
// here: the one cloud-init asks for, or any. Those networks have no DHCP.
func (j *job) takeAddress() (mac, config string, dns []string, err error) {
	subnet, err := ipam.ByBridge(j.Context(), j.DB, j.Connection, j.Hardware.Bridge)
	if subnet == nil || err != nil {
		return "", "", nil, err
	}
	want := ""
	if j.CloudInit != nil {
		want = ipam.StaticIP(j.CloudInit.IPConfig)
	}
	mac = ipam.NewMAC()
	ip, err := j.reserve(subnet, mac, want)
	var taken *ipam.Taken
	switch {
	case errors.Is(err, ipam.ErrFull):
		err = fmt.Errorf("Subnet %s is full — no free IP available", subnet.CIDR)
	case errors.As(err, &taken):
		err = fmt.Errorf("IP %s passed in cloud-init ipconfig0 cannot be reserved in subnet %s: outside the subnet, the gateway, or already in use", taken.IP, subnet.CIDR)
	case err != nil:
		err = fmt.Errorf("IPAM allocation failed: %w", err)
	}
	return mac, subnet.Config(ip), subnet.DNS, err
}

// takeGivenAddress stores the address that the user will type in the installer.
func (j *job) takeGivenAddress() (mac string, err error) {
	subnet, err := ipam.ByBridge(j.Context(), j.DB, j.Connection, j.Hardware.Bridge)
	if subnet == nil || err != nil {
		return "", err
	}
	if j.IP == "" {
		return "", errors.New("Static IP is required when deploying an ISO into an IPAM-managed VNet — pass staticIp in the request body")
	}
	if mac = j.MAC; mac == "" {
		mac = ipam.NewMAC()
	}
	_, err = j.reserve(subnet, mac, j.IP)
	return mac, err
}

// cloudInit is what the guest reads when it starts. config and dns are those of
// a managed network, for a user who chose none.
func (j *job) cloudInit(config string, dns []string) (form proxmox.Form) {
	in := j.CloudInit
	if in == nil {
		return nil
	}
	add := func(key, value string) {
		if value != "" {
			form = append(form, [2]string{key, value})
		}
	}
	add("ciuser", in.User)
	add("cipassword", in.Password)
	if in.Keys != "" {
		add("sshkeys", proxmox.Escape(in.Keys)) // Proxmox decodes it once more
	}
	if own := strings.TrimSpace(in.IPConfig); config == "" || own != "" && own != "ip=dhcp" {
		config = in.IPConfig
	}
	var parts []string
	for part := range strings.SplitSeq(config, ",") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	add("ipconfig0", strings.Join(parts, ","))
	add("nameserver", cmp.Or(in.DNS, strings.Join(dns, " ")))
	add("searchdomain", in.Domain)
	if in.File != "" {
		add("cicustom", j.userData())
	}
	return form
}

func (j *job) storage(name string) (loose.Object, error) {
	return proxmox.Get[loose.Object](j.Context(), j.Proxmox, j.conn, "/storage/"+proxmox.Escape(name))
}

func holds(content any, kinds ...string) bool {
	text, _ := content.(string)
	for kind := range strings.SplitSeq(text, ",") {
		if slices.Contains(kinds, strings.TrimSpace(kind)) {
			return true
		}
	}
	return false
}

// fileOf is the name an image is downloaded under. An added one goes by its id:
// two tenants can have the same slug, and a file that is there is used again.
func fileOf(m picked, extension string) string {
	if m.own != nil {
		return "custom-" + m.own.ID + "." + extension
	}
	return cmp.Or(m.URL[strings.LastIndex(m.URL, "/")+1:], m.Slug+"."+extension)
}

var (
	diskStorages = []string{"dir", "nfs", "cifs", "glusterfs", "btrfs", "rbd", "lvm", "lvmthin", "zfspool", "zfs"}
	fileStorages = []string{"dir", "nfs", "cifs", "glusterfs", "cephfs", "btrfs"}
)

// fetchImage returns the volume to copy the disk from. It downloads the image
// unless it is there.
func (j *job) fetchImage() (string, error) {
	if err := j.at("downloading"); err != nil {
		return "", err
	}
	if j.image.onStorage() {
		return *j.image.own.Volume, nil
	}
	file := fileOf(j.image, j.image.Format)
	if cut, ok := strings.CutSuffix(file, ".img"); ok { // Proxmox does not import that name
		file = cut + ".qcow2"
	}
	config, err := j.storage(j.Storage)
	if err != nil {
		return "", err
	}
	if kind := cmp.Or(config.String("type"), "dir"); !slices.Contains(diskStorages, kind) {
		return "", fmt.Errorf("Storage '%s' (type '%s') does not support VM disk images. Please select a storage that supports VM images (e.g. dir, NFS, RBD, LVM, ZFS).", j.Storage, kind)
	}
	if content := config.String("content"); !holds(content, "images", "rootdir") {
		return "", fmt.Errorf(`Storage '%s' is not configured for VM disk images (content="%s"). Pick another storage in your vDC that includes "images" in its content types (e.g. local-lvm, ceph, NFS).`, j.Storage, cmp.Or(content, "unknown"))
	}
	storages, err := proxmox.Get[[]loose.Object](j.Context(), j.Proxmox, j.conn, j.onNode("/storage"))
	if err != nil {
		return "", err
	}
	to := j.staging(storages)
	if to == "" {
		return "", fmt.Errorf("No active, writable file-based storage with Import content enabled is available on node '%s'. Ask your Proxmox administrator to configure an import storage and, for a tenant, add it to the vDC (as an ISO library, or a storage policy). ProxCenter does not change storage content types automatically.", j.Node)
	}
	j.config["downloadStorage"] = to
	if err := j.at("downloading"); err != nil {
		return "", err
	}
	return to + ":import/" + file, j.download(to, "import", file)
}

// staging picks the storage to download to: that of the guest when it can take
// the file, or the first that can. A tenant's own image goes only to a library
// that takes uploads, and one of the provider to any.
func (j *job) staging(storages []loose.Object) string {
	var able []string
	for _, st := range storages {
		name := st.String("storage")
		if !slices.Contains(fileStorages, st.String("type")) || st["active"] != 1.0 || st["enabled"] != 1.0 || !holds(st["content"], "import") {
			continue
		}
		if j.mine != nil {
			libraries := j.mine.UploadLibraries
			if j.image.ofProvider() {
				libraries = j.mine.Libraries
			}
			if !j.mine.Writable.Has(name) && !libraries.Has(name) {
				continue
			}
		}
		able = append(able, name)
	}
	if slices.Contains(able, j.Storage) {
		return j.Storage
	}
	if len(able) == 0 {
		return ""
	}
	return slices.MinFunc(able, loose.Compare)
}

// download has the node fetch the image, unless the file is there.
func (j *job) download(storage, content, file string) error {
	have, err := proxmox.Get[[]loose.Object](j.Context(), j.Proxmox, j.conn, j.onNode("/storage/"+proxmox.Escape(storage)+"/content?content="+content))
	if err != nil {
		j.Log.Warn("cannot list a storage, downloading the image again", "storage", storage, "error", err)
	}
	if err == nil && slices.ContainsFunc(have, func(f loose.Object) bool { return strings.HasSuffix(f.String("volid"), "/"+file) }) {
		return nil
	}
	checks, err := j.integrity()
	if err != nil {
		return err
	}
	if err := j.mayDownload(storage); err != nil {
		return err
	}
	raw, err := j.Proxmox.PVE(j.Context(), j.conn, proxmox.Request{Method: http.MethodPost, Path: j.onNode("/storage/" + proxmox.Escape(storage) + "/download-url"),
		Body: append(proxmox.Form{{"url", j.image.URL}, {"content", content}, {"filename", file}, {"node", j.Node}, {"storage", storage}}, checks...)})
	var refused *proxmox.StatusError
	if errors.As(err, &refused) && refused.Status == http.StatusForbidden {
		return fmt.Errorf("Proxmox refused the download to '%s' on '%s' after the permission check. Recheck Datastore.AllocateTemplate on /storage/%s and Sys.AccessNetwork on /nodes/%s (or Sys.Audit and Sys.Modify on /). %s Original error: %w",
			storage, j.Node, storage, j.Node, downloadHelp, err)
	}
	if err != nil {
		return err
	}
	task := taskIn(raw)
	if task == "" {
		return nil
	}
	if err := j.waits(task); err != nil {
		return err
	}
	return j.Proxmox.WaitForTask(j.Context(), j.conn, j.Node, task, proxmox.TaskWait{})
}

const downloadHelp = "PVEAdmin alone does not authorize URL downloads. With token privilege separation enabled, check both the user and token ACLs."

// mayDownload tells which right the API token of the connection lacks, because
// Proxmox does not.
func (j *job) mayDownload(storage string) error {
	paths := []string{"/", "/nodes/" + j.Node, "/storage/" + storage}
	rights, errs := make([]map[string]map[string]any, len(paths)), make([]error, len(paths))
	var work sync.WaitGroup
	for i, on := range paths {
		work.Go(func() {
			rights[i], errs[i] = proxmox.Get[map[string]map[string]any](j.Context(), j.Proxmox, j.conn, "/access/permissions?"+url.Values{"path": {on}}.Encode())
		})
	}
	work.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	// 0 means the right does not reach the paths below.
	has := func(i int, right string) bool { v := rights[i][paths[i]][right]; return v == 0.0 || v == 1.0 }
	var missing []string
	if !has(2, "Datastore.AllocateTemplate") {
		missing = append(missing, "Datastore.AllocateTemplate on "+paths[2])
	}
	if !has(1, "Sys.AccessNetwork") && !(has(0, "Sys.Audit") && has(0, "Sys.Modify")) {
		missing = append(missing, "Sys.AccessNetwork on "+paths[1]+" (or both Sys.Audit and Sys.Modify on /)")
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("Cannot download to storage '%s' on node '%s': the connection's API token is missing %s. %s", storage, j.Node, strings.Join(missing, " and "), downloadHelp)
}
