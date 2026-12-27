package templates

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/clusters"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/provision"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

const smallDisk = 4 // MiB of the disk of a firmware or a TPM

var deployForm = s.Object(
	field("connectionId", needed("connectionId is required")),
	field("node", needed("node is required")),
	field("storage", needed("storage is required")),
	field("isoStorage", s.String().Optional()),
	field("vmid", s.Int(100, 999999999)),
	field("vmName", matches(s.String().Max(63), vmName, "Invalid VM name").Optional()),
	field("imageSlug", needed("imageSlug is required")),
	field("blueprintId", s.String().Optional()),
	field("hardware", hardwareForm()),
	field("ha", s.Bool().Optional()),
	field("start", s.Bool().Default(true)),
	field("cloudInit", cloudInitForm(field("cipassword", s.String().Optional()))),
	field("staticIp", s.String().Optional()),
	field("staticMac", matches(s.String(), macForm, "Invalid string: must match pattern /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/").Optional()),
	field("saveAsBlueprint", s.Bool().Default(false)),
	field("blueprintName", s.String().Max(100).Optional()),
	field("targetVdcId", s.String().Min(1).Optional()),
)

// order is what a user asks for.
type order struct {
	Connection    string `json:"connectionId"`
	Node          string `json:"node"`
	Storage       string `json:"storage"`
	ISOStorage    string `json:"isoStorage"`
	VMID          int    `json:"vmid"`
	Name          string `json:"vmName"`
	Image         string `json:"imageSlug"`
	Blueprint     string `json:"blueprintId"`
	BlueprintName string `json:"blueprintName"`
	Save          bool   `json:"saveAsBlueprint"`
	HA            bool   `json:"ha"`
	Start         bool   `json:"start"`
	IP            string `json:"staticIp"`
	MAC           string `json:"staticMac"`
	VDC           string `json:"targetVdcId"`
	Hardware      struct {
		Cores    int    `json:"cores"`
		Sockets  int    `json:"sockets"`
		Memory   int    `json:"memory"`
		DiskSize string `json:"diskSize"`
		SCSI     string `json:"scsihw"`
		Model    string `json:"networkModel"`
		Bridge   string `json:"networkBridge"`
		VLAN     int    `json:"vlanTag"`
		OSType   string `json:"ostype"`
		Agent    bool   `json:"agent"`
		CPU      string `json:"cpu"`
		BIOS     string `json:"bios"`
		Machine  string `json:"machine"`
		TPM      bool   `json:"tpm"`
		Bus      string `json:"diskBus"`
		Display  string `json:"vga"`
	} `json:"hardware"`
	CloudInit *struct {
		User     string `json:"ciuser"`
		Password string `json:"cipassword"`
		Keys     string `json:"sshKeys"`
		IPConfig string `json:"ipconfig0"`
		DNS      string `json:"nameserver"`
		Domain   string `json:"searchdomain"`
		File     string `json:"customFile"`
		FileSlot string `json:"customFileSlot"`
	} `json:"cloudInit"`
}

// card is the network card of the guest. Without an address Proxmox picks one.
func (o order) card(mac string) string {
	line := o.Hardware.Model
	if line == "" {
		line = "virtio"
	}
	if mac != "" {
		line += "=" + mac
	}
	line += ",bridge=" + o.Hardware.Bridge
	if o.Hardware.VLAN != 0 {
		line += ",tag=" + strconv.Itoa(o.Hardware.VLAN)
	}
	return line
}

// diskGiB is the size of the disk that is asked for.
func (o order) diskGiB() float64 {
	n, _ := strconv.ParseFloat(strings.TrimSuffix(o.Hardware.DiskSize, "G"), 64)
	return n
}

var storageName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)

// picked is the image of a deployment.
type picked struct {
	cloudImage
	own       *image // nil for one of the catalog, otherwise as the cluster has it
	published bool   // by the provider
}

func (p picked) isISO() bool { return strings.EqualFold(p.Format, "iso") }

// onStorage reports whether a cluster holds the image already.
func (p picked) onStorage() bool { return p.own != nil && p.own.Source == "volume" }

// ofProvider reports whether the provider chose what is in the image.
func (p picked) ofProvider() bool { return p.own == nil || p.own.Tenant == authz.DefaultTenant }

// job is a deployment under way.
type job struct {
	*api.Call
	order
	owner      string // the tenant that gets the guest
	conn       proxmox.Connection
	image      picked
	vdc        string // whose grants count for the image
	datacenter *quota.Datacenter
	mine       *tenant.Cluster // what the tenant of the guest has here, nil for all
	filtered   bool            // the network card has its firewall on
	hold       quota.Hold
	address    *lease //  that this deployment took
	wall       *walls.New

	id     string
	config map[string]any // of the record

	asked time.Time // when Proxmox was asked about the number, see checkNumber
	made  *bool     // whether the guest is there, nil while nobody knows
}

// deploy answers when the guest may be made. Making it goes on after that, and
// the record tells how far it is.
func deploy(c *api.Call) error {
	j := &job{Call: c}
	if err := j.prepare(); err != nil {
		j.hold.Release()
		return err
	}
	own := *c // the answer below ends the other one
	j.Call = &own
	j.runLater()
	return c.JSON(http.StatusOK, data{map[string]any{"deploymentId": j.id, "status": "pending", "vmid": j.VMID}})
}

// prepare checks everything, reserves what the guest will use and stores the
// record.
func (j *job) prepare() error {
	c := j.Call
	// Whoever may create nothing learns nothing about the request.
	if _, err := c.Scope(mayCreate); err != nil {
		return err
	}
	body, err := check(c, deployForm)
	if err != nil {
		return err
	}
	if err := decodeInto(body, &j.order); err != nil {
		return err
	}
	if err := j.mayDeploy(); err != nil {
		return err
	}
	infra, err := j.forTenant()
	if err != nil {
		return err
	}
	if err := c.Tenants.CheckVMID(c.Context(), c.Clusters(), j.owner, j.VMID); err != nil {
		return err
	}
	if j.datacenter, err = quota.Of(c.Context(), c.DB, j.owner, j.Connection, j.Node); err == quota.ErrNode && j.VDC != "" {
		return api.Refuse(http.StatusForbidden, "This node is not authorized for the target vDC")
	} else if err != nil {
		return err
	}
	if j.owner != authz.DefaultTenant && j.datacenter == nil {
		return api.Refuse(http.StatusForbidden, "No vDC on this connection — deploy not allowed")
	}
	if j.datacenter != nil {
		if j.VDC != "" && j.VDC != j.datacenter.ID {
			return api.Refuse(http.StatusConflict, "The target vDC is not available on this connection.")
		}
		j.vdc, j.mine, j.filtered = j.datacenter.ID, infra.VDC.On(j.Connection), !isProvider(c)
	}
	if err := j.pickImage(); err != nil {
		return err
	}
	if j.Start && !j.image.isISO() {
		if err := c.Can("vm.start", j.guest()); err != nil {
			return err
		}
	}
	from, err := j.blueprint()
	if err != nil {
		return err
	}
	if j.conn, err = c.PVE(j.Connection); err != nil {
		return err
	}
	if err := j.checkNumber(); err != nil {
		return err
	}
	if err := j.chooseCPU(from); err != nil {
		return err
	}
	if j.owner != authz.DefaultTenant && j.VDC == "" {
		if err := provision.CheckNode(c, j.conn, j.Node); err != nil {
			return err
		}
	}
	size := j.diskGiB() * 1024
	if j.image.onStorage() {
		have, err := j.checkSource()
		if err != nil {
			return err
		}
		if !j.image.isISO() {
			size = max(size, have)
		}
	}
	if j.datacenter != nil {
		// Its firmware and its TPM have a small disk each.
		if j.Hardware.BIOS == "ovmf" {
			size += smallDisk
		}
		if j.Hardware.TPM {
			size += smallDisk
		}
		if err := j.datacenter.Reserve(c, j.conn, j.Node, strconv.Itoa(j.VMID), quota.Amount{
			VCPUs: float64(j.Hardware.Cores * j.Hardware.Sockets), Memory: float64(j.Hardware.Memory), Storage: size,
			ByStorage: map[string]float64{j.Storage: size}, VMs: 1,
		}, &j.hold); err != nil {
			return err
		}
	}
	if err := j.checkPlace(); err != nil {
		return err
	}
	if j.HA {
		if err := provision.CheckHA(c, j.conn, func() ([]string, error) { return []string{j.Storage}, nil }); err != nil {
			return err
		}
	}
	if j.CloudInit != nil && j.CloudInit.File != "" && !j.image.isISO() {
		if err := j.checkFile(from); err != nil {
			return err
		}
	}
	if j.image.isISO() && j.ISOStorage == "" {
		return api.Refuse(http.StatusBadRequest, "isoStorage is required when deploying from an ISO image")
	}
	return j.store(body)
}

type lease struct{ subnet, ip string }

func (j *job) guest() authz.Resource {
	return authz.VM(j.Connection, j.Node, "qemu", strconv.Itoa(j.VMID))
}

// keyed reports whether the client sent a key, see docs/safe-retries.md. For others
// nothing changes.
func (j *job) keyed() bool { return j.R.Header[once.Header] != nil }

// checkNumber refuses a number that a guest has already. Otherwise that shows only
// when the deployment has failed. A client with a key may take another number with
// it after such a refusal. store refuses one that a guest is about to get.
func (j *job) checkNumber() error {
	if !j.keyed() {
		return nil
	}
	j.asked = now()
	_, err := proxmox.Get[any](j.Context(), j.Proxmox, j.conn, "/cluster/nextid?vmid="+strconv.Itoa(j.VMID))
	var refused *proxmox.StatusError
	switch {
	case errors.As(err, &refused) && refused.Status == http.StatusBadRequest:
		return j.numberTaken()
	case err != nil: // whoever makes the guest will see
		j.Log.Warn("cannot ask whether a number is free", "connection", j.conn.ID, "error", err)
	}
	return nil
}

func (j *job) numberTaken() error {
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "The number " + strconv.Itoa(j.VMID) + " is taken by another guest.", "code": "NUMBER_TAKEN"}}
}

func (j *job) mayDeploy() error {
	if err := tenant.CheckGuestPath("qemu", j.Node, strconv.Itoa(j.VMID)); err != nil {
		return err
	}
	for _, name := range []string{j.Storage, j.ISOStorage} {
		if name != "" && !storageName.MatchString(name) {
			return api.Refuse(http.StatusBadRequest, "Invalid storage")
		}
	}
	if j.Save && j.Caller.Kind == principal.Token {
		return api.Refuse(http.StatusBadRequest, "saveAsBlueprint is not available to API tokens")
	}
	if err := j.Can(mayCreate, j.guest()); err != nil {
		return err
	}
	if j.Save && j.BlueprintName != "" {
		return enter(j.Call, mayCreate)
	}
	return nil
}

// forTenant sets the tenant that gets the guest, and returns what it has. It
// differs from that of the caller when the provider deploys into a virtual datacenter.
// The record, the image and the blueprint are always the caller's.
func (j *job) forTenant() (infra tenant.Infra, err error) {
	if j.VDC != "" {
		j.owner, infra, err = clusters.TargetTenant(j.Call, j.VDC, j.Connection)
		return infra, err
	}
	j.owner = j.Caller.Tenant
	return j.Infra()
}

func (j *job) pickImage() error {
	m, err := builtIn(j.Call, j.Image)
	if err != nil {
		return err
	}
	if m != nil {
		hidden, err := hidesCatalog(j.Call)
		if err == nil && hidden {
			err = catalogHidden
		}
		j.image = picked{cloudImage: *m}
		return err
	}
	if j.image, err = j.findOwn(); err != nil {
		return err
	}
	if own := j.image.own; own.Source == "url" && own.Tenant != authz.DefaultTenant {
		return refuseURL(j.Call)
	}
	return nil
}

// findOwn returns the added image, with the copy the target cluster has.
func (j *job) findOwn() (picked, error) {
	found, err := findImage(j.Call, j.vdc, j.Image)
	if err != nil {
		return picked{}, err
	}
	if found == nil {
		var there bool
		if err := j.DB.QueryRow(j.Context(), `SELECT EXISTS (SELECT 1 FROM custom_images WHERE slug = $1 AND tenant_id = 'default')`, j.Image).Scan(&there); err != nil {
			return picked{}, err
		}
		if there && !isProvider(j.Call) {
			return picked{}, api.Refuse(http.StatusForbidden, "This image is not available to your vDC")
		}
		return picked{}, api.Refuse(http.StatusBadRequest, "Unknown image slug")
	}
	m := found.image
	if m.Source == "volume" {
		var ok bool
		if m, ok = m.on(j.Connection); !ok {
			return picked{}, api.Refuse(http.StatusBadRequest, "This image has no copy on the selected cluster. Pick a cluster that holds one, or ask the image owner to add this cluster to the image.")
		}
	}
	return picked{m.asCloudImage(), &m, m.Tenant == authz.DefaultTenant && (m.Shared || found.Granted)}, nil
}

// checkSource checks the volume of the image and returns its size in MiB.
func (j *job) checkSource() (float64, error) {
	size, err := checkVolume(j.Call, *j.image.own, &location{Connection: j.Connection, Node: j.Node}, j.image.published)
	if err == nil && size <= 0 && j.datacenter != nil && !j.image.isISO() {
		err = quota.Unverifiable
	}
	return size, err
}

// blueprint returns the blueprint the guest is made from, or nil.
func (j *job) blueprint() (*blueprint, error) {
	if j.Blueprint == "" {
		return nil, nil
	}
	found, err := findBlueprints(j.Call, j.vdc, ` AND t.id = $3`, j.Blueprint)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, api.Refuse(http.StatusForbidden, "This blueprint is not available to your vDC")
	}
	return &found[0], nil
}

// chooseCPU gives the guest a processor that the virtual datacenter allows. The
// wizard has no choice for it, so a wrong one is replaced and not refused. What
// the provider wrote in a blueprint always stands.
func (j *job) chooseCPU(from *blueprint) error {
	if j.datacenter == nil {
		return nil
	}
	may := provision.CPUsOf(j.Call, j.conn, j.Node, j.datacenter.CPU)
	trusted := ""
	if from != nil && from.Tenant == authz.DefaultTenant {
		var hardware loose.Object
		_ = json.Unmarshal(from.Hardware, &hardware)
		trusted, _ = provision.CPUModel(hardware.String("cpu"))
	}
	model, _ := provision.CPUModel(j.Hardware.CPU)
	if (model == "" || model != trusted) && !may.Allows(model) {
		usual, err := may.Standard()
		if err != nil {
			return err
		}
		j.Hardware.CPU = usual
	}
	return may.Check(loose.Object{"cpu": j.Hardware.CPU}, trusted)
}

// checkPlace holds the guest to the storages and networks of the tenant that
// gets it.
func (j *job) checkPlace() error {
	refuse := func(message string) error { return api.Refuse(http.StatusForbidden, message) }
	if j.mine != nil {
		if !j.mine.Writable.Has(j.Storage) {
			if j.mine.Storages.Has(j.Storage) {
				return tenant.ReadOnlyLibrary(j.Storage)
			}
			return refuse(`Storage "` + j.Storage + `" is not authorised for this tenant.`)
		}
		// An ISO that is on a storage is only read there.
		if iso, reads := j.ISOStorage, j.image.onStorage(); iso != "" && !j.mine.Writable.Has(iso) && !(reads && j.mine.Storages.Has(iso)) {
			if j.mine.Storages.Has(iso) {
				return tenant.ReadOnlyLibrary(iso)
			}
			return refuse(`ISO storage "` + iso + `" is not authorised for this tenant.`)
		}
		networks, err := guests.AllowedNetworks(j.Call, j.owner, j.Connection)
		if err != nil {
			return err
		}
		if problem := networks.Check(j.card("")); problem != "" {
			return refuse(problem)
		}
	}
	if isProvider(j.Call) {
		return nil
	}
	rights, err := provision.CardRights(loose.Object{"net0": j.card(j.MAC)}, nil, nil)
	if err != nil {
		return err
	}
	for _, right := range rights {
		if err := j.Can(right, j.guest()); err != nil {
			return err
		}
	}
	return nil
}

func (j *job) userData() string {
	slot := j.CloudInit.FileSlot
	if slot == "" {
		slot = "vendor"
	}
	return slot + "=" + j.CloudInit.File
}

// checkFile checks that the caller may use a cloud-init file, and that the node
// has it. A tenant may always use the one of a blueprint of the provider.
func (j *job) checkFile(from *blueprint) error {
	file := j.CloudInit.File
	storage, _, _ := strings.Cut(file, ":")
	trusted := false
	if from != nil && !isProvider(j.Call) && from.Tenant == authz.DefaultTenant {
		var stored loose.Object
		_ = json.Unmarshal(from.CloudInit, &stored)
		trusted = stored.String("customFile") == file
	}
	seen := j.mine == nil || j.mine.Storages.Has(storage)
	if !trusted {
		if !seen {
			return api.Refuse(http.StatusForbidden, `Storage "`+storage+`" is not authorised for this tenant.`)
		}
		if err := provision.CheckUserData(j.Call, j.Connection, j.userData()); err != nil {
			return err
		}
	}
	files, err := proxmox.Get[[]loose.Object](j.Context(), j.Proxmox, j.conn, j.onNode("/storage/"+proxmox.Escape(storage)+"/content?content=snippets"))
	if err != nil {
		return err
	}
	if slices.ContainsFunc(files, func(f loose.Object) bool { return f["volid"] == file }) {
		return nil
	}
	message := `The cloud-init file "` + file + `" is not on node ` + j.Node + `. Place it in the snippets folder of storage "` + storage + `" on that node, or use a shared storage.`
	switch {
	case !seen:
		message = "The cloud-init file of this blueprint is not available on the host chosen for this deployment. Contact your provider."
	case j.mine != nil:
		message = `The cloud-init file "` + file + `" is not available on the host chosen for this deployment.`
	}
	return api.Refuse(http.StatusBadRequest, message)
}

func (j *job) onNode(rest string) string { return "/nodes/" + proxmox.Escape(j.Node) + rest }

// store writes the record of the deployment, and the blueprint when the user
// wants to keep it. Neither has the password of the guest.
func (j *job) store(body map[string]any) error {
	hardware := body["hardware"].(map[string]any)
	hardware["cpu"] = j.Hardware.CPU
	cloudInit, _ := body["cloudInit"].(map[string]any)
	delete(cloudInit, "cipassword")
	if cloudInit["customFile"] == nil {
		delete(cloudInit, "customFile")
	}
	j.config = map[string]any{"storage": j.Storage, "hardware": hardware}
	for _, key := range []string{"vmName", "cloudInit"} {
		if v, there := body[key]; there {
			j.config[key] = v
		}
	}
	if j.HA {
		j.config["ha"] = true
	}
	if j.VDC != "" {
		j.config["targetVdcId"] = j.VDC
	}
	optional := func(text string) *string {
		if text == "" {
			return nil
		}
		return &text
	}
	j.id = ids.CUID()
	return j.Tx(func(tx pgx.Tx) error {
		ctx, at := j.Context(), now()
		// Of two that want the same number at the same moment, the second one sees the
		// record of the first.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "deployment:"+j.Connection+":"+strconv.Itoa(j.VMID)); err != nil {
			return err
		}
		if j.keyed() {
			promised, err := j.Tenants.In(tx).PromisedVMIDs(ctx, j.Connection, j.asked)
			if err != nil {
				return err
			}
			if promised[j.VMID] {
				return j.numberTaken()
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO deployments (id, tenant_id, connection_id, node, vmid, vm_name, image_slug, blueprint_id, blueprint_name, config, status, current_step, started_at, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending', 'pending', $11, $11, $11)`,
			j.id, j.Caller.Tenant, j.Connection, j.Node, j.VMID, optional(j.Name), j.Image, optional(j.Blueprint), optional(j.BlueprintName), j.config, at)
		if err != nil || !j.Save || j.BlueprintName == "" {
			return err
		}
		var kept any
		if cloudInit != nil {
			kept = cloudInit
		}
		_, err = tx.Exec(ctx, `INSERT INTO blueprints (id, tenant_id, name, image_slug, hardware, cloud_init, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`,
			ids.CUID(), j.Caller.Tenant, j.BlueprintName, j.Image, hardware, kept, userID(j.Call), at)
		return err
	})
}

// sameSource reports whether an image still leads to the volume that was
// checked.
func (p picked) sameSource(o picked) bool {
	same := func(a, b *string) bool { return a == b || a != nil && b != nil && *a == *b }
	return o.onStorage() && same(p.own.Volume, o.own.Volume) && same(p.own.Connection, o.own.Connection) && same(p.own.Node, o.own.Node) && p.own.Format == o.own.Format
}

var sourceChanged = api.Refuse(http.StatusBadRequest, "The source image changed. Start the deployment again.")
