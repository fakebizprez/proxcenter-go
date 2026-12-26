package portal

import (
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"
	"golang.org/x/crypto/ssh"

	"github.com/fakebizprez/proxcenter-go/backend/blank"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

const (
	gib = 1024 // MiB in a GiB

	// usualCPU is what the app gives a new machine too. The server takes another one
	// where a virtual datacenter allows only some.
	usualCPU = "x86-64-v2-AES"
	// longestKeys is the most that all SSH keys of a machine may have.
	longestKeys = 16 << 10
)

// room is what a virtual datacenter has for new machines. It is a part of vdc.
type room struct {
	AllowBlankVMs   bool
	PrimaryStorage  string
	StoragePolicies []struct {
		Name, StorageID string
		QuotaMB         *float64
	}
	ISOLibraries  []struct{ StorageID string }
	VNets         []vnet
	SharedBridges []struct{ Bridge, Label string }
	ComputePolicy struct{ CPUModelMode string }
}

// vnet is a network of a virtual datacenter.
type vnet struct {
	ID, PVEName, DisplayName string
	Subnet                   *struct {
		CIDR, Gateway string
		IPAMEnabled   bool
	}
}

// managed reports whether the server gives out the addresses of a network. There is
// no DHCP in it then.
func (n vnet) managed() bool { return n.Subnet != nil && n.Subnet.IPAMEnabled }

// networks are those that a new machine can join: the own ones, and those that the
// provider shares.
func (r room) networks() []vnet {
	all := slices.Clone(r.VNets)
	for _, b := range r.SharedBridges {
		all = append(all, vnet{PVEName: b.Bridge, DisplayName: cmp.Or(b.Label, b.Bridge)})
	}
	return all
}

// place is a storage for disks. left is nil without a limit of its own.
type place struct {
	id, name string
	left     *float64 // in MiB
}

// places are the storages for the disk of a machine, the usual one first. The list
// of storages has none that several virtual datacenters share, and that is most of
// them, so they come from here.
func (d vdc) places() (out []place) {
	add := func(id, name string, most *float64) {
		if id == "" || slices.ContainsFunc(out, func(p place) bool { return p.id == id }) {
			return
		}
		p := place{id: id, name: cmp.Or(name, id)}
		if most != nil && d.Usage != nil {
			n := max(0, *most-d.Usage.UsedStorageByStorage[id])
			p.left = &n
		}
		out = append(out, p)
	}
	for _, first := range []bool{true, false} {
		for _, p := range d.StoragePolicies {
			if first == (p.StorageID == d.PrimaryStorage) {
				add(p.StorageID, p.Name, p.QuotaMB)
			}
		}
		if first {
			add(d.PrimaryStorage, "", nil)
		}
	}
	return out
}

// left says how much of the limits nobody uses yet. It is empty when that is not
// known, or without limits.
func (d vdc) left() string {
	if d.Usage == nil {
		return ""
	}
	var parts []string
	add := func(most *float64, used float64, word func(float64) string) {
		if most != nil {
			parts = append(parts, word(max(0, *most-used)))
		}
	}
	add(d.Quota.MaxVCPUs, d.Usage.UsedVCPUs, coreWord)
	add(d.Quota.MaxRAMMB, d.Usage.UsedRAMMB, func(mb float64) string { return sizeWord(mb) + " of memory" })
	add(d.Quota.MaxStorageMB, d.Usage.UsedStorageMB, func(mb float64) string { return sizeWord(mb) + " of storage" })
	add(d.Quota.MaxVMs, d.Usage.UsedVMs, func(n float64) string { return counted(n, "machine") })
	switch n := len(parts); n {
	case 0:
		return ""
	case 1:
		return parts[0] + " left."
	default:
		return strings.Join(parts[:n-1], ", ") + " and " + parts[n-1] + " are left."
	}
}

// fits reports whether so much is left, as far as anybody knows. The route decides.
func (d vdc) fits(cores, memory float64) bool {
	return d.Usage == nil || (d.Quota.MaxVCPUs == nil || d.Usage.UsedVCPUs+cores <= *d.Quota.MaxVCPUs) &&
		(d.Quota.MaxRAMMB == nil || d.Usage.UsedRAMMB+memory <= *d.Quota.MaxRAMMB)
}

// full reports whether there is no room for one more machine.
func (d vdc) full() bool {
	return d.Usage != nil && d.Quota.MaxVMs != nil && d.Usage.UsedVMs >= *d.Quota.MaxVMs
}

// with is the virtual datacenter as it is once a machine is there.
func (d vdc) with(o order) vdc {
	if d.Usage == nil {
		return d
	}
	then := *d.Usage
	then.UsedVCPUs += float64(o.cores)
	then.UsedRAMMB += float64(o.memory)
	then.UsedStorageMB += float64(o.disk * gib)
	then.UsedVMs++
	d.Usage = &then
	return d
}

func counted(n float64, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return figure(n) + " " + what + "s"
}

func coreWord(n float64) string { return counted(n, "core") }

// sizeWord writes MiB in the unit that reads best, and never more than there is.
func sizeWord(mb float64) string {
	down := func(n float64) string { return figure(math.Floor(n*10) / 10) }
	switch {
	case mb >= gib*gib:
		return down(mb/gib/gib) + " TiB"
	case mb >= gib:
		return down(mb/gib) + " GiB"
	}
	return down(mb) + " MiB"
}

func machineSize(cores, memory int) string {
	return coreWord(float64(cores)) + ", " + sizeWord(float64(memory))
}

// systemImage is a disk with a system on it, or a disc to install one from.
type systemImage struct {
	Slug, Name, Format, OSType string
	Disk                       string `json:"defaultDiskSize"` // such as 20G
	Least                      int    `json:"minMemory"`
	Memory                     int    `json:"recommendedMemory"`
	Cores                      int    `json:"recommendedCores"`
	Tags                       []string
	IsCustom                   bool
	Own                        bool      `json:"ownedByCaller"`
	Source                     string    `json:"sourceType"`
	Connections                *[]string `json:"connectionIds"` // that have a copy, nil for all
}

func (m systemImage) disc() bool    { return strings.EqualFold(m.Format, "iso") }
func (m systemImage) windows() bool { return strings.HasPrefix(strings.ToLower(m.OSType), "win") }

// blueprint is an image with everything that a machine gets.
type blueprint struct {
	ID, Name, Description string
	Image                 string `json:"imageSlug"`
	Hardware, CloudInit   map[string]any
}

// whole reads a number of a blueprint.
func whole(v any, otherwise int) int {
	if n, ok := v.(float64); ok && n > 0 {
		return int(n)
	}
	return otherwise
}

func (b blueprint) cores() int {
	return whole(b.Hardware["cores"], 2) * whole(b.Hardware["sockets"], 1)
}
func (b blueprint) memory() int { return whole(b.Hardware["memory"], 2048) }

func (b blueprint) disk() int {
	text, _ := b.Hardware["diskSize"].(string)
	return cmp.Or(gigabytes(text), 20)
}

func (b blueprint) says(key string) string {
	text, _ := b.CloudInit[key].(string)
	return strings.TrimSpace(text)
}

func gigabytes(size string) int {
	n, _ := strconv.Atoi(strings.TrimSuffix(size, "G"))
	return n
}

// offers is what a new machine can start with.
type offers struct {
	from       string
	images     []systemImage
	blueprints []blueprint
	discs      []string
	unread     bool // some discs could not be read
}

// offers asks what there is for one of the ways to start.
func (v *visit) offers(from string) (o offers, no *problem) {
	o.from = from
	if from == withNothing {
		node, no := v.host()
		if no != nil {
			return o, no
		}
		o.discs, o.unread = v.discs(node)
		return o, nil
	}
	var noImages, noBlueprints *problem
	atOnce(func() {
		var all data[struct{ Images []systemImage }]
		all, noImages = ask[data[struct{ Images []systemImage }]](v, get("/api/v1/templates/catalog"))
		o.images = v.usable(all.Data.Images)
	}, func() {
		var all data[[]blueprint]
		all, noBlueprints = ask[data[[]blueprint]](v, get("/api/v1/templates/blueprints"))
		o.blueprints = all.Data
	})
	if noImages != nil {
		return o, noImages
	}
	if from == withBlueprint {
		return o, noBlueprints
	}
	return o, nil
}

// usable are the images that this virtual datacenter can use. Those of its people
// and those that the provider chose for it come first, then the popular ones, then
// the discs, which take more work.
func (v *visit) usable(all []systemImage) []systemImage {
	all = slices.DeleteFunc(all, func(m systemImage) bool {
		return m.Connections != nil && !slices.Contains(*m.Connections, v.vdc.Connection) ||
			m.Own && m.Source == "url" || // the route refuses it
			m.disc() && m.Source == "url" // nothing of ours can hold it
	})
	rank := func(m systemImage) int {
		switch {
		case m.IsCustom && !m.disc():
			return 0
		case slices.Contains(m.Tags, "popular"):
			return 1
		case m.IsCustom:
			return 2
		}
		return 3
	}
	slices.SortStableFunc(all, func(a, b systemImage) int { return cmp.Compare(rank(a), rank(b)) })
	return all
}

// first is how many images show at once.
func (o offers) first() int {
	n := 0
	for _, m := range o.images {
		if m.IsCustom || slices.Contains(m.Tags, "popular") {
			n++
		}
	}
	return min(max(n, 4), 8)
}

// host asks for the host of the next machine. Its name is never shown.
func (v *visit) host() (string, *problem) {
	at, no := ask[data[struct{ Node string }]](v, get("/api/v1/connections/", v.vdc.Connection, "/vdc-placement"))
	return at.Data.Node, no
}

// discs are the ones that the virtual datacenter can install a system from.
func (v *visit) discs(node string) (out []string, unread bool) {
	var stores []string
	for _, l := range v.vdc.ISOLibraries {
		stores = append(stores, l.StorageID)
	}
	for _, p := range v.vdc.places() {
		if !slices.Contains(stores, p.id) {
			stores = append(stores, p.id)
		}
	}
	found, missed := make([][]string, len(stores)), make([]bool, len(stores))
	work := make([]func(), len(stores))
	for i, store := range stores {
		work[i] = func() {
			files, no := ask[data[[]struct{ VolID, Content string }]](v, get("/api/v1/connections/", v.vdc.Connection, "/nodes/", node, "/storage/", store, "/content").where("content", "iso"))
			missed[i] = no != nil
			for _, f := range files.Data {
				if f.Content == "iso" {
					found[i] = append(found[i], f.VolID)
				}
			}
		}
	}
	atOnce(work...)
	out = slices.Concat(found...)
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(strings.ToLower(fileName(a)), strings.ToLower(fileName(b))) })
	return out, slices.Contains(missed, true)
}

// fileName is what people call a volume such as "files:iso/debian.iso".
func fileName(volume string) string { return volume[strings.LastIndexAny(volume, ":/")+1:] }

// sizes are those that somebody can take without a thought.
var sizes = []struct {
	value, word   string
	cores, memory int
}{
	{"small", "Small", 1, 2 * gib}, {"medium", "Medium", 2, 4 * gib}, {"large", "Large", 4, 8 * gib}, {"huge", "Very large", 8, 16 * gib},
}

const (
	asRecommended = "recommended"
	ownSize       = "own"
)

// order is a machine that is settled: what the second page shows, and what it
// sends.
type order struct {
	name                string
	cores, memory, disk int
	facts               ui.Facts
	notes               []ui.Note
	plan                plan
}

func (o *order) fact(name string, is templ.Component) {
	o.facts = append(o.facts, ui.Fact{Name: name, Is: is})
}
func (o *order) note(title, text string) {
	o.notes = append(o.notes, ui.Note{Kind: ui.Care, Title: title, Text: text})
}

var (
	hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	userName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

const notThere = "This is not there any more. Choose another one."

// wish is what somebody typed on the first page.
type wish struct {
	*visit
	wrong map[string]string // by field
}

func (w wish) refuse(field, why string) {
	if w.wrong[field] == "" {
		w.wrong[field] = why
	}
}

func (w wish) text(name string) string { return strings.TrimSpace(w.typed(name)) }

// settle works out everything about a machine: what the image says and what was
// typed, the host and the number. What no machine can have is wrong at its field.
// All else is up to the routes.
func (v *visit) settle(from, noKeys string) (o order, no *problem) {
	w := wish{v, map[string]string{}}
	if noKeys != "" {
		w.refuse("keys", noKeys)
	}
	if o.name = w.text("name"); o.name == "" {
		w.refuse("name", "Give it a name.")
	} else if len(o.name) > 63 || !hostName.MatchString(o.name) {
		w.refuse("name", "This cannot be the name of a machine.")
	}
	var (
		all          offers
		node         string
		number       data[int]
		noHost, none *problem
	)
	atOnce(
		func() {
			if from != withNothing {
				all, no = v.offers(from)
			}
		},
		func() { node, noHost = v.host() },
		func() {
			number, none = ask[data[int]](v, get("/api/v1/connections/", v.vdc.Connection, "/cluster/nextid"))
		},
	)
	for _, no := range []*problem{no, noHost, none} {
		if no != nil {
			no.fields = w.wrong
			return o, no
		}
	}
	if n, err := strconv.Atoi(v.typed(unsure)); err == nil {
		number.Data = n
	}
	o.plan = plan{Connection: v.vdc.Connection, Node: node, Number: number.Data, Name: o.name}

	storage := w.storage()
	network := w.network(from != withNothing)
	if from == withNothing {
		o.disc(w, storage, network)
	} else {
		o.copied(w, all, storage, network)
	}
	if len(w.wrong) > 0 {
		return o, &problem{status: http.StatusUnprocessableEntity, fields: w.wrong, sure: true}
	}
	if v.no != nil { // the route has said more than we know
		return o, nil
	}
	for _, l := range v.vdc.with(o).limits() {
		if l.Share > 1 {
			o.note("This is more than you have left.", l.Name+": "+l.Used+" of "+l.Of+". Take less, or ask the provider for more.")
		}
	}
	if storage.left != nil && float64(o.disk*gib) > *storage.left {
		o.note("This is more than you have left.", storage.name+": "+sizeWord(*storage.left)+". Take a smaller disk, or ask the provider for more.")
	}
	return o, nil
}

// size reads which size was chosen. cores and memory are what is recommended.
func (w wish) size(o *order, cores, memory, disk int) {
	o.cores, o.memory, o.disk = cores, memory, disk
	switch chosen := w.typed("size"); chosen {
	case asRecommended:
	case ownSize:
		if n, err := strconv.Atoi(w.text("cores")); err == nil && n >= 1 && n <= 128 {
			o.cores = n
		} else {
			w.refuse("cores", "A whole number from 1 to 128.")
		}
		n, err := strconv.ParseFloat(strings.Replace(w.text("memory"), ",", ".", 1), 64)
		if mb := math.Round(n * gib); err == nil && mb >= 128 && mb <= gib*gib {
			o.memory = int(mb)
		} else {
			w.refuse("memory", "In GiB, such as 4 or 0.5.")
		}
	default:
		i := slices.IndexFunc(sizes, func(s struct {
			value, word   string
			cores, memory int
		}) bool {
			return s.value == chosen
		})
		if i < 0 {
			w.refuse("size", "Choose a size.")
			return
		}
		o.cores, o.memory = sizes[i].cores, sizes[i].memory
	}
	if text := w.text("disk"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > 128*gib {
			w.refuse("disk", "A whole number of GiB, such as 40.")
			return
		}
		o.disk = n
	}
}

func (w wish) storage() place {
	all := w.vdc.places()
	if len(all) == 0 {
		w.refuse("storage", "Your provider has not given "+w.vdc.Name+" a storage for disks.")
		return place{}
	}
	chosen := w.typed("storage")
	if chosen == "" {
		return all[0]
	}
	i := slices.IndexFunc(all, func(p place) bool { return p.id == chosen })
	if i < 0 {
		w.refuse("storage", notThere)
		return place{}
	}
	return all[i]
}

func (w wish) network(needed bool) vnet {
	chosen, all := w.typed("network"), w.vdc.networks()
	if chosen == "" && !needed {
		return vnet{}
	}
	i := slices.IndexFunc(all, func(n vnet) bool { return n.PVEName == chosen })
	if i < 0 {
		w.refuse("network", notThere)
		return vnet{}
	}
	return all[i]
}

// copied settles a machine that starts as a copy of an image.
func (o *order) copied(w wish, all offers, storage place, network vnet) {
	var (
		b    blueprint
		m    systemImage
		slug = w.typed("image")
	)
	if all.from == withBlueprint {
		i := slices.IndexFunc(all.blueprints, func(b blueprint) bool { return b.ID == w.typed("blueprint") })
		if i < 0 {
			w.refuse("blueprint", notThere)
			return
		}
		b = all.blueprints[i]
		slug = b.Image
	}
	i := slices.IndexFunc(all.images, func(m systemImage) bool { return m.Slug == slug })
	switch {
	case i >= 0:
		m = all.images[i]
	case b.ID != "":
		w.refuse("blueprint", "Its image is not there any more. Choose another one.")
		return
	default:
		w.refuse("image", notThere)
		return
	}

	hardware := map[string]any{"ostype": cmp.Or(m.OSType, "l26"), "cpu": usualCPU, "agent": true}
	if b.ID != "" {
		w.size(o, b.cores(), b.memory(), b.disk())
		for key, value := range b.Hardware {
			// Its network and that network's VLAN are those of whoever wrote it.
			if value != nil && key != "networkBridge" && key != "vlanTag" {
				hardware[key] = value
			}
		}
		o.fact("Blueprint", ui.Text(b.Name))
	} else {
		w.size(o, max(m.Cores, 1), max(m.Memory, 512), cmp.Or(gigabytes(m.Disk), 20))
		if m.windows() {
			// It has drivers for these, and Windows 11 wants the rest.
			maps.Copy(hardware, map[string]any{"bios": "ovmf", "machine": "q35", "tpm": true, "diskBus": "sata", "networkModel": "e1000e"})
		}
		if m.IsCustom && m.Source == "volume" {
			// A disk of a template starts only with the settings of that template.
			hints, _ := ask[data[map[string]any]](w.visit, get("/api/v1/templates/hardware-hints").where("imageSlug", m.Slug, "connectionId", w.vdc.Connection))
			for key, value := range hints.Data {
				if text, isText := value.(string); !isText || text != "" {
					hardware[key] = value
				}
			}
		}
	}
	if o.cores != whole(hardware["cores"], 0)*whole(hardware["sockets"], 1) {
		hardware["cores"], hardware["sockets"] = o.cores, 1
	}
	hardware["memory"], hardware["diskSize"], hardware["networkBridge"] = o.memory, strconv.Itoa(o.disk)+"G", network.PVEName

	o.plan.Image = true
	body := map[string]any{"connectionId": o.plan.Connection, "node": o.plan.Node, "storage": storage.id, "vmid": o.plan.Number, "vmName": o.name, "imageSlug": m.Slug, "hardware": hardware}
	if b.ID != "" {
		body["blueprintId"] = b.ID
	}
	starts := w.mayWide("vm.start") && !m.disc()
	body["start"] = starts

	o.fact("Image", ui.Text(m.Name))
	o.fact("Size", ui.Text(machineSize(o.cores, o.memory)))
	o.disks(w, storage)
	if m.disc() {
		body["isoStorage"] = storage.id // the disc stays where it is
		o.typedIn(w, network, body)
	} else {
		o.where(network)
		if cloud := o.signIn(w, b, m); cloud != nil {
			body["cloudInit"] = cloud
		}
	}
	o.start(starts, "It starts when it is ready.", map[bool]string{true: "It stays off. Start it to install the system from the disc.", false: "It stays off, because your role does not let you start it."}[m.disc()])
	if m.Least > o.memory {
		o.note("The image needs "+sizeWord(float64(m.Least))+" of memory.", "With less, it may not start.")
	}
	if recommended := gigabytes(m.Disk); !m.disc() && b.ID == "" && o.disk < recommended {
		o.note("The image recommends "+strconv.Itoa(recommended)+" GiB for its disk.", "When the image is larger than the disk, the machine is not finished.")
	}
	o.plan.Body, _ = json.Marshal(body) // these values always can
}

// disc settles a machine with an empty disk.
func (o *order) disc(w wish, storage place, network vnet) {
	p := blank.Plan{Kind: "qemu", Name: o.name, Storage: storage.id, Source: w.typed("disc"), Bridge: network.PVEName, Windows: w.typed("windows") != ""}
	if p.Source != "" {
		discs, _ := w.discs(o.plan.Node)
		if !slices.Contains(discs, p.Source) {
			w.refuse("disc", notThere)
		}
	}
	w.size(o, 2, 4*gib, 32)
	p.Cores, p.Memory, p.Disk = o.cores, o.memory, o.disk
	mode := w.vdc.ComputePolicy.CPUModelMode
	p.AnyCPU = mode != "" && mode != "unrestricted"
	p.Start = p.Source != "" && w.mayWide("vm.start")
	if network.managed() {
		o.plan.Gateway = network.Subnet.Gateway
	}

	disc := "None, so nothing starts yet"
	if p.Source != "" {
		disc = fileName(p.Source)
	}
	o.fact("Disc to install from", ui.Text(disc))
	system := "Linux or something else"
	if p.Windows {
		system = "Windows, with UEFI and a TPM"
	}
	o.fact("Made for", ui.Text(system))
	o.fact("Size", ui.Text(machineSize(o.cores, o.memory)))
	o.disks(w, storage)
	if network.managed() {
		o.fact("Network", ui.Text(network.DisplayName+". A free address of "+network.Subnet.CIDR+" is reserved, and you see it next."))
	} else {
		o.where(network)
	}
	o.start(p.Start, "It starts from the disc. Install the system on its screen.", "It stays off.")
	body := p.Settings()
	body["vmid"] = o.plan.Number
	o.plan.Body, _ = json.Marshal(body)
}

func (o *order) disks(w wish, storage place) {
	text := strconv.Itoa(o.disk) + " GiB"
	if len(w.vdc.places()) > 1 {
		text += " on " + storage.name
	}
	o.fact("Disk", ui.Text(text))
}

func (o *order) start(starts bool, on, off string) {
	if starts {
		off = on
	}
	o.fact("Then", ui.Text(off))
}

// where says which network it joins, and how it gets an address.
func (o *order) where(n vnet) {
	switch {
	case n.PVEName == "":
		o.fact("Network", ui.Text("No network"))
	case n.managed():
		o.fact("Network", ui.Text(n.DisplayName+", with a free address of "+n.Subnet.CIDR))
	default:
		o.fact("Network", ui.Text(n.DisplayName+". It asks there for an address."))
	}
}

// typedIn is where for a system that somebody installs by hand. The server wants to
// know its address before that.
func (o *order) typedIn(w wish, n vnet, body map[string]any) {
	if !n.managed() {
		o.where(n)
		return
	}
	free, no := ask[data[struct {
		IP, Gateway string
		Prefix      int
	}]](w.visit, get("/api/v1/vdcs/", w.vdc.ID, "/vnets/", n.ID, "/ipam/next-free"))
	if no != nil {
		w.refuse("network", "There is no free address in this network. Choose another one.")
		return
	}
	body["staticIp"] = free.Data.IP
	o.fact("Network", ui.Text(n.DisplayName))
	o.fact("Address", ui.Text(free.Data.IP+"/"+strconv.Itoa(free.Data.Prefix)+", with the gateway "+free.Data.Gateway+". Type them in while you install the system."))
}

// usualUser is whom the images of the catalog let in when nobody is named.
func usualUser(slug string) string {
	system, _, _ := strings.Cut(slug, "-")
	return map[string]string{"ubuntu": "ubuntu", "debian": "debian", "rocky": "rocky", "alma": "almalinux", "fedora": "fedora", "alpine": "alpine", "arch": "arch"}[system]
}

// signIn settles who may sign in to a machine, and returns what its system is told as
// it starts for the first time.
func (o *order) signIn(w wish, b blueprint, m systemImage) map[string]any {
	cloud := map[string]any{}
	for key, value := range b.CloudInit {
		// An address was for one machine.
		if value != nil && value != "" && key != "ipconfig0" && key != "cipassword" {
			cloud[key] = value
		}
	}
	user, password := w.text("user"), w.typed("password")
	if user != "" && !userName.MatchString(user) {
		w.refuse("user", "Small letters, digits and dashes, beginning with a letter.")
	}
	if user != "" {
		cloud["ciuser"] = user
	}
	if password != "" {
		cloud["cipassword"] = password
	}
	keys, prints, _ := publicKeys(w.typed("keys"))
	if keys != "" {
		cloud["sshKeys"] = keys
	} else {
		_, prints, _ = publicKeys(b.says("sshKeys"))
	}
	file := b.says("customFile") != ""
	if len(prints) == 0 && password == "" && !file {
		w.refuse("keys", "Nobody could sign in. Paste a key, or give a password.")
	}

	switch who, _ := cloud["ciuser"].(string); {
	case who != "":
		o.fact("User", ui.Text(who))
	case usualUser(m.Slug) != "":
		o.fact("User", ui.Text(usualUser(m.Slug)+", as the image has it"))
	default:
		o.fact("User", ui.Text("The one of the image"))
	}
	if len(prints) > 0 {
		o.fact("SSH keys", ui.Mono(prints...))
	}
	if password != "" {
		o.fact("Password", ui.Text("Set. It is not shown again."))
	}
	if file {
		o.fact("First start", ui.Text("With the settings of the blueprint"))
	}
	return cloud
}

// privateKey finds the wrong half of a key, as OpenSSH, PuTTY and others write it,
// also when only a part of the file was pasted.
var privateKey = regexp.MustCompile(`(?i)private key|private-(lines|mac|hash)|putty-user-key-file`)

// onlyPublicKeys takes all out of the keys that were typed but the public ones, and
// returns what was wrong with the rest. It comes before anything else, because each
// way to refuse a form shows it again, and a private key must never be in a page.
func (v *visit) onlyPublicKeys() (wrong string) {
	typed := v.typed("keys")
	keys, _, others := publicKeys(typed)
	if v.form.Has("keys") {
		v.form.Set("keys", keys)
	}
	switch {
	case privateKey.MatchString(typed):
		return "This is a private key. It must never leave your computer. Paste the public one, from the file that ends in .pub."
	case len(others) == 1:
		return "Line " + strconv.Itoa(others[0]) + " was no public key, so it is gone. One begins with ssh-ed25519 or ssh-rsa."
	case len(others) > 1:
		return strconv.Itoa(len(others)) + " lines were no public keys, so they are gone. The first was line " + strconv.Itoa(others[0]) + ". A key begins with ssh-ed25519 or ssh-rsa, and stands in one line."
	case len(keys) > longestKeys:
		return "These are too many keys for one machine."
	}
	return ""
}

// publicKeys reads one key from each line. prints is how people compare them, and
// others are the numbers of the lines without one.
func publicKeys(text string) (keys string, prints []string, others []int) {
	var lines []string
	for i, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		key, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(options) > 0 || privateKey.MatchString(line) {
			others = append(others, i+1)
			continue
		}
		lines, prints = append(lines, line), append(prints, strings.TrimSpace(ssh.FingerprintSHA256(key)+" "+comment))
	}
	return strings.Join(lines, "\n"), prints, others
}
