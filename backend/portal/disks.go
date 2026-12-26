package portal

import (
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

var diskPages = []page{
	onMachine(page{at: "disks/new", show: askNewDisk, send: addDisk, asks: changesConfig}),
	onMachine(page{at: "disks/{disk}/grow", show: askGrow, send: grow, asks: []string{"POST " + guestRoute + "/disk/resize"}}),
	onMachine(page{at: "disks/{disk}/off", show: askDiskOff, send: diskOff, asks: changesConfig}),
	onMachine(page{at: "disks/{disk}/back", send: diskBack, asks: changesConfig}),
	onMachine(page{at: "disks/{disk}/delete", show: askDiskGone, send: diskGone, asks: changesConfig}),
}

var (
	diskOfMachine   = regexp.MustCompile(`^(scsi|virtio|sata|ide|unused)[0-9]+$`)
	diskOfContainer = regexp.MustCompile(`^(rootfs|(mp|unused)[0-9]+)$`)
	// buses are the ways to connect a disk, and how many each of them takes.
	buses = map[string]int{"scsi": 31, "virtio": 16, "sata": 6, "ide": 4}
)

// disk is one of a machine. Off is one that was taken off and still takes room.
type disk struct {
	Key, Volume, Storage, Size, At string
	Off                            bool
}

func (m machine) disks() []disk { return m.disksIn(m.config) }

// disksIn are the disks of a part of the configuration.
func (m machine) disksIn(c config) (out []disk) {
	form := diskOfMachine
	if m.container() {
		form = diskOfContainer
	}
	for _, key := range c.keys(form) {
		o := c.options(key)
		volume := o[""] + o["file"] + o["volume"]
		if o["media"] == "cdrom" || volume == "" || volume == "none" {
			continue
		}
		storage, _, _ := strings.Cut(volume, ":")
		out = append(out, disk{Key: key, Volume: volume, Storage: storage, Size: o["size"], At: o["mp"], Off: strings.HasPrefix(key, "unused")})
	}
	return out
}

// size is that of a disk as people read it. Proxmox writes "20G".
func (d disk) size() templ.Component {
	if d.Size == "" {
		return ui.Unknown()
	}
	return ui.Text(d.words())
}

func (d disk) words() string {
	number, unit := strings.TrimRight(d.Size, "KMGT"), strings.TrimLeft(d.Size, "0123456789.")
	if unit == "" {
		return d.Size
	}
	return number + " " + unit + "iB"
}

// gigabytes is the size in whole GiB for a form. It is empty when nobody knows it.
func (d disk) gigabytes() string {
	if n := gigabytes(d.Size); n > 0 {
		return strconv.Itoa(n)
	}
	return ""
}

// gigabytes reads a size as Proxmox writes it, such as 20G or 2252M, in whole GiB. It
// is rounded up, because a disk cannot shrink, and 0 when it is no size.
func gigabytes(size string) int {
	unit := map[string]float64{"": 1 << 30, "K": 1 << 20, "M": 1 << 10, "G": 1, "T": 1. / (1 << 10)}[strings.TrimLeft(size, "0123456789.")]
	n, err := strconv.ParseFloat(strings.TrimRight(size, "KMGT"), 64)
	if err != nil || unit == 0 {
		return 0
	}
	return int(math.Ceil(n / unit))
}

// starts reports whether the machine starts from this disk.
func (m machine) starts(d disk) bool {
	order := m.config.options("boot")["order"]
	return slices.Contains(strings.Split(order, ";"), d.Key) || m.config.text("bootdisk") == d.Key || d.Key == "rootfs"
}

// partOf is reaches for a page about one part of a machine, such as a disk.
func partOf[T any](v *visit, title string, find func(machine) (T, *problem), show func(machine, T) templ.Component) templ.Component {
	return v.reaches(title, func(m machine) templ.Component {
		part, no := find(m)
		if no != nil {
			return v.failed(no)
		}
		return show(m, part)
	})
}

// withPart finds a machine and one part of it for a change.
func withPart[T any](v *visit, find func(machine) (T, *problem)) (m machine, part T, no *problem) {
	if m, no = v.machine(); no == nil {
		part, no = find(m)
	}
	return m, part, no
}

func (v *visit) onDisk(title string, show func(machine, disk) templ.Component) templ.Component {
	return partOf(v, title, v.disk, show)
}

// disk returns the disk of the address.
func (v *visit) disk(m machine) (disk, *problem) {
	all := m.disks()
	i := slices.IndexFunc(all, func(d disk) bool { return d.Key == v.param("disk") })
	if i < 0 {
		return disk{}, &problem{status: http.StatusNotFound, kind: asPage, say: "There is no such disk.", link: m.link(m.Name)}
	}
	return all[i], nil
}

func (v *visit) theDisk() (machine, disk, *problem) { return withPart(v, v.disk) }

func askNewDisk(v *visit) templ.Component {
	return v.reaches("Add a disk", func(m machine) templ.Component { return newDiskPage(v, m) })
}

func addDisk(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	size, no := v.onlyWhole("size")
	if no != nil {
		return v.again(no)
	}
	storage := v.typed("storage")
	if !slices.ContainsFunc(v.vdc.places(), func(p diskPlace) bool { return p.id == storage }) {
		return v.again(wrongField("storage", "Choose one of the list."))
	}
	bus := "scsi"
	for _, d := range m.disks() {
		if kind := ends.ReplaceAllString(d.Key, ""); buses[kind] > 6 { // the others have few places
			bus = kind
			break
		}
	}
	key := m.config.free(bus, buses[bus])
	if key == "" {
		return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This machine has no place for another disk.", sure: true})
	}
	name := "The disk " + key
	return v.change(m, map[string]any{key: storage + ":" + strconv.Itoa(size)}, saying{done: name + " is added.", more: "It is empty. The system of the machine has to format it before it can be used.",
		going: name + " is being added.", later: name + " is added" + m.next()})
}

func askGrow(v *visit) templ.Component {
	return v.onDisk("Make a disk larger", func(m machine, d disk) templ.Component { return growPage(v, m, d) })
}

// grow asks for the size of the whole disk and not for more of it, so a form that
// is sent twice does no more than one.
func grow(v *visit) templ.Component {
	m, d, no := v.theDisk()
	if no != nil {
		return v.failed(no)
	}
	if instead := v.stays(m, configure); instead != nil {
		return instead
	}
	size, no := v.onlyWhole("size")
	if no != nil {
		return v.again(no)
	}
	if _, no := ask[none](v, post(m.path("/disk/resize")...).with(map[string]string{"disk": d.Key, "size": strconv.Itoa(size) + "G"})); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), "The disk "+d.Key+" is being made larger.", follows+" Inside the machine, the system may have to make its partition larger too.")
}

// cannot answers a button that does not fit what is there.
func (v *visit) cannot(m machine, say, do string) templ.Component {
	return v.failed(&problem{status: http.StatusConflict, kind: asPage, sure: true, say: say, do: do, link: m.link(m.Name)})
}

func askDiskOff(v *visit) templ.Component {
	return v.onDisk("Take off a disk", func(m machine, d disk) templ.Component {
		if d.Off {
			return v.cannot(m, "The disk "+d.Key+" is taken off already.", "")
		}
		return diskOffPage(v, m, d)
	})
}

func diskOff(v *visit) templ.Component {
	m, d, no := v.theDisk()
	if no != nil {
		return v.failed(no)
	}
	if d.Off { // that would delete it
		return v.cannot(m, "The disk "+d.Key+" is taken off already.", "")
	}
	name := "The disk " + d.Key
	return v.change(m, map[string]any{"delete": d.Key}, saying{done: name + " is taken off.", more: "It still takes room. Put it back, or delete it.",
		going: name + " is being taken off.", later: name + " is taken off" + m.next(), until: "Until then " + m.Name + " uses it."})
}

func diskBack(v *visit) templ.Component {
	m, d, no := v.theDisk()
	if no != nil {
		return v.failed(no)
	}
	key := m.config.free("scsi", buses["scsi"])
	switch {
	case !d.Off:
		return v.cannot(m, "The disk "+d.Key+" is in use already.", "")
	case m.container(): // the route takes no disk for one
		return v.cannot(m, "A disk cannot be put back into a container here.", "Ask the provider to do it.")
	case key == "":
		return v.cannot(m, "This machine has no place for another disk.", "Take one off first.")
	}
	return v.change(m, map[string]any{key: d.Volume}, saying{done: "The disk is back as " + key + ".", going: "The disk is being put back as " + key + ".", later: "The disk is back as " + key + m.next()})
}

func askDiskGone(v *visit) templ.Component {
	return v.onDisk("Delete a disk", func(m machine, d disk) templ.Component { return diskGonePage(v, m, d) })
}

// diskGone deletes a disk that was taken off. Its name, such as unused0, says
// little, so the form also has the volume that was shown.
func diskGone(v *visit) templ.Component {
	m, d, no := v.theDisk()
	switch {
	case no != nil:
		return v.failed(no)
	case !d.Off:
		return v.goTo(m.page("disks", d.Key, "off"))
	case v.typed("volume") != d.Volume:
		return v.failed(&problem{status: http.StatusConflict, kind: asPage, sure: true, say: "Another disk is called " + d.Key + " now.", do: "Look at it again before you delete it.", link: m.link(m.Name)})
	case !v.named(m.Name):
		return v.page.show(v)
	}
	return v.change(m, map[string]any{"delete": d.Key}, saying{done: "The disk is deleted.", going: "The disk is being deleted.", later: "The disk is deleted" + m.next()})
}
