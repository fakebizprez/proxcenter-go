package engine

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// volume is a disk of the target that this run made.
type volume struct {
	id     string // "storage:name", "" until it may exist
	device string
	mapped bool // through rbd
	// An attached volume goes with its machine, and is not freed by itself.
	attached bool
	// A copied volume holds the whole disk of the source. It stays after a
	// failure, unless the operator asked to remove it.
	copied bool
}

type volumes []*volume

func (v *volumes) add(one *volume) *volume { *v = append(*v, one); return one }

func (v volumes) of(id string) *volume {
	if at := slices.IndexFunc(v, func(o *volume) bool { return o.id == id }); at >= 0 {
		return v[at]
	}
	return nil
}

func (v volumes) on(storage string) volumes {
	return slices.DeleteFunc(slices.Clone(v), func(o *volume) bool { return !strings.HasPrefix(o.id, storage+":") })
}

var (
	diskNumber = regexp.MustCompile(`vm-\d+-disk-(\d+)`)
	lastNumber = regexp.MustCompile(`^(.*-disk-)(\d+)$`)
	nameTaken  = regexp.MustCompile(`(?i)(?:already|file) exists`)
	deviceForm = regexp.MustCompile(`^/[A-Za-z0-9._:@+/-]+$`)
	kernelRBD  = regexp.MustCompile(`^/dev/rbd-pve/[^/]+/([^/]+)/([^/]+)$`)
	quotedName = regexp.MustCompile(`'([^']+)'`)
	madeName   = regexp.MustCompile(`successfully created '([^']+)'`)
)

// nextDisk is a name for a disk that neither the machine nor this run has.
func (v volumes) nextDisk(config object, vmid int) string {
	last := -1
	seen := func(text string) {
		if m := diskNumber.FindStringSubmatch(text); m != nil {
			n, _ := strconv.Atoi(m[1])
			last = max(last, n)
		}
	}
	for _, value := range config {
		if s, ok := value.(string); ok {
			seen(s)
		}
	}
	for _, one := range v {
		seen(one.id)
	}
	return fmt.Sprintf("vm-%d-disk-%d", vmid, last+1)
}

const (
	allocateTime = 10 * time.Minute
	freeTime     = 5 * time.Minute
	mostNames    = 3 // other names to try when one is taken
)

// allocate makes a raw volume and maps it. The volume counts as this run's once
// the storage said that it made it. A name proves nothing: on a storage that
// clusters share, a volume of that name can belong to a guest of another one.
func (n *node) allocate(storage, name string, bytes int64) (*volume, error) {
	n = n.as(nodessh.OpMigrateCommon)
	v := n.disks.add(&volume{})
	out := ""
	for try := 0; ; try++ {
		v.id = storage + ":" + name
		r := n.sh(fmt.Sprintf("pvesm alloc %s %d %s %d --format raw 2>&1", q(storage), n.vmid, q(name), (bytes+kib-1)/kib), allocateTime)
		if out = strings.TrimSpace(r.Output); r.Success && out != "" {
			break
		}
		why := printed(r, "no output from pvesm alloc")
		asked := v.id
		v.id = ""
		if !nameTaken.MatchString(why) {
			if out == "" {
				n.log(warn, "The node did not say whether it made volume %s: look for it on the storage, because it is not removed", asked)
			}
			return nil, errors.New("Failed to allocate volume: " + why)
		}
		m := lastNumber.FindStringSubmatch(name)
		if m == nil || try >= mostNames {
			return nil, errors.New("Failed to allocate volume: " + why)
		}
		number, _ := strconv.Atoi(m[2])
		name = m[1] + strconv.Itoa(number+1)
	}
	m := madeName.FindStringSubmatch(out)
	if m == nil {
		m = quotedName.FindStringSubmatch(out)
	}
	if m != nil {
		out = m[1]
	}
	device := out
	if !strings.HasPrefix(out, "/dev/") {
		v.id = out
		r := n.sh("pvesm path "+q(out)+" 2>/dev/null", 0)
		if device = strings.TrimSpace(r.Output); !r.Success || device == "" {
			again := n.sh("pvesm path "+q(out)+" 2>&1", 0)
			return nil, fmt.Errorf("Failed to resolve device path for %s: %s", out, printed(again, cmp.Or(r.Error, "no output from pvesm path")))
		}
	}
	if spec, rbd := strings.CutPrefix(device, "rbd:"); rbd {
		spec, cluster := rbdCluster(spec)
		if spec == "" {
			return nil, errors.New("Cannot parse RBD path: " + device)
		}
		r := n.sh("rbd map "+q(spec)+cluster+" 2>&1", 0)
		if device = strings.TrimSpace(r.Output); !r.Success || device == "" {
			return nil, fmt.Errorf("Failed to rbd map %s: %s", spec, printed(r, ""))
		}
		v.mapped = true
		if !n.quiet {
			n.log(info, "RBD mapped %s → %s", spec, device)
		}
	} else if m := kernelRBD.FindStringSubmatch(device); m != nil {
		spec := m[1] + "/" + m[2]
		if r := n.sh("rbd device map "+q(spec)+" 2>&1", 0); !r.Success {
			return nil, fmt.Errorf("Failed to rbd device map %s: %s", spec, printed(r, ""))
		}
		v.mapped = true
		if !n.quiet {
			n.log(info, "RBD (KRBD) mapped %s → %s", spec, device)
		}
	}
	if len(device) > 1024 || !deviceForm.MatchString(device) {
		return nil, fmt.Errorf(`Invalid device path for %s: "%s" (expected an absolute path to a device)`, v.id, device)
	}
	v.device = device
	if !n.quiet {
		n.log(info, "Allocated volume %s → %s", v.id, device)
	}
	return v, nil
}

// rbdCluster splits the path of a volume on RBD into its image and the options
// for rbd that name its cluster. Without them rbd takes the cluster of the node,
// which may have another image of that name.
func rbdCluster(path string) (image, options string) {
	parts := strings.Split(strings.ReplaceAll(path, `\:`, "\x00"), ":")
	set := map[string]string{}
	for _, p := range parts[1:] {
		name, value, _ := strings.Cut(strings.ReplaceAll(p, "\x00", ":"), "=")
		set[name] = strings.ReplaceAll(value, `\`, "")
	}
	switch conf := set["conf"]; {
	case set["mon_host"] != "": // and nothing from the settings of the node
		options = " -c " + q(cmp.Or(conf, "/dev/null")) + " -m " + q(strings.ReplaceAll(set["mon_host"], ";", ","))
	case conf != "" && conf != "/etc/pve/ceph.conf" && conf != "/etc/ceph/ceph.conf":
		options = " -c " + q(conf)
	default:
		return parts[0], ""
	}
	for _, name := range []string{"id", "keyring"} {
		if set[name] != "" {
			options += " --" + name + " " + q(set[name])
		}
	}
	return parts[0], options
}

func (n *node) unmap(v *volume) {
	if v.mapped && v.device != "" {
		n.sh(`rbd unmap "`+v.device+`" 2>/dev/null`, 0)
	}
}

// free removes a volume of this run, and says whether it is gone.
func (n *node) free(v *volume) {
	n.unmap(v)
	storage, _, ok := strings.Cut(v.id, ":")
	if !ok || storage == "" {
		return
	}
	has := fmt.Sprintf(`has() { l=$(pvesm list %s --vmid %d 2>/dev/null) || return 2; printf '%%s\n' "$l" | awk '{print $1}' | grep -qxF -- %s; }`, q(storage), n.vmid, q(v.id))
	r := n.sh(`pvesm free `+q(v.id)+` 2>&1; `+has+`; i=0; while has && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done; has; r=$?; if [ $r -eq 0 ]; then echo VOLUME_STILL_PRESENT; elif [ $r -eq 1 ]; then echo VOLUME_FREED; else echo VOLUME_UNVERIFIED; fi`, freeTime)
	lines := strings.Split(strings.TrimSpace(r.Output), "\n")
	verdict := strings.TrimSpace(lines[len(lines)-1])
	detail := strings.TrimSpace(cmp.Or(strings.TrimSpace(strings.Join(lines[:len(lines)-1], " ")), r.Error))
	switch {
	case r.Success && verdict == "VOLUME_FREED":
		n.log(warn, "Freed orphan volume %s", v.id)
	case r.Success && verdict == "VOLUME_UNVERIFIED":
		n.log(warn, "Freed orphan volume %s (not confirmed: the storage could not be listed)", v.id)
	case verdict == "VOLUME_STILL_PRESENT":
		if detail != "" {
			detail = " (" + detail + ")"
		}
		n.log(warn, "Could not free %s: still present after pvesm free%s", v.id, detail)
	default:
		n.log(warn, "Could not free %s: %s", v.id, cmp.Or(detail, strings.TrimSpace(r.Output)))
	}
}

const (
	adoptTime  = time.Minute
	importTime = 24 * time.Hour
)

var importedAs = []*regexp.Regexp{
	regexp.MustCompile(`Successfully imported disk as '(?:unused\d+:)?(.+?)'`),
	regexp.MustCompile(`(?i)unused\d+:\s*successfully imported disk '(.+?)'`),
}

// adopt makes an image on the node a disk of the machine at a slot: by a rename
// when it is on the storage already, or else by an import. have is its format,
// which an import can change. label names the disk for the user.
func (n *node) adopt(image, have string, at place, format, slot, options, label string) error {
	common := n.as(nodessh.OpMigrateCommon)
	config, _ := n.config()
	name := n.disks.nextDisk(config, n.vmid)
	id := fmt.Sprintf("%s:%d/%s.%s", at.storage, n.vmid, name, format)
	target := at.folder + "/" + name + "." + format
	adopted, why := false, ""
	if have == format {
		r := common.sh("mkdir -p "+q(at.folder)+` && [ "$(stat -c %d `+q(image)+`)" = "$(stat -c %d `+q(at.folder)+`)" ] && [ ! -e `+q(target)+" ] && mv -n "+q(image)+" "+q(target)+" && echo ADOPT_OK 2>&1", adoptTime)
		adopted = r.Success && strings.Contains(r.Output, "ADOPT_OK")
		why = fmt.Sprintf(`Cannot adopt %s as a volume of "%s" (%s); falling back to qm disk import`, image, at.storage, printed(r, "no output"))
	} else {
		why = fmt.Sprintf("%s is %s and the volume must be %s; a rename cannot convert, importing instead", image, have, format)
	}
	if adopted {
		n.disks.add(&volume{id: id})
		n.log(info, "Adopted %s as %s (rename, no disk copy)", target, id)
	} else {
		n.log(info, "%s", why)
		imported, err := common.importDisk(image, at.storage, format)
		if err != nil {
			return err
		}
		id = cmp.Or(imported, id)
		if imported == "" {
			n.log(info, "Falling back to the expected volume name %s", id)
		}
		n.disks.add(&volume{id: id, attached: true}) // as an unused disk of the machine
	}
	if err := n.configure(form{{slot, id + options}}); err != nil {
		if err := n.settled(slot, id, err); err != nil {
			n.log(warn, "Warning: Could not auto-attach %s: %s", slot, err)
			return nil
		}
	}
	n.disks.of(id).attached = true
	if adopted {
		n.log(success, "%s attached as %s (adopted in place, no copy)", label, slot)
	} else {
		n.log(success, "%s imported and attached as %s", label, slot)
	}
	return nil
}

// importDisk copies an image to a storage as an unused disk of the machine and
// removes the image. The volume is "" when Proxmox did not name it.
func (n *node) importDisk(image, storage, format string) (string, error) {
	r := n.sh(fmt.Sprintf("qm disk import %d %s %s --format %s 2>&1", n.vmid, q(image), q(storage), format), importTime)
	if !r.Success {
		return "", fmt.Errorf("Disk import failed for %s: %s", image, printed(r, "no output"))
	}
	n.sh("rm -f "+q(image), 0)
	for _, form := range importedAs {
		if m := form.FindStringSubmatch(r.Output); m != nil {
			return m[1], nil
		}
	}
	n.log(info, "Could not parse the import output, reading the VM config to find the imported disk")
	config, err := n.config()
	if err != nil {
		return "", err
	}
	var unused []string
	for name := range config {
		if strings.HasPrefix(name, "unused") {
			unused = append(unused, name)
		}
	}
	if unused == nil {
		return "", nil
	}
	slices.Sort(unused)
	return text(config[unused[len(unused)-1]]), nil
}
