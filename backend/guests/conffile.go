package guests

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// This file reads and rewrites the configuration file of a guest for a move to
// another cluster. It works on the text, because the API leaves out snapshots
// and pending changes. A line that needs no change stays as it is, so the guest
// keeps its identity.

// confLine is a line of a configuration. A line that is no option has no key.
type confLine struct {
	section    string // "" for the main one, else "PENDING", "special:x" or a snapshot
	key, value string
	text       string
}

// current reports whether the line says how the guest is now. A snapshot tells
// of the past, and only its volumes matter.
func (l confLine) current() bool {
	return l.section == "" || l.section == "PENDING" || strings.HasPrefix(l.section, "special:")
}

var (
	confSection = regexp.MustCompile(`^\[([^\]]+)\]\s*$`)
	confOption  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.-]*):\s?([^\r]*)$`)
)

func confLines(text string) (out []confLine) {
	section := ""
	for _, line := range strings.Split(text, "\n") {
		l := confLine{text: line}
		if m := confSection.FindStringSubmatch(line); m != nil {
			section = m[1]
		} else if m := confOption.FindStringSubmatch(line); m != nil {
			l.key, l.value = m[1], m[2]
		}
		l.section = section
		out = append(out, l)
	}
	return out
}

// optionLines makes lines of what the API returns.
func optionLines(config object) (out []confLine) {
	for _, key := range sortedKeys(config) {
		out = append(out, confLine{key: key, value: loose.Text(config[key])})
	}
	return out
}

// inspected is what the configuration of a guest says about a move to another
// cluster.
type inspected struct {
	storages []string            // with disks of the guest
	volumes  map[string][]string // the disks on each storage
	images   []string            // CD-ROM images
	tied     []string            // options that need this node, or a lock
}

var (
	machineDisk   = regexp.MustCompile(`^(?:(?:ide|sata|scsi|virtio|unused)[0-9]+|efidisk0|tpmstate0|vmstate)$`)
	containerDisk = regexp.MustCompile(`^(?:rootfs|(?:mp|unused)[0-9]+)$`)
	hostDevice    = regexp.MustCompile(`^hostpci[0-9]+$`)
	usbDevice     = regexp.MustCompile(`^usb[0-9]+$`)
	portDevice    = regexp.MustCompile(`^(?:serial|parallel)[0-9]+$`)
	passedDevice  = regexp.MustCompile(`^dev[0-9]+$`)
	storedVolume  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.-]*):(.+)$`)
	isCDROM       = regexp.MustCompile(`(?:^|,)media=cdrom(?:,|$)`)
	netCard       = regexp.MustCompile(`^net[0-9]+$`)
	cardBridge    = regexp.MustCompile(`(?:^|,)bridge=[^,]*`)
)

func inspect(config object, kind string) inspected { return inspectLines(optionLines(config), kind) }

func inspectLines(lines []confLine, kind string) (out inspected) {
	for _, l := range lines {
		if !isDisk(kind, l.key) {
			if l.current() && needsNode(kind, l) {
				out.tied = append(out.tied, l.key)
			}
			continue
		}
		d := diskOf(l.value)
		switch {
		case d.onHost && l.current():
			out.tied = append(out.tied, l.key)
		case d.storage == "":
		case !d.image:
			if out.volumes == nil {
				out.volumes = map[string][]string{}
			}
			addNew(&out.storages, d.storage)
			names := out.volumes[d.storage]
			addNew(&names, d.volume)
			out.volumes[d.storage] = names
		case l.current():
			out.images = append(out.images, d.volume)
		}
	}
	return out
}

func isDisk(kind, key string) bool {
	if kind == "lxc" {
		return containerDisk.MatchString(key)
	}
	return machineDisk.MatchString(key)
}

func needsNode(kind string, l confLine) bool {
	switch {
	case l.key == "lock":
		return l.section == ""
	case kind == "lxc":
		return passedDevice.MatchString(l.key) || l.key == "lxc.mount.entry"
	}
	return hostDevice.MatchString(l.key) || usbDevice.MatchString(l.key) && !strings.HasPrefix(l.value, "spice") ||
		portDevice.MatchString(l.key) && strings.HasPrefix(l.value, "/dev/")
}

// confDisk is where a disk option points.
type confDisk struct {
	onHost  bool   // a drive, a disk or a folder of the host
	storage string // "" when it is on none
	volume  string // with its storage
	image   bool   // a CD-ROM image
}

// volumeAt finds the volume in a disk option. It comes first, or later as
// "file=" or "volume=".
func volumeAt(parts []string) (at int, prefix, volume string) {
	if !strings.Contains(parts[0], "=") {
		return 0, "", parts[0]
	}
	for i, p := range parts {
		for _, prefix := range []string{"file=", "volume="} {
			if volume, ok := strings.CutPrefix(p, prefix); ok {
				return i, prefix, volume
			}
		}
	}
	return -1, "", ""
}

func diskOf(value string) confDisk {
	_, _, volume := volumeAt(strings.Split(value, ","))
	if volume == "cdrom" || strings.HasPrefix(volume, "/") {
		return confDisk{onHost: true}
	}
	m := storedVolume.FindStringSubmatch(volume)
	if m == nil {
		return confDisk{}
	}
	return confDisk{storage: m[1], volume: volume, image: isCDROM.MatchString(value) && strings.HasPrefix(m[2], "iso/")}
}

// remap returns the configuration as the target must have it: disks on the
// storages of the target, and every network card on one bridge. An image on a
// storage the target does not have is taken out. A disk on such a storage is an
// error, because the guest would start without its data.
func remap(text, kind string, storages map[string]string, bridge string) (conf string, taken []string, err error) {
	taken = []string{}
	var out []string
	for _, l := range confLines(text) {
		line := l.text
		if netCard.MatchString(l.key) {
			value := l.value
			if at := cardBridge.FindStringIndex(value); at != nil {
				comma := ""
				if value[at[0]] == ',' {
					comma = ","
				}
				value = value[:at[0]] + comma + "bridge=" + bridge + value[at[1]:]
			}
			line = l.key + ": " + value
		} else if d := diskOf(l.value); isDisk(kind, l.key) && d.storage != "" {
			target := storages[d.storage]
			switch {
			case target != "":
				parts := strings.Split(l.value, ",")
				at, prefix, volume := volumeAt(parts)
				parts[at] = prefix + target + volume[len(d.storage):]
				line = l.key + ": " + strings.Join(parts, ",")
			case d.image:
				if l.current() {
					taken = append(taken, d.volume)
				}
				line = l.key + ": none,media=cdrom"
			default:
				where := l.key
				if l.section != "" {
					where = l.section + "/" + l.key
				}
				return "", nil, fmt.Errorf("No target storage for %q (%s)", d.storage, where) //nolint:staticcheck // shown to the user as it is
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n"), slices.Clip(taken), nil
}
