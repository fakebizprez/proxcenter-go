// Package marked handles machines that the server makes for itself: the copies
// of replication, the clones of a rehearsal and the temporary machines of a
// restore drill. The notes of each start with a line that names what made it.
// A machine without that very line is never changed, stopped or deleted, even if
// it has the number the server used before.
package marked

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// What a machine is for.
const (
	Copy      = "copy"
	Rehearsal = "rehearsal"
	Drill     = "drill"
	Balancer  = "balancer"          // see docs/load-balancers.md
	Template  = "balancer-template" // the machine that balancers are cloned from
)

// Mark names the run that made a machine or a backup.
type Mark struct{ Kind, Plan, Run string }

// Line is the first line of the notes.
func (m Mark) Line() string { return "proxcenter-" + m.Kind + " plan=" + m.Plan + " run=" + m.Run }

// Tag shows people what the machine is. It proves nothing.
func (m Mark) Tag() string { return "proxcenter-" + m.Kind }

// On reports whether notes start with this mark.
func (m Mark) On(notes any) bool {
	text, _ := notes.(string)
	first, _, _ := strings.Cut(strings.TrimLeft(text, "\r\n"), "\n")
	return m.Plan != "" && m.Run != "" && strings.TrimSpace(first) == m.Line()
}

// Of reads the mark that notes start with, of a machine of which nothing else is known.
func Of(notes any) (Mark, bool) {
	text, _ := notes.(string)
	line, _, _ := strings.Cut(strings.TrimLeft(text, "\r\n"), "\n")
	kind, rest, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "proxcenter-"), " plan=")
	plan, run, _ := strings.Cut(rest, " run=")
	m := Mark{kind, plan, run}
	return m, m.On(notes)
}

const longestNotes = 8000 // Proxmox takes 8192 characters

// Notes puts the mark and a sentence for people before the notes of a guest.
func (m Mark) Notes(sentence, old string) string {
	out := m.Line() + "\n\n" + sentence
	if old = strings.TrimSpace(old); old == "" {
		return out
	}
	if utf8.RuneCountInString(out)+utf8.RuneCountInString(old) > longestNotes {
		return out + "\n\nThe notes of the guest are too long to stand here too."
	}
	return out + "\n\n" + old
}

// Origin is what a copy has to have again once it takes over, because the mark
// hides it until then.
type Origin struct {
	Notes     string `json:"notes"`
	Tags      string `json:"tags"`
	Boots     bool   `json:"boots"` // starts with its node
	Protected bool   `json:"protected"`
}

// OriginOf reads it from the configuration of a guest.
func OriginOf(config map[string]any) Origin {
	return Origin{Notes: strings.TrimRight(loose.Text(config["description"]), "\n"), Tags: loose.Text(config["tags"]), Boots: isOn(config["onboot"]), Protected: isOn(config["protection"])}
}

// Identity tells a guest from a new one that got its number. A backup, a restore
// and a move keep it. It is the UUID of a machine. A container has none, so the
// hardware addresses of its network cards stand for it. It is "" when a guest has
// nothing of that. Its name says nothing, because a new one may get it too.
func Identity(config map[string]any) string {
	for part := range strings.SplitSeq(loose.Text(config["smbios1"]), ",") {
		if id, ok := strings.CutPrefix(part, "uuid="); ok {
			return strings.ToLower(id)
		}
	}
	var cards []string
	for _, key := range Cards(config) {
		if address := options(loose.Text(config[key]))["hwaddr"]; address != "" {
			cards = append(cards, strings.ToLower(address))
		}
	}
	return strings.Join(cards, ",")
}

// Same reports whether a guest is still the one it was. A container is while it
// keeps one of its cards. What has no identity is never the same.
func Same(before, now string) bool {
	if before == "" {
		return false
	}
	old := strings.Split(before, ",")
	return slices.ContainsFunc(strings.Split(now, ","), func(id string) bool { return slices.Contains(old, id) })
}

func isOn(v any) bool { return v == true || v == 1.0 || v == "1" }

// TagsWith adds the tag of a mark to those of a guest.
func (m Mark) TagsWith(tags string) string {
	all := strings.FieldsFunc(tags, func(r rune) bool { return r == ';' || r == ',' || r == ' ' })
	if !slices.Contains(all, m.Tag()) {
		all = append([]string{m.Tag()}, all...)
	}
	return strings.Join(all, ";")
}

func isDrive(key string) bool {
	for _, bus := range []string{"scsi", "sata", "virtio", "ide"} {
		if n, ok := strings.CutPrefix(key, bus); ok && n != "" && strings.Trim(n, "0123456789") == "" {
			return true
		}
	}
	return false
}

func numbered(key, name string) bool {
	n, ok := strings.CutPrefix(key, name)
	return ok && n != "" && strings.Trim(n, "0123456789") == ""
}

// options reads a value such as "local:vm-1-disk-0,size=4G". The first part has
// the key "" unless it has a name.
func options(line string) map[string]string {
	out := map[string]string{}
	for i, part := range strings.Split(line, ",") {
		key, value, named := strings.Cut(part, "=")
		if !named && i == 0 {
			key, value = "", part
		}
		out[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return out
}

func isDisc(line string) bool { return options(line)["media"] == "cdrom" }

// Missing says what of a guest a backup does not carry, or what may keep a copy
// from starting elsewhere.
func Missing(kind string, config map[string]any) []string {
	out := []string{}
	for _, key := range keys(config) {
		line := loose.Text(config[key])
		o := options(line)
		switch {
		case kind == "qemu" && isDrive(key) && !isDisc(line) && o["backup"] == "0":
			out = append(out, "The disk "+key+" is not in it, because backups leave it out.")
		case kind == "qemu" && numbered(key, "hostpci"), kind == "qemu" && numbered(key, "usb") && !strings.HasPrefix(line, "spice"):
			out = append(out, "It uses a device of its node ("+key+"), and may not start without it.")
		case kind == "qemu" && numbered(key, "virtiofs"):
			out = append(out, "It uses a folder of its node ("+key+"), which is not in it.")
		case kind == "lxc" && numbered(key, "mp") && strings.HasPrefix(line, "/"):
			out = append(out, "The folder "+o[""]+" of the node is not in it.")
		case kind == "lxc" && numbered(key, "mp") && o["backup"] != "1":
			out = append(out, "The disk at "+o["mp"]+" is not in it, because backups leave it out.")
		}
	}
	return out
}

// Ties lists the settings by which a machine reaches its node: devices, folders
// and scripts. A second machine with them would take the devices from the first
// one or write into the same folders.
func Ties(kind string, config map[string]any) (out []string) {
	for _, key := range keys(config) {
		line := loose.Text(config[key])
		if key == "hookscript" ||
			kind == "qemu" && (numbered(key, "hostpci") || numbered(key, "virtiofs") || numbered(key, "usb") && !strings.HasPrefix(line, "spice") || (numbered(key, "serial") || numbered(key, "parallel")) && strings.HasPrefix(line, "/")) ||
			kind == "lxc" && (numbered(key, "dev") || numbered(key, "mp") && strings.HasPrefix(line, "/")) {
			out = append(out, key)
		}
	}
	return out
}

// Raw returns a setting that goes past Proxmox and may give a machine a folder, a
// device or a network of its node: options for QEMU, or a mount or network of LXC
// itself. Proxmox lets nobody change these from outside.
func Raw(config map[string]any) string {
	if args := strings.TrimSpace(loose.Text(config["args"])); args != "" {
		return "args: " + args
	}
	rows, _ := config["lxc"].([]any)
	for _, row := range rows {
		pair, _ := row.([]any)
		if len(pair) != 2 {
			continue
		}
		key, value := loose.Text(pair[0]), strings.TrimSpace(loose.Text(pair[1]))
		if from, _, _ := strings.Cut(value, " "); strings.HasPrefix(key, "lxc.net.") || key == "lxc.mount.entry" && strings.HasPrefix(from, "/") && !strings.HasPrefix(from, "/dev/") {
			return key + ": " + value
		}
	}
	return ""
}

func keys(config map[string]any) (out []string) {
	for key := range config {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}
