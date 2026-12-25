package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
)

// The guest of a machine that was copied while it ran is converted where its
// disks are. virt-v2v-in-place works on overlays, which are written back to the
// volumes when it succeeded. A guest that cannot be converted is started on
// hardware that it knows, so a failure does not end the migration.

// warmGuest is what a conversion must know of a machine.
type warmGuest struct {
	name    string
	efi     bool
	windows bool
	system  string // the name of the system at the source
	memory  int    // MiB
	cards   []warmCard
	static  []hypervisors.StaticIP
}

// warmCard is a network card with the names it may have in the guest.
type warmCard struct {
	mac   string
	names []string
}

type note struct {
	level level
	text  string
}

// outcome is how a conversion ended.
type outcome struct {
	ok      bool
	system  string
	seconds int
	why     string
	written bool // the volumes may be changed
	notes   []note
}

var (
	macInNet = regexp.MustCompile(`(?i)(?:^|,)(?:macaddr|[a-z0-9]+)=((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?:,|$)`)
	linkName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,15}$`)
)

// cardsOf finds the cards with an address of the source. names gives those of
// the card i.
func cardsOf(nets []string, names func(i int) []string) (out []warmCard) {
	for i, value := range nets {
		if mac := strings.ToLower(first(macInNet, value)); mac != "" {
			out = append(out, warmCard{mac, slices.DeleteFunc(names(i), func(n string) bool { return !linkName.MatchString(n) })})
		}
	}
	return out
}

func conversionFolder(base, id string) string { return base + "/proxcenter-convert-" + id }

func nbdMark(i int) string { return fmt.Sprintf("@NBD%d@", i) }

// domain describes the machine for virt-v2v. Its disks are the overlays in a
// folder, or devices whose names are filled in later.
func (g warmGuest) domain(folder string, disks int, devices bool) string {
	system := "<os>"
	if g.efi {
		system = `<os firmware="efi">`
	}
	escape := func(s string) string { return strings.ReplaceAll(html.EscapeString(s), "&#34;", "&quot;") }
	list := ""
	for i := range disks {
		if devices {
			list += `<disk type="block" device="disk"><driver name="qemu" type="raw"/><source dev="` + nbdMark(i) + `"/>`
		} else {
			list += `<disk type="file" device="disk"><driver name="qemu" type="qcow2"/><source file="` + escape(fmt.Sprintf("%s/disk%d.qcow2", folder, i)) + `"/>`
		}
		list += fmt.Sprintf(`<target dev="sd%s" bus="scsi"/></disk>`, diskLetters(i))
	}
	name := g.name
	if name == "" {
		name = "guest"
	}
	return strings.Join([]string{
		`<domain type="kvm">`, "<name>" + strings.ReplaceAll(escape(name), "&#39;", "'") + "</name>", fmt.Sprintf(`<memory unit="MiB">%d</memory>`, max(256, g.memory)),
		system + `<type arch="x86_64" machine="q35">hvm</type></os>`, "<devices>" + list + "</devices>", "</domain>",
	}, "\n")
}

// chainScript defines nbd_chain_up and nbd_chain_down. The chain gives an
// overlay to virt-v2v as a device that leaves trims out, which would make the
// overlay as large as the free space of the guest.
const chainScript = holdersScript + `
nbd_chain_up() {
  qemu-nbd --fork --persistent --discard=ignore -f qcow2 -k "$D/q$1.sock" --pid-file="$D/q$1.pid" "$D/disk$1.qcow2" >> "$D/nbd.log" 2>&1 || return 1
  nbdkit -P "$D/k$1.pid" -U "$D/k$1.sock" --filter=nozero nbd socket="$D/q$1.sock" zeromode=none >> "$D/nbd.log" 2>&1 || return 1
  modprobe nbd max_part=0 2>/dev/null
  for j in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    [ -s /sys/block/nbd$j/pid ] && continue
    if nbd-client -unix "$D/k$1.sock" /dev/nbd$j >> "$D/nbd.log" 2>&1; then echo /dev/nbd$j > "$D/nbd$1.dev"; return 0; fi
  done
  return 1
}
nbd_chain_down() {
  for f in "$D"/nbd*.dev; do
    [ -s "$f" ] || continue
    n=$(cat "$f")
    nbd_release_holders "$n"
    nbd-client -d "$n" >/dev/null 2>&1
    rm -f "$f"
  done
  for p in "$D"/k*.pid "$D"/q*.pid; do
    [ -s "$p" ] || continue
    pid=$(cat "$p"); kill "$pid" 2>/dev/null
    t=0; while kill -0 "$pid" 2>/dev/null && [ $t -lt 100 ]; do sleep 0.1; t=$((t + 1)); done
    rm -f "$p"
  done
}`

const noOverlay = 90 // exit code

func foldersOf(paths []string) (out []string) {
	for _, p := range paths {
		if folder := p[:max(strings.LastIndex(p, "/"), 0)]; !slices.Contains(out, folder) {
			out = append(out, folder)
		}
	}
	for i := range out {
		if out[i] == "" {
			out[i] = "/"
		}
	}
	return out
}

// overlayScript makes an overlay for each device.
func overlayScript(devices, overlays []string) string {
	var lines []string
	for _, folder := range foldersOf(overlays) {
		lines = append(lines, "mkdir -p "+q(folder)+" || exit 90")
	}
	for i, device := range devices {
		lines = append(lines, fmt.Sprintf("rm -f %[1]s; qemu-img create -q -f qcow2 -b %[2]s -F raw %[1]s || exit 90", q(overlays[i]), q(device)))
	}
	return strings.Join(lines, "\n")
}

const (
	pinScript = "/root/.proxcenter-netpin.sh"
	pinReport = "/root/.proxcenter-netpin.txt"
)

// conversionScript makes the overlays and converts the guest. overlays are where
// they go besides the folder, or nil. It writes its exit code to a file.
func (g warmGuest) conversionScript(folder string, devices, overlays []string, chain bool) string {
	encoded := func(text string) string { return q(base64.StdEncoding.EncodeToString([]byte(text))) }
	lines := []string{"D=" + q(folder), `rm -rf "$D"; mkdir -p "$D" || exit 1`, "export " + marked(folder), "echo " + encoded(g.domain(folder, len(devices), chain)) + ` | base64 -d > "$D/guest.xml"`}
	add := func(line ...string) { lines = append(lines, line...) }
	if overlays != nil {
		for _, at := range foldersOf(overlays) {
			add("mkdir -p " + q(at) + ` || { echo 90 > "$D/exit"; exit 0; }`)
		}
	}
	var links, drives, quoted, inFolder, ups []string
	for i, device := range devices {
		at := fmt.Sprintf(`"$D/disk%d.qcow2"`, i)
		if overlays != nil {
			links = append(links, fmt.Sprintf(`ln -sfn %s "$D/disk%d.qcow2"`, q(overlays[i]), i))
			at = q(overlays[i])
		}
		add(fmt.Sprintf(`qemu-img create -q -f qcow2 -b %s -F raw %s > "$D/overlay.log" 2>&1 || { echo 90 > "$D/exit"; exit 0; }`, q(device), at))
		drives, quoted = append(drives, fmt.Sprintf("-a $D/disk%d.qcow2", i)), append(quoted, fmt.Sprintf(`-a "$D/disk%d.qcow2"`, i))
		inFolder, ups = append(inFolder, fmt.Sprintf("%s/disk%d.qcow2", folder, i)), append(ups, fmt.Sprintf("nbd_chain_up %d", i))
	}
	add(links...)
	if overlays != nil && g.windows {
		// The copy of a machine that runs has a file system that is in use.
		add(`G="LIBGUESTFS_BACKEND=direct guestfish --format=qcow2 ` + strings.Join(drives, " ") + `"; for p in $(env $G run : list-filesystems 2> "$D/ntfsfix.log" | awk -F": " '$2=="ntfs"{print $1}'); do env $G run : ntfsfix "$p" clearbadsectors:false >> "$D/ntfsfix.log" 2>&1; echo "$p rc=$?" >> "$D/ntfsfix.log"; done`)
	}
	if !g.windows && len(g.cards) > 0 {
		add("echo "+encoded(pinNames(g.cards))+` | base64 -d > "$D/netpin.sh"`,
			"LIBGUESTFS_BACKEND=direct guestfish --format=qcow2 "+strings.Join(quoted, " ")+` -i upload "$D/netpin.sh" `+pinScript+` : sh "/bin/sh `+pinScript+`" : download `+pinReport+` "$D/netpin.txt" : rm-f `+pinScript+` : rm-f `+pinReport+` < /dev/null > "$D/netpin.log" 2>&1`)
	}
	if chain {
		add("echo "+encoded(g.domain(folder, len(devices), false))+` | base64 -d > "$D/guest-file.xml"`, chainScript, "if "+strings.Join(ups, " && ")+"; then")
		for i := range devices {
			add(fmt.Sprintf(`  sed -i "s|%s|$(cat "$D/nbd%d.dev")|" "$D/guest.xml"`, nbdMark(i), i))
		}
		add("else", `  nbd_chain_down; mv "$D/guest-file.xml" "$D/guest.xml"; echo fallback > "$D/nbd-fallback"`, "fi")
	}
	options := ""
	for _, ip := range g.kept() {
		options += " " + q("--mac") + " " + q(ip.MAC+":ip:"+strings.Join(append([]string{ip.Address, ip.Gateway, strconv.Itoa(ip.Prefix)}, ip.DNS...), ","))
	}
	add(`LIBGUESTFS_BACKEND=direct stdbuf -oL virt-v2v-in-place -i libvirtxml "$D/guest.xml" --block-driver virtio-scsi`+options+` --machine-readable < /dev/null > "$D/v2v.log" 2>&1`, "RC=$?")
	if chain {
		add("nbd_chain_down")
	}
	add(`if [ "$RC" != 0 ] && grep -qiE `+q(inspectionFailed)+` "$D/v2v.log"; then`, inspectScript(inFolder, "qcow2")+` > "$D/inspect-probe.txt" 2>&1`, "fi")
	if g.windows && len(devices) > 1 {
		add(`if [ "$RC" = 0 ]; then`, onlineScript(`"$D/disk0.qcow2"`, "qcow2", len(devices), `"$D/online-disks.ps1"`, `"$D/online-disks.log"`), `  echo $? > "$D/online-disks.exit"`, "fi")
	}
	add(`echo $RC > "$D/exit"`)
	return strings.Join(lines, "\n")
}

// commitScript writes the overlays back.
func commitScript(folder string, disks int) string {
	lines := []string{"D=" + q(folder), `: > "$D/commit.log"`}
	for i := range disks {
		lines = append(lines, fmt.Sprintf(`qemu-img commit -q "$D/disk%[1]d.qcow2" >> "$D/commit.log" 2>&1 || { echo 'failed %[1]d' > "$D/commit-exit"; exit 0; }`, i))
	}
	return strings.Join(append(lines, `echo ok > "$D/commit-exit"`), "\n")
}

// kept are the static addresses of cards that the new machine has too.
func (g warmGuest) kept() []hypervisors.StaticIP {
	if !g.windows {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(g.static), func(ip hypervisors.StaticIP) bool {
		return !slices.ContainsFunc(g.cards, func(c warmCard) bool { return c.mac == ip.MAC })
	})
}

type v2vMessage struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func clip(text string) string {
	if text = strings.Join(strings.Fields(text), " "); len(text) > 300 {
		return text[:297] + "..."
	}
	return text
}

var (
	convertingOS = regexp.MustCompile(`^Converting (.+?) to run on KVM`)
	osinfoName   = regexp.MustCompile(` \([\w.-]+\)$`)
	anyLetter    = regexp.MustCompile(`(?i)[a-z]`)
	dirtyWindows = regexp.MustCompile(`(?i)mounted read-only|not cleanly unmounted|Windows Hibernation|Fast Restart`)
	anyError     = regexp.MustCompile(`(?i)error`)
	noDrivers    = regexp.MustCompile(`(?i)no virtio drivers available`)
	hasDrivers   = regexp.MustCompile(`(?i)This guest has virtio drivers installed`)
	lacksDrivers = regexp.MustCompile(`(?i)does not have virtio drivers installed`)
	diskFull     = regexp.MustCompile(`(?i)no space left on device`)
)

// judge reads the log of virt-v2v. probe is what the node said before it.
func judge(log string, code int, probe string) (o outcome, warnings []string) {
	var messages []v2vMessage
	var plain, all []string
	for _, line := range linesOf(log) {
		var m struct {
			Type    any     `json:"type"`
			Message *string `json:"message"`
		}
		if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &m) == nil && m.Message != nil {
			kind, _ := m.Type.(string)
			messages, all = append(messages, v2vMessage{kind, *m.Message}), append(all, *m.Message)
			continue
		}
		plain = append(plain, line)
	}
	lacking := ""
	for _, m := range messages {
		if system := first(convertingOS, m.Message); o.system == "" && system != "" {
			o.system = system
			if short := osinfoName.ReplaceAllString(system, ""); anyLetter.MatchString(short) {
				o.system = short
			}
		}
		if m.Type == "warning" {
			warnings = append(warnings, clip(m.Message))
		}
		if lacking == "" && noDrivers.MatchString(m.Message) {
			lacking = m.Message
		}
	}
	said := strings.Join(all, "\n")
	switch {
	case code == noOverlay:
		o.why = "the conversion overlay could not be created on the node"
	case code != 0 && dirtyWindows.MatchString(said+"\n"+strings.Join(plain, "\n")):
		o.why = "the Windows filesystem was not shut down cleanly (powered off hard because the guest tools were not running, or hibernation / Fast Startup), and virt-v2v does not write to it. Install the guest tools on the source (VMware Tools, XCP-ng Windows PV tools) so the cutover shuts Windows down cleanly"
	case code != 0:
		o.why = fmt.Sprintf("virt-v2v-in-place exited with code %d", code)
		if len(plain) > 0 {
			o.why = plain[len(plain)-1]
		}
		for _, line := range slices.Backward(plain) {
			if anyError.MatchString(line) {
				o.why = line
				break
			}
		}
		for _, m := range slices.Backward(messages) {
			if m.Type == "error" {
				o.why = m.Message
				break
			}
		}
		o.why = clip(strings.TrimSpace(strings.TrimPrefix(o.why, "virt-v2v-in-place: error:")))
	case hasDrivers.MatchString(said):
		o.ok = true
	case lacking != "" || lacksDrivers.MatchString(said):
		if o.why = migrations.Unconvertible(probe, lacking); o.why == "" && lacking != "" {
			o.why = clip(lacking)
		} else if o.why == "" {
			o.why = "virt-v2v could not install the VirtIO drivers in this guest"
		}
	default:
		o.why = "virt-v2v-in-place did not report VirtIO drivers in the guest"
	}
	return o, warnings
}

const (
	inPlaceTime  = 30 * time.Minute
	inPlaceEvery = 3 * time.Second
	commitEvery  = time.Second
	commitNote   = 5 * time.Minute
	commitLooks  = 5
)

var commitFailed = regexp.MustCompile(`^failed (\d+)$`)

// convert converts a guest on devices of the node. With overlays it leaves the
// result there and never writes to the devices: that is a test. stop says when
// the run must end. An error is that of stop, or says that nobody knows whether
// the node still writes to the devices.
func (n *node) convert(g warmGuest, devices, overlays []string, stop func() error) (o outcome, err error) {
	test, say, id := overlays != nil, "Guest conversion: ", n.id
	if test {
		say, id = "guest conversion: ", n.id+"-test"
	}
	probe := n.sh(migrations.ConversionProbe, 0).Output
	folder, pid, chain := conversionFolder("/var/tmp", id), "", false
	defer func() {
		if pid != "" {
			n.sh("pkill -TERM -P "+pid+"; kill "+pid, 0)
			n.sh(sweepHelpers(folder), 0)
		}
		if chain {
			n.sh("D="+q(folder)+"\n"+chainScript+"\nnbd_chain_down", 0)
		}
		n.sh(sweepHelpers(folder)+"; rm -rf "+q(folder), 0)
	}()
	if missing := migrations.Lacks(probe, g.windows); missing != nil {
		return outcome{why: "missing on the node: " + strings.Join(missing, ", ")}, nil
	}
	if len(devices) == 0 || slices.Contains(devices, "") {
		return outcome{why: "a target volume has no block device on the node"}, nil
	}
	if g.windows {
		if why := migrations.Unconvertible(probe, g.system); why != "" {
			return outcome{why: why}, nil
		}
	}
	space := migrations.WorkspaceIn(probe, test)
	if space.Short != "" {
		return outcome{why: space.Short}, nil
	}
	if space.Folder != "" {
		folder = conversionFolder(space.Folder, id)
	}
	chain = slices.Contains(strings.Fields(probe), "nbd-chain")

	launch := func(script string) error {
		r := n.sh("nohup bash -c "+q(script)+" > /dev/null 2>&1 & echo $!", 0)
		out := strings.TrimSpace(r.Output)
		if !r.Success || !pidForm.MatchString(out) {
			return errors.New(strings.TrimSpace(printed(r, "no process id")))
		}
		pid = out
		return nil
	}
	ended := func(file string) (string, bool) {
		out := n.read("cat " + q(folder+"/"+file) + " 2>/dev/null || echo RUNNING")
		return out, out != "" && out != "RUNNING"
	}
	if err := launch(g.conversionScript(folder, devices, overlays, chain)); err != nil {
		return outcome{why: "virt-v2v-in-place could not be started: " + err.Error()}, nil
	}
	if test {
		n.log(info, "%svirt-v2v-in-place running on the %d test overlay(s); the replicated volumes are only read", say, len(devices))
	} else {
		n.log(info, "%svirt-v2v-in-place running on %d disk(s) through overlays; the target volumes are only written if it succeeds", say, len(devices))
	}
	start, code := time.Now(), -1
	for code < 0 {
		if err := stop(); err != nil {
			return o, err
		}
		if time.Since(start) > inPlaceTime {
			return outcome{why: fmt.Sprintf("virt-v2v-in-place did not finish within %.0f min", inPlaceTime.Minutes())}, nil
		}
		_ = n.sleep(inPlaceEvery)
		if out, over := ended("exit"); over && digits.MatchString(out) {
			if code, err = strconv.Atoi(out); err != nil {
				code = 1
			}
		}
	}
	pid = ""
	took := int(round(time.Since(start).Seconds()))
	if chain {
		if _, fell := ended("nbd-fallback"); fell {
			n.log(warn, "%sthe overlays could not be attached through NBD, so virt-v2v trims the free space into them and writing them back may take as long as rewriting that free space", say)
		}
	}
	log := n.sh("cat "+q(folder+"/v2v.log")+" 2>/dev/null || true", 0).Output
	o, warnings := judge(log, code, probe)
	o.seconds = took
	for _, w := range warnings {
		if w != o.why {
			n.log(warn, "%svirt-v2v warning: %s", say, w)
		}
	}
	if !o.ok {
		if nothingFound.MatchString(log) {
			if report := n.sh("cat "+q(folder+"/inspect-probe.txt")+" 2>/dev/null || true", 0).Output; strings.TrimSpace(report) != "" {
				n.log(warn, "%s", describeInspection(report, say+"the inspection"))
			}
		}
		if diskFull.MatchString(o.why+"\n"+log) || code == noOverlay {
			if full := migrations.FullFolder(n.sh(migrations.SpaceProbe, 0).Output); full != "" {
				o.why = full + ". Free up space there"
			}
		}
		return o, nil
	}
	if test {
		return o, nil
	}
	if err := stop(); err != nil {
		return o, err
	}
	if err := launch(commitScript(folder, len(devices))); err != nil {
		// The node may do it although the answer was lost.
		state := ""
		for range commitLooks {
			if n.wait(inPlaceEvery) != nil {
				return o, n.ctx.Err()
			}
			if state = n.read("[ -e " + q(folder+"/commit.log") + " ] && echo BEGUN || echo NOT"); state == "BEGUN" {
				break
			}
		}
		switch state {
		case "BEGUN":
		case "NOT":
			return outcome{why: "the converted disks could not be written back: " + err.Error()}, nil
		default:
			return outcome{}, fmt.Errorf("nobody knows whether the converted disks are being written back, so the guest is not started: %w", err)
		}
	}
	// Half a disk is worth nothing, so a cancellation waits for the end of this.
	begun := time.Now()
	noted := begun
	said, over := ended("commit-exit")
	for !over {
		if n.wait(commitEvery) != nil {
			return o, n.ctx.Err()
		}
		if said, over = ended("commit-exit"); !over && time.Since(noted) >= commitNote {
			noted = time.Now()
			n.log(info, "%sstill writing the converted disks back (%.0f min); the guest starts once it is done", say, time.Since(begun).Minutes())
		}
	}
	pid = ""
	if said != "ok" {
		disk, _ := strconv.Atoi(first(commitFailed, said))
		why := clip(n.read("tail -n 3 " + q(folder+"/commit.log") + " 2>/dev/null || true"))
		if why == "" {
			why = "qemu-img commit failed"
		}
		o = outcome{written: true, why: fmt.Sprintf("the converted disk %d could not be written back (%s)", disk+1, why)}
		if disk > 0 {
			o.why += fmt.Sprintf("; disks 1 to %d were already converted", disk)
		}
		return o, nil
	}
	o.notes = n.networkNotes(g, folder)
	if g.windows && len(devices) > 1 {
		o.notes = append(o.notes, n.diskNote(folder, len(devices)-1))
	}
	return o, nil
}

// failure words a conversion that did not work.
func (o outcome) failure() (level, string) {
	why := strings.TrimRight(o.why, ".")
	const otherwise = "(SATA disks and e1000 NICs for Windows, a SATA boot disk for UEFI guests)"
	if o.written {
		return bad, "Guest conversion failed while writing the converted disks back: " + why + ". A disk may be partly converted: the guest is started on the hardware it boots on without new drivers " + otherwise + ", check that it boots"
	}
	return warn, "Guest conversion not applied: " + why + ". The copied disks are unchanged and the guest keeps the hardware it boots on without new drivers " + otherwise
}

// networkNotes tell what became of the network settings of the guest.
func (n *node) networkNotes(g warmGuest, folder string) []note {
	if !g.windows && len(g.cards) > 0 {
		out := n.sh("cat "+q(folder+"/netpin.txt")+" 2>/dev/null || { echo FAILED; tail -n 3 "+q(folder+"/netpin.log")+" 2>/dev/null; }", 0).Output
		if why, failed := strings.CutPrefix(out, "FAILED"); failed {
			if why = clip(why); why == "" {
				why = "no report"
			}
			return []note{{warn, "Guest network: the interface names could not be pinned (" + why + "); check the network settings after the first boot"}}
		}
		return pinNotes(out)
	}
	var out []note
	for _, ip := range g.kept() {
		what := fmt.Sprintf("%s/%d", ip.Address, ip.Prefix)
		if ip.Gateway != "" {
			what += ", gateway " + ip.Gateway
		}
		if len(ip.DNS) > 0 {
			what += ", DNS " + strings.Join(ip.DNS, " ")
		}
		out = append(out, note{success, "Guest network: the static IPv4 configuration of " + ip.MAC + " (" + what + ") is set again on the new adapter at the first boot"})
		if ip.More > 0 {
			out = append(out, note{warn, fmt.Sprintf("Guest network: %s had %d more static IPv4 address(es); only the first one is set again, add the others after the first boot", ip.MAC, ip.More)})
		}
	}
	return out
}

// diskNote tells whether a Windows brings its data disks online by itself.
func (n *node) diskNote(folder string, data int) note {
	out := n.sh("cat "+q(folder+"/online-disks.exit")+" 2>/dev/null; echo; tail -n 3 "+q(folder+"/online-disks.log")+" 2>/dev/null", 0).Output
	code, rest, _ := strings.Cut(out, "\n")
	code, rest = strings.TrimSpace(code), clip(rest)
	if code == "0" {
		return note{success, onlineSet(data)}
	}
	if rest == "" && code != "" {
		rest = "virt-customize exited with code " + code
	}
	return note{warn, onlineNotSet(rest)}
}

// pinNotes read the report of the script of pinNames.
func pinNotes(report string) []note {
	var pinned, kept, unmatched []string
	for _, line := range linesOf(report) {
		f := strings.Fields(line)
		switch {
		case f[0] == "nosystemd":
			return []note{{warn, "Guest network: no systemd in this guest, interface names were not pinned; check its network configuration after the first boot"}}
		case f[0] == "pinned" && len(f) > 2:
			pinned = append(pinned, f[1]+" ("+f[2]+")")
		case f[0] == "kept" && len(f) > 1:
			kept = append(kept, f[1])
		case f[0] == "unmatched" && len(f) > 1:
			unmatched = append(unmatched, f[1])
		}
	}
	var out []note
	if pinned != nil {
		verb := "keep the name they had"
		if len(pinned) == 1 {
			verb = "keeps the name it had"
		}
		out = append(out, note{success, "Guest network: " + strings.Join(pinned, ", ") + " " + verb + " on the source, so the guest network configuration still applies"})
	}
	if kept != nil {
		out = append(out, note{info, "Guest network: " + strings.Join(kept, ", ") + " already pinned to a MAC address by the guest, left as is"})
	}
	if unmatched != nil {
		out = append(out, note{warn, "Guest network: the guest configuration names " + strings.Join(unmatched, ", ") + ", which could not be matched to a NIC of this VM; its name may change on Proxmox, check the network settings after the first boot"})
	}
	return out
}

// pinNames is a script for the guest. It ties the names of its network cards to
// their addresses, because the names follow from the hardware.
func pinNames(cards []warmCard) string {
	var table []string
	for _, c := range cards {
		table = append(table, strings.Join(append([]string{c.mac}, c.names...), " "))
	}
	single := ""
	if len(cards) == 1 {
		single = cards[0].mac
	}
	return "#!/bin/sh\nOUT=" + pinReport + "\nDIR=/etc/systemd/network\nNICS='" + strings.Join(table, "\n") + "'\nSINGLE='" + single + "'\n" + pinBody
}

const pinBody = `: > "$OUT"
if [ ! -d /usr/lib/systemd ] && [ ! -d /lib/systemd ]; then echo nosystemd >> "$OUT"; exit 0; fi
# Kernel names (eth0) are what the guest gets anyway when it turned predictable names off.
NOIFNAMES=0
grep -qs 'net.ifnames=0' /etc/default/grub /etc/kernel/cmdline /boot/loader/entries/*.conf /boot/grub2/grubenv && NOIFNAMES=1
names=$( {
  sed -n -e 's/^interface-name=//p' -e 's/^parent=//p' /etc/NetworkManager/system-connections/* 2>/dev/null
  sed -n 's/^DEVICE=//p' /etc/sysconfig/network-scripts/ifcfg-* /etc/sysconfig/network/ifcfg-* 2>/dev/null
  for f in /etc/sysconfig/network-scripts/ifcfg-* /etc/sysconfig/network/ifcfg-*; do [ -f "$f" ] && echo "${f##*/ifcfg-}"; done
  cat /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null | awk '$1=="auto" || $1 ~ /^allow-/ { for (i = 2; i <= NF; i++) print $i } $1=="iface" { print $2 }'
  grep -hE '^[[:space:]]+(en|eth)[[:alnum:]_-]*:[[:space:]]*$' /etc/netplan/*.yaml 2>/dev/null | tr -d ' :\t'
  sed -n 's/^Name=//p' /etc/systemd/network/*.network 2>/dev/null | tr ' ' '\n'
} | tr -d "\"'" | sed 's/[.:].*//' | grep -E '^(en|eth)[[:alnum:]_-]*$' | grep -vx ethernets | sort -u )
pin() {
  if grep -qsil "^MACAddress=$2" "$DIR"/*.link; then echo "kept $1" >> "$OUT"; return; fi
  mkdir -p "$DIR"
  printf '%s\n' "# Written by ProxCenter when this guest was migrated to Proxmox VE:" \
    "# the interface keeps the name it had on the source hypervisor." \
    "[Match]" "MACAddress=$2" "" "[Link]" "Name=$1" > "$DIR/10-proxcenter-$1.link"
  echo "pinned $1 $2" >> "$OUT"
}
unmatched=""
used=""
for n in $names; do
  case "$n" in eth*) [ "$NOIFNAMES" = 1 ] && continue ;; esac
  mac=$(printf '%s\n' "$NICS" | awk -v n="$n" '{ for (i = 2; i <= NF; i++) if ($i == n) { print $1; exit } }')
  case " $used " in *" $mac "*) mac="" ;; esac
  if [ -n "$mac" ]; then pin "$n" "$mac"; used="$used $mac"; else unmatched="$unmatched $n"; fi
done
set -- $unmatched
if [ $# -eq 1 ] && [ -n "$SINGLE" ] && [ -z "$used" ]; then pin "$1" "$SINGLE"; exit 0; fi
for n in $unmatched; do echo "unmatched $n" >> "$OUT"; done
exit 0
`
