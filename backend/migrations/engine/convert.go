package engine

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// virt-v2v makes a guest fit for Proxmox: it puts drivers into it and rewrites
// how it boots. This file runs it, follows its output and explains its errors.

// marked is the environment of a conversion, by which its helpers are found.
func marked(folder string) string { return q("PROXCENTER_CONVERSION=" + folder) }

// sweepHelpers ends the helpers a conversion left behind.
func sweepHelpers(folder string) string {
	return "for p in $(pgrep 'passt|qemu-system'); do if grep -qzxF " + marked(folder) + ` "/proc/$p/environ" 2>/dev/null; then kill "$p"; fi; done`
}

const (
	converterEvery = 5 * time.Second
	converterTime  = 8 * time.Hour
	converterQuiet = 15 * time.Minute // without output or growth
	converterGrace = 15               // seconds
	converterNote  = time.Minute
)

// limit is a time that the environment can change, in milliseconds.
func (j *job) limit(name string, usual time.Duration) time.Duration {
	if ms, _ := strconv.Atoi(leadingNumber.FindString(strings.TrimSpace(j.Getenv(name)))); ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	return usual
}

// span is the part of the progress of the job that a step makes up.
type span struct{ from, size float64 }

// conversion is how a run of virt-v2v ended.
type conversion struct {
	ok     bool
	output string
	why    string
}

// convertGuest runs virt-v2v, whose output goes to a folder.
func (n *node) convertGuest(command, folder string, bar span) (conversion, error) {
	log, exit := folder+"/v2v.log", folder+"/v2v.exit"
	if r := n.sh("mkdir -p "+q(folder), 0); !r.Success {
		return conversion{why: "Failed to create output dir: " + r.Error}, nil
	}
	r := n.sh(detached(fmt.Sprintf("export %s; stdbuf -oL %s < /dev/null > %s 2>&1; RC=$?; %s; echo $RC > %s", marked(folder), command, q(log), sweepHelpers(folder), q(exit))), 0)
	pid, ok := startedGroup(r)
	if !ok {
		return conversion{why: "Failed to launch virt-v2v: " + said(r)}, nil
	}
	stop := func() {
		n.sh(stopGroup(pid, converterGrace), time.Minute)
		n.sh(sweepHelpers(folder), 0)
	}
	n.log(info, "virt-v2v launched in background (PID %s), streaming progress...", pid)
	most, quiet := n.limit("V2V_GLOBAL_TIMEOUT_MS", converterTime), n.limit("V2V_STALL_TIMEOUT_MS", converterQuiet)
	start, noted, moved, last := time.Now(), time.Time{}, time.Now(), ""
	for {
		if err := n.sleep(converterEvery); err != nil {
			stop()
			n.log(info, "virt-v2v stopped on the target node")
			return conversion{}, err
		}
		if time.Since(start) > most {
			stop()
			return conversion{why: fmt.Sprintf("virt-v2v exceeded global timeout (%sh). Killed. Override via V2V_GLOBAL_TIMEOUT_MS env var if your VMs legitimately need more time.", fixed(time.Since(start).Hours(), 1))}, nil
		}
		code := cmp.Or(n.read("cat "+q(exit)+" 2>/dev/null || echo RUNNING"), "RUNNING")
		tail := n.sh("tail -c 4000 "+q(log)+" 2>/dev/null", 0).Output
		if err := n.showConversion(tail, bar); errors.Is(err, errCancelled) {
			stop()
			return conversion{}, err
		}
		if code != "RUNNING" {
			out := n.sh("cat "+q(log)+" 2>/dev/null", 0).Output
			n.sh("rm -f "+q(log)+" "+q(exit), 0)
			if code == "0" {
				n.log(success, "virt-v2v completed in %ss", seconds(start))
				return conversion{ok: true, output: out}, nil
			}
			lines := strings.Split(strings.TrimSpace(out), "\n")
			return conversion{output: out, why: fmt.Sprintf("virt-v2v exited %s after %ss. Last lines:\n%s", code, seconds(start), strings.Join(lines[max(0, len(lines)-20):], "\n"))}, nil
		}
		size := n.read("du -sb " + q(folder) + " 2>/dev/null | awk '{print $1}'")
		grown := ""
		if bytes, _ := strconv.ParseFloat(leadingNumber.FindString(size), 64); bytes > 0 {
			grown = fmt.Sprintf(", output dir now %s GB", fixed(bytes/gib, 2))
		}
		tail = strings.TrimSpace(tail)
		if now := size + "|" + tail[max(0, len(tail)-200):]; now != last {
			last, moved = now, time.Now()
		} else if time.Since(moved) > quiet {
			stop()
			space := n.read("df -h " + q(folder) + " 2>/dev/null | tail -n 1")
			if space != "" {
				space = "df: " + space + ". "
			}
			return conversion{why: fmt.Sprintf("virt-v2v stalled: no output growth or log activity for %.0f min%s. %sMost common cause: the temp storage filesystem is full. Select a larger temp storage in the migration modal, or override the stall threshold via V2V_STALL_TIMEOUT_MS.", quiet.Minutes(), grown, space)}, nil
		}
		if time.Since(noted) > converterNote {
			noted = time.Now()
			n.log(info, `virt-v2v still running (%ss elapsed%s). Silent phases (Inspecting/Converting/Mapping) can take several minutes; progress updates resume during "Copying disk".`, seconds(start), grown)
		}
	}
}

// The phases that virt-v2v names, with how much of the conversion is done.
var phases = []struct {
	name string
	done float64
}{
	{"Setting up the source", 5}, {"Opening the source", 10}, {"Inspecting the source", 15}, {"Checking for sufficient free disk space", 20}, {"Converting ", 25}, {"Mapping filesystem data", 35},
	{"Closing the overlay", 85}, {"Assigning disks to buses", 88}, {"Checking if the guest needs BIOS or UEFI", 90}, {"Setting up the destination", 92}, {copying, 40}, {"Creating output metadata", 97}, {"Finishing off", 99},
}

const (
	copying            = "Copying disk"
	copyFrom, copyUpTo = 40, 85 // part of the conversion that copying makes up
)

var (
	jsonOffset  = regexp.MustCompile(`"offset"\s*:\s*(\d+)\s*,\s*"total"\s*:\s*(\d+)`)
	jsonMessage = regexp.MustCompile(`"message"\s*:\s*"([^"]+)"`)
	plainLine   = regexp.MustCompile(`^\[\s*[\d.]+\]\s+(\S.*)$`)
	oldPercent  = regexp.MustCompile(`\(([\d.]+)/100%\)`)
	barPercent  = regexp.MustCompile(`(?:^|\D)(\d+(?:\.\d+)?)\s*%\s*\[[*\- ]+\]`)
	diskOf      = regexp.MustCompile(`Copying disk (\d+)/(\d+)`)
)

// phase is what a line of virt-v2v says: the step, and how much of the whole
// conversion is done, or 0 when it does not say.
func phase(line string) (step string, done float64) {
	line = strings.TrimSpace(line)
	copied := func(percent float64, disk, disks int) float64 {
		each := float64(copyUpTo-copyFrom) / float64(max(1, disks))
		return tenth(copyFrom + float64(max(0, disk-1))*each + percent/100*each)
	}
	if m := jsonOffset.FindStringSubmatch(line); m != nil {
		offset, _ := strconv.ParseFloat(m[1], 64)
		total, _ := strconv.ParseFloat(m[2], 64)
		if offset == 0 || total == 0 {
			return copying, 0
		}
		return copying, copied(offset/total*100, 1, 1)
	}
	if m := cmp.Or(first(jsonMessage, line), first(plainLine, line)); m != "" {
		m = strings.TrimSpace(m)
		for _, other := range []string{"virt-v2v: ", "This guest has", "The QEMU", "could not "} {
			if strings.HasPrefix(m, other) {
				return "", 0
			}
		}
		for _, p := range phases {
			if !strings.HasPrefix(m, p.name) {
				continue
			}
			if p.name != copying {
				return m, p.done
			}
			disk, disks := 1, 1
			if d := diskOf.FindStringSubmatch(m); d != nil {
				disk, _ = strconv.Atoi(d[1])
				disks, _ = strconv.Atoi(d[2])
			}
			return m, copied(p.done, disk, disks)
		}
		return m, 0
	}
	if m := cmp.Or(first(oldPercent, line), first(barPercent, line)); m != "" {
		if percent, _ := strconv.ParseFloat(m, 64); percent > 0 {
			return copying, copied(percent, 1, 1)
		}
		return copying, 0
	}
	return "", 0
}

func tenth(n float64) float64 { return min(100, round(n*10)/10) }

func first(form *regexp.Regexp, text string) string {
	if m := form.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// showConversion puts what virt-v2v printed last on the job.
func (j *job) showConversion(output string, bar span) error {
	step, most := "", -1.0
	for line := range strings.SplitSeq(output, "\n") {
		s, done := phase(line)
		step = cmp.Or(s, step)
		if done > 0 {
			most = max(most, done)
		}
	}
	f := fields{}
	if most >= 0 {
		f["progress"] = int(math.Min(round(bar.from+most/100*bar.size), 100))
	}
	if step != "" {
		f["current_step"] = step
	}
	if len(f) == 0 {
		return nil
	}
	return j.set("transferring", f)
}

// root is a file system that virt-v2v could convert.
type root struct {
	number      int
	device, say string
}

var (
	rootAsked    = regexp.MustCompile(`Enter a number between 1 and (\d+)`)
	rootLine     = regexp.MustCompile(`^\s*\[(\d+)\]\s+(\S+)([^\S\r\n].*)?$`)
	rootForm     = regexp.MustCompile(`^[A-Za-z0-9:@/._+-]{1,255}$`)
	snapshotRoot = regexp.MustCompile(`^btrfsvol:/\S*/\.snapshots/\d+/snapshot$`)
	snapshotOf   = regexp.MustCompile(`^btrfsvol:(/\S*?)(?:/@)?/\.snapshots/\d+/snapshot$`)
)

func (r root) snapshot() bool { return snapshotRoot.MatchString(r.device) }

// rootsIn reads the systems that virt-v2v found when it asked which to convert,
// and returns none when it did not ask.
func rootsIn(output string) []root {
	if !rootAsked.MatchString(output) {
		return nil
	}
	var all []root
	for line := range strings.SplitSeq(output, "\n") {
		m := rootLine.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
		if m == nil || !rootForm.MatchString(m[2]) {
			continue
		}
		number, err := strconv.Atoi(m[1])
		if err != nil || slices.ContainsFunc(all, func(r root) bool { return r.number == number }) {
			continue
		}
		say := strings.TrimSpace(m[3])
		if len(say) > 1 && strings.HasPrefix(say, "(") && strings.HasSuffix(say, ")") {
			say = strings.TrimSpace(say[1 : len(say)-1])
		}
		all = append(all, root{number, m[2], say})
	}
	slices.SortStableFunc(all, func(a, b root) int { return a.number - b.number })
	return all
}

// chooseRoot returns the only system that is not a snapshot of another, or "".
func chooseRoot(all []root) string {
	var real, snapshots []root
	for _, r := range all {
		if r.snapshot() {
			snapshots = append(snapshots, r)
		} else {
			real = append(real, r)
		}
	}
	if len(real) != 1 {
		return ""
	}
	own, alike := true, real[0].say != ""
	for _, s := range snapshots {
		if of := first(snapshotOf, s.device); of != "" && of != real[0].device {
			own = false
		}
		alike = alike && s.say == real[0].say
	}
	if own || alike {
		return real[0].device
	}
	return ""
}

// pickable leaves the snapshots out, unless there is nothing else.
func pickable(all []root) []root {
	if real := slices.DeleteFunc(slices.Clone(all), root.snapshot); len(real) > 0 {
		return real
	}
	return all
}

func listRoots(all []root) string {
	lines := make([]string, len(all))
	for i, r := range all {
		if lines[i] = fmt.Sprintf("  [%d] %s", r.number, r.device); r.say != "" {
			lines[i] += " (" + r.say + ")"
		}
	}
	return strings.Join(lines, "\n")
}

func rootHint(all []root) string {
	real := len(slices.DeleteFunc(slices.Clone(all), root.snapshot))
	why, note := fmt.Sprintf("%d of them could be the system to convert, so none can be picked automatically", real), ""
	if real == 0 {
		why = "every candidate looks like a snapshot subvolume, so none can be picked automatically"
	}
	if n := len(all) - real; n > 0 {
		note = fmt.Sprintf(" %d of them are btrfs/snapper snapshot subvolumes and were ignored.", n)
	}
	return "\n\nHint: guest inspection found several bootable root filesystems and " + why + "." + note +
		` Re-run the migration with the "Root filesystem (advanced)" field of the migration dialog set to one of these exact values:` + "\n" + listRoots(pickable(all)) +
		"\nPick the system you want to migrate: the value is the device holding its root filesystem, for example /dev/sda2 on a plain disk or /dev/system/root on LVM. An entry under .snapshots/N/snapshot is a read-only snapshot and is never the right target."
}

const (
	rootWait  = 2 * time.Hour
	rootEvery = 3 * time.Second
	rootStep  = "awaiting_root_choice"
)

// askRoot waits until the operator chose one of some systems, and returns "" when
// nobody did.
func (j *job) askRoot(all []root) (string, error) {
	most := j.limit("V2V_ROOT_CHOICE_TIMEOUT_MS", rootWait)
	hours := fixed(most.Hours(), 0)
	list := make([]object, len(all))
	for i, r := range all {
		list[i] = object{"device": r.device, "description": r.say}
	}
	tag, err := j.DB.Exec(j.ctx, `UPDATE migration_jobs SET config = CASE WHEN jsonb_typeof(config) = 'object' THEN config ELSE '{}' END || jsonb_build_object('v2vRootCandidates', $2::jsonb), current_step = $3, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND `+open, j.id, list, rootStep)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		j.cancel()
		return "", errCancelled
	}
	j.log(warn, "Waiting up to %sh for an operator to choose which system to convert. The downloaded disks are kept meanwhile, so the choice resumes the conversion without transferring again.", hours)
	for start, told := time.Now(), ""; time.Since(start) <= most; {
		if picked := j.signal().Root; picked != nil && *picked != "" && *picked != told {
			told = *picked
			if slices.ContainsFunc(all, func(r root) bool { return r.device == told }) {
				if err := j.set("converting_disks", nil); err != nil {
					return "", err
				}
				j.log(info, "Operator chose %s. Resuming the conversion with --root, no new transfer needed.", told)
				return told, nil
			}
			j.log(warn, `Ignoring root filesystem "%s": not one of the candidates offered for this job.`, told)
		}
		if err := j.sleep(rootEvery); err != nil {
			return "", err
		}
	}
	j.log(warn, "No choice received after %sh. Giving up so the downloaded disks stop occupying the node's temp storage.", hours)
	return "", nil
}

var (
	brokenPackages = regexp.MustCompile(`(?i)dpkg:\s+unrecoverable fatal error|rpm:\s+error:\s+rpmdb|error:\s+rpmdbNextIterator`)
	dirtyNTFS      = regexp.MustCompile(`(?i)read.only|not cleanly unmounted|ntfs.*dirty|mounted read.only|windows hibernat|Fast Restart`)
	nothingFound   = regexp.MustCompile("(?i)" + inspectionFailed)
	converting     = regexp.MustCompile(`Converting (.+?) to run on KVM`)
	el10Found      = regexp.MustCompile(`(?i)\((rhel|redhat-based|rocky|almalinux|centos-stream|ol)10[\d.]*\)`)
	windowsFound   = regexp.MustCompile(`(?i)windows`)
)

// hintFor explains a failed conversion, or returns "". roots is the hint about
// systems that nobody chose from.
func hintFor(output, roots string) string {
	switch {
	case brokenPackages.MatchString(output):
		return "\n\nHint: the source VM's package database appears corrupted (often caused by a read-only root filesystem or a crash during a package install). Boot the VM at the source, repair the dpkg/rpm state (e.g. fsck the root FS, fix any truncated files under /var/lib/dpkg/info/, or run 'rpm --rebuilddb'), then retry the migration."
	case dirtyNTFS.MatchString(output):
		return "\n\nHint: Windows NTFS was captured with the 'dirty' flag set (\"not cleanly unmounted\" / \"Fast Restart\" / \"Windows Hibernation\"). virt-v2v needs to mount the filesystem read-write to inject virtio drivers, and libguestfs refuses a dirty NTFS by design to avoid data corruption. Two root causes and fixes:\n" +
			"  • OFFLINE migration: Windows was shut down with Fast Startup enabled (default on Windows 10/11/Server 2022+), which is really a hybrid hibernation. Inside the guest run `powercfg /h off` then `shutdown /s /f /t 0` for a full cold shutdown, then retry.\n" +
			"  • LIVE migration: VSS quiesce did not actually run in the guest (VMware Tools absent, stopped, or VSS writers broken), so the snapshot is crash-consistent with Windows mid-write. Install / repair VMware Tools in the guest (Tools must be in the guestToolsRunning state) and retry, or fall back to Offline with the clean shutdown above."
	case roots != "":
		return roots
	case rootAsked.MatchString(output):
		return "\n\nHint: virt-v2v stopped to ask which root filesystem to convert, which means the root filesystem it was given does not match any root found by guest inspection. Use one of the values listed just above the question in this log, exactly as printed, in the \"Root filesystem (advanced)\" field of the migration dialog."
	}
	return ""
}

const inspectionFailed = "No root device found in this operating system image|inspection could not detect the source guest"

const (
	stagedTime    = 24 * time.Hour
	customizeTime = 10 * time.Minute
	driversISO    = "/usr/share/virtio-win/virtio-win.iso"
)

// prepareWindows has a converted Windows install its tools, and use all its
// disks, when it starts for the first time. A guest works without that, so a
// failure is only told.
func (n *node) prepareWindows(folder, temp string) {
	n.log(info, "Windows VM detected, checking for guest tools injection...")
	if disk := n.read("find " + q(folder) + ` -name "*-sda" -type f | head -1`); disk != "" {
		if r := n.sh("which virt-customize && test -f "+driversISO+" && echo ok", 0); r.Success && strings.HasSuffix(strings.TrimSpace(r.Output), "ok") {
			n.log(info, "Injecting virtio-win-guest-tools.exe for firstboot installation...")
			at, start := q(temp+"/virtio-mount-"+n.id), time.Now()
			r := n.sh(strings.Join([]string{
				"mkdir -p " + at, "mount -o loop,ro " + driversISO + " " + at, "test -f " + at + "/virtio-win-guest-tools.exe",
				"virt-customize -a " + q(disk) + " --copy-in " + at + `/virtio-win-guest-tools.exe:/Windows/Temp/ --firstboot-command 'C:\Windows\Temp\virtio-win-guest-tools.exe /S /v"/qn REBOOT=ReallySuppress"'`,
				"umount " + at, "rmdir " + at,
			}, " && "), customizeTime)
			if r.Success {
				n.log(success, "Guest tools injected (will install silently on first boot)")
			} else {
				n.sh("umount "+at+" 2>/dev/null; rmdir "+at+" 2>/dev/null", 0)
				n.log(warn, "Guest tools injection failed (non-blocking): %s", cmp.Or(r.Error, r.Output[:min(len(r.Output), 200)]))
				if time.Since(start) >= customizeTime {
					return // it may still write to the disk
				}
			}
		} else {
			n.log(warn, "virt-customize or virtio-win ISO not available, skipping guest tools injection")
		}
	}
	disks := linesOf(n.read("find " + q(folder) + ` -maxdepth 1 -type f -name "*-sd*" | sort`))
	boot := slices.IndexFunc(disks, func(d string) bool { return strings.HasSuffix(d, "-sda") })
	if boot < 0 || len(disks) < 2 {
		return
	}
	n.onlineDisks(disks[boot], "", len(disks), temp)
}

// onlineDisks has a Windows bring its data disks online at its first start. It
// keeps disks offline that it finds on a new controller.
func (n *node) onlineDisks(disk, format string, disks int, temp string) {
	script, log := q(temp+"/online-disks-"+n.id+".ps1"), q(temp+"/online-disks-"+n.id+".log")
	r := n.sh(onlineScript(q(disk), format, disks, script, log)+"\nRC=$?; tail -n 3 "+log+"; rm -f "+script+" "+log+"; exit $RC", customizeTime)
	if r.Success {
		n.log(success, "%s", onlineSet(disks-1))
		return
	}
	n.log(warn, "%s", onlineNotSet(oneLine(cmp.Or(r.Output, r.Error), 200)))
}

func onlineSet(data int) string {
	which := "data disk is"
	if data != 1 {
		which = fmt.Sprintf("%d data disks are", data)
	}
	return "Guest disks: Windows keeps the disks it finds on a new controller offline, so the " + which + " brought online at the first boot"
}

func onlineNotSet(why string) string {
	return "Guest disks: the data disks could not be set to come online at the first boot (" + cmp.Or(why, "no detail") + "); Windows keeps the disks it finds on a new controller offline, bring them online in Disk Management"
}

// linesOf are the lines of a text that are not empty.
func linesOf(text string) []string {
	var out []string
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func oneLine(text string, most int) string {
	text = strings.Join(strings.Fields(text), " ")
	return text[:min(len(text), most)]
}

const guestScripts = "/Program Files/Guestfs/Firstboot"

// onlineScript is the command that puts the script into the guest. disk, script
// and log are words of the shell.
func onlineScript(disk, format string, disks int, script, log string) string {
	if format != "" {
		format = " --format " + format
	}
	guest := guestScripts + "/proxcenter-online-disks.ps1"
	return "echo '" + base64.StdEncoding.EncodeToString([]byte(onlinePS1(disks))) + "' | base64 -d > " + script + "\nLIBGUESTFS_BACKEND=direct virt-customize --no-network" + format + " -a " + disk +
		" --mkdir '" + guestScripts + "' --upload " + script + ":'" + guest + `' --firstboot-command 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:` + strings.ReplaceAll(guest, "/", `\`) + `"' < /dev/null > ` + log + " 2>&1"
}

func onlinePS1(disks int) string {
	return strings.Join([]string{
		"# ProxCenter: Windows left the disks it found on the new controller offline (SAN policy).",
		"$until = (Get-Date).AddMinutes(2)",
		fmt.Sprintf("while (@(Get-Disk).Count -lt %d -and (Get-Date) -lt $until) { Start-Sleep -Seconds 5 }", disks),
		`foreach ($d in @(Get-Disk | Where-Object { $_.IsOffline -and ("$($_.OfflineReason)" -in @('Policy', '1')) })) {`,
		`    Write-Host "ProxCenter: disk $($d.Number) online ($($d.FriendlyName))"`,
		"    Set-Disk -Number $d.Number -IsOffline $false",
		"    Set-Disk -Number $d.Number -IsReadOnly $false",
		"}",
		"Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue",
		"",
	}, "\r\n")
}

const fallbackTime = 3 * time.Minute

// fallbackLoader copies the loader of a Windows to where a firmware that knows
// nothing of the guest looks for one.
func (n *node) fallbackLoader(folder string) {
	n.log(info, "Windows UEFI guest detected: applying EFI boot fallback fix on converted disks...")
	if n.read("which guestfish >/dev/null 2>&1 && which virt-filesystems >/dev/null 2>&1 && echo ok || echo missing") != "ok" {
		n.log(warn, "guestfish / virt-filesystems not found on target node, skipping EFI boot fallback. Install libguestfs-tools to enable automatic fix; otherwise the Windows VM will need a one-time manual boot-from-file via UEFI Shell after migration.")
		return
	}
	r, _ := n.send(nodessh.Command{Line: "bash -c " + q("set -u\nOUTPUT_DIR="+q(folder)+fallbackScript), Timeout: fallbackTime})
	switch out := strings.TrimSpace(r.Output); {
	case strings.Contains(out, "EFI_FALLBACK_FIXED:"):
		where := "ESP partition"
		if m := fallbackDone.FindStringSubmatch(out); m != nil {
			where = m[1]
		}
		n.log(success, `EFI fallback fix applied: bootmgfw.efi copied to \EFI\Boot\BOOTX64.EFI on %s`, where)
	case strings.Contains(out, "NO_ESP_FOUND"):
		n.log(warn, "EFI boot fallback fix: no ESP with /EFI/Microsoft/Boot/bootmgfw.efi found on any converted disk. Windows may still boot if virt-v2v preserved NVRAM metadata; if the VM boots to PXE, the user can do a one-time boot via UEFI Shell (Boot Maintenance Manager > Boot From File).")
	default:
		n.log(warn, "EFI boot fallback fix: inconclusive. Output: %s", out[:min(len(out), 500)])
	}
}

var fallbackDone = regexp.MustCompile(`EFI_FALLBACK_FIXED:[^:]+:(.+)`)

const fallbackScript = `
FIXED=""
for DISK in "$OUTPUT_DIR"/*-sda "$OUTPUT_DIR"/*-sdb "$OUTPUT_DIR"/*-sdc "$OUTPUT_DIR"/*-sdd; do
  [ -f "$DISK" ] || continue
  # Parse partition list; virt-filesystems returns /dev/sda1 etc. line-separated
  for PART in $(virt-filesystems -a "$DISK" --partitions 2>/dev/null); do
    HAS_BOOT=$(guestfish --ro -a "$DISK" -m "$PART" -- ls /EFI/Microsoft/Boot 2>/dev/null | grep -i "^bootmgfw.efi$" || true)
    if [ -n "$HAS_BOOT" ]; then
      guestfish --rw -a "$DISK" -m "$PART" <<GFEOF || { echo "GUESTFISH_COPY_FAILED:$DISK:$PART"; continue; }
-mkdir-p /EFI/Boot
cp /EFI/Microsoft/Boot/bootmgfw.efi /EFI/Boot/BOOTX64.EFI
GFEOF
      echo "EFI_FALLBACK_FIXED:$DISK:$PART"
      FIXED="$DISK"
      break
    fi
  done
  [ -n "$FIXED" ] && break
done
[ -z "$FIXED" ] && echo "NO_ESP_FOUND"`
