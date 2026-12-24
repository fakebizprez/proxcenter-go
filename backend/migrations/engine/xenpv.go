package engine

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// A Windows with the tools of Xen stops when it starts elsewhere, because their
// drivers load at the start. This turns them off in its registry.

var (
	xenServices = []string{"xenbus", "xenfilt", "xenvbd", "xennet", "xenvif", "xeniface", "xendisk", "xenvkbd", "xenhid", "xencons", "xenagent", "xensvc", "xenpci", "xenutil", "xevtchn", "xennet6", "xenbus_monitor"}
	xenExit     = regexp.MustCompile(`XENPV-EXIT=(\d+)`)
	serviceKey  = regexp.MustCompile(`(?i)^\[HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet\d{3}\\Services\\([^\\\]]+)\]$`)
	classKey    = regexp.MustCompile(`(?i)^\[HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet\d{3}\\Control\\Class\\[^\]]+\]$`)
	filterValue = regexp.MustCompile(`^"(UpperFilters|LowerFilters)"=hex\(7\):(.*)$`)
	readOnlyFS  = regexp.MustCompile(`(?i)read-only file system`)
	xenUnlocked = regexp.MustCompile(`XENPV-UNLOCK=(.*)`)
	xenProbed   = regexp.MustCompile(`XENPV-PROBE=0\b`)
)

const (
	xenTime   = 5 * time.Minute
	xenFilter = "xenfilt"
	xenAWK    = `/^\[/ { k = $0; lk = tolower(k); if (lk ~ /\\services\\[^\\]+\]$/ && lk ~ /\\services\\(xen|xevtchn)/) print k; next }` + "\n" +
		`/^"(UpperFilters|LowerFilters)"=/ { l = $0; while (l ~ /\\$/ && (getline n) > 0) { sub(/\\$/, "", l); sub(/^[ \t]+/, "", n); l = l n }; print k; print l }`
)

func xenScan(disk, format string) string {
	return strings.Join([]string{
		"T=$(mktemp /tmp/proxcenter-xenpv-XXXXXX.reg) || exit 1",
		"LIBGUESTFS_BACKEND=direct virt-win-reg --format=" + format + " " + q(disk) + " " + q(`HKLM\SYSTEM`) + ` > "$T" 2>/dev/null`,
		"RC=$?", "awk " + q(xenAWK) + ` "$T"`, `rm -f "$T"`, `echo "XENPV-EXIT=$RC"`,
	}, "; ")
}

func xenMerge(disk, format, registry string) string {
	return strings.Join([]string{
		"F=$(mktemp /tmp/proxcenter-xenpv-XXXXXX.reg) || exit 1",
		"echo " + q(base64.StdEncoding.EncodeToString([]byte(registry))) + ` | base64 -d > "$F"`,
		"LIBGUESTFS_BACKEND=direct virt-win-reg --merge --format=" + format + " " + q(disk) + ` "$F" 2>&1 && echo XENPV-MERGED`,
		`rm -f "$F"`,
	}, "; ")
}

func xenUnlock(disk, format string) string {
	fish := "LIBGUESTFS_BACKEND=direct guestfish --format=" + format + " -a " + q(disk)
	return strings.Join([]string{
		"R=$(LIBGUESTFS_BACKEND=direct guestfish --ro --format=" + format + " -a " + q(disk) + " run : inspect-os 2>/dev/null | head -1)",
		`[ -n "$R" ] || { echo XENPV-NOROOT; exit 0; }`,
		`probe() { ` + fish + ` run : ntfs-3g-probe true "$R" 2>/dev/null | tail -1; }`,
		`S=""; P=$(probe)`,
		`if [ "$P" != 0 ]; then ` + fish + ` run : mount-options remove_hiberfile "$R" / : umount-all > /dev/null 2>&1; S="hiberfile"; P=$(probe); fi`,
		`if [ "$P" != 0 ]; then ` + fish + ` run : ntfsfix "$R" > /dev/null 2>&1; S="$S ntfsfix"; P=$(probe); fi`,
		`echo "XENPV-UNLOCK=$S"; echo "XENPV-PROBE=$P"`,
	}, "; ")
}

// manyTexts reads and writes a value of several texts, as a registry file has it.
func manyTexts(hex string) []string {
	var units []uint16
	var low byte
	n := 0
	for part := range strings.SplitSeq(hex, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		b, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return nil
		}
		if n++; n%2 == 1 {
			low = byte(b)
		} else {
			units = append(units, uint16(low)|uint16(b)<<8)
		}
	}
	return slices.DeleteFunc(strings.Split(string(utf16.Decode(units)), "\x00"), func(s string) bool { return s == "" })
}

func asMany(texts []string) string {
	var out []string
	for _, u := range utf16.Encode([]rune(strings.Join(texts, "\x00") + "\x00\x00")) {
		out = append(out, fmt.Sprintf("%02x,%02x", u&0xff, u>>8))
	}
	return "hex(7):" + strings.Join(out, ",")
}

// xenDrivers reads what the scan printed: the registry file that turns the
// drivers off, or "" when there are none. ok is false when it read nothing.
func xenDrivers(output string) (registry string, services []string, filters int, ok bool) {
	if first(xenExit, output) != "0" {
		return "", nil, 0, false
	}
	isXen := func(s string) bool { return strings.EqualFold(s, xenFilter) }
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	var keys, out []string
	for i, line := range lines {
		if name := first(serviceKey, line); name != "" && slices.Contains(xenServices, strings.ToLower(name)) {
			keys = append(keys, line)
			if !slices.ContainsFunc(services, func(s string) bool { return strings.EqualFold(s, name) }) {
				services = append(services, name)
			}
			continue
		}
		if !classKey.MatchString(line) || i+1 == len(lines) {
			continue
		}
		m := filterValue.FindStringSubmatch(lines[i+1])
		if m == nil {
			continue
		}
		values := manyTexts(m[2])
		if !slices.ContainsFunc(values, isXen) {
			continue
		}
		filters++
		kept := "-"
		if left := slices.DeleteFunc(values, isXen); len(left) > 0 {
			kept = asMany(left)
		}
		out = append(out, line, `"`+m[1]+`"=`+kept, "")
	}
	if keys == nil && filters == 0 {
		return "", nil, 0, true
	}
	for _, key := range keys {
		out = append(out, key, `"Start"=dword:00000004`, "")
	}
	return strings.Join(append([]string{"Windows Registry Editor Version 5.00", ""}, out...), "\r\n"), services, filters, true
}

// silenceXen turns the drivers of Xen off on the boot disk of a Windows. The
// migration goes on without it, so a failure is only told.
func (n *node) silenceXen(disk, format string) {
	run := func(line string) (string, bool, string) {
		r := n.sh(line, xenTime)
		return r.Output, r.Success, r.Error
	}
	failed := func(format string, args ...any) {
		n.log(warn, "Xen PV drivers: %s. If the guest stops at first boot with 0x0000DEAD (xen.sys) or the Automatic Repair screen, shut the source down from the guest with fast startup disabled, or uninstall the XenServer / XCP-ng VM Tools on it, and migrate again", fmt.Sprintf(format, args...))
	}
	out, ok, why := run(xenScan(disk, format))
	registry, services, filters, read := xenDrivers(out)
	if !ok || !read {
		failed("the Windows registry could not be read (%s)", strings.TrimSpace(cmp.Or(why, "virt-win-reg failed")))
		return
	}
	if registry == "" {
		n.log(info, "Xen PV drivers: none in this guest, nothing to disable")
		return
	}
	const done = "XENPV-MERGED"
	out, ok, why = run(xenMerge(disk, format, registry))
	unlocked := false
	if !strings.Contains(out, done) && readOnlyFS.MatchString(out+" "+why) {
		tried, _, _ := run(xenUnlock(disk, format))
		unlocked = strings.TrimSpace(first(xenUnlocked, tried)) != ""
		if xenProbed.MatchString(tried) {
			out, ok, why = run(xenMerge(disk, format, registry))
		}
	}
	if !ok || !strings.Contains(out, done) {
		lines := strings.Split(strings.TrimSpace(cmp.Or(why, out, "virt-win-reg --merge failed")), "\n")
		failed("the Windows registry could not be updated (%s)", strings.Join(lines[max(0, len(lines)-2):], " "))
		return
	}
	l, removed, note := success, "", ""
	if filters > 0 {
		removed = fmt.Sprintf(" and XENFILT removed from %d device class filter list(s)", filters)
	}
	if unlocked {
		l, note = warn, ". The Windows volume was not cleanly shut down (fast startup or a hard power off): its hibernation state was dropped and its journal reset to write the registry, so Windows checks the disk at first boot. Disable fast startup and shut the source down from the guest to avoid it"
	}
	n.log(l, "Xen PV drivers disabled for the first boot off Xen (%s)%s: without this the guest stops with 0x0000DEAD in xen.sys. Uninstall the VM Tools from Programs and Features once the guest runs on Proxmox%s", strings.Join(services, ", "), removed, note)
}
