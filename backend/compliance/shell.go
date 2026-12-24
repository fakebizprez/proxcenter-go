package compliance

import (
	_ "embed"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

//go:embed audit.sh
var auditScript string

// auditCommand prints what the checks below judge, in sections. It only reads.
// {{root}} marks the programs that need root, with the arguments the sudoers
// file of the nodes allows.
var auditCommand = func() string {
	parts := strings.Split(strings.TrimSuffix(auditScript, "\n"), "{{root}} ")
	command := parts[0]
	for _, part := range parts[1:] {
		command += nodessh.AsRoot(part)
	}
	return command
}()

// shellNode is what the audit printed on one node, by section. A node that did
// not answer has none.
type shellNode struct {
	name     string
	answered bool
	sections map[string]string
}

const sectionMark = "###CIS_SECTION:"

func readSections(output string) map[string]string {
	sections := map[string]string{}
	for _, part := range strings.Split(output, sectionMark) {
		if key, content, ok := strings.Cut(part, "###"); ok {
			sections[schema.Trim(key)] = schema.Trim(content)
		}
	}
	return sections
}

// lines splits a section, with every line trimmed.
func lines(s string) []string {
	all := strings.Split(s, "\n")
	for i := range all {
		all[i] = schema.Trim(all[i])
	}
	return all
}

// at is a line that may be missing. JavaScript shows a missing one as
// "undefined".
func at(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return "undefined"
}

var digits = map[int]*regexp.Regexp{8: regexp.MustCompile(`^[+-]?[0-7]+`), 10: regexp.MustCompile(`^[+-]?[0-9]+`)}

// leading reads the number a text starts with, as parseInt does. Without one
// it is NaN, for which every comparison is false.
func leading(s string, base int) float64 {
	n, err := strconv.ParseInt(digits[base].FindString(schema.Trim(s)), base, 64)
	if err != nil {
		return math.NaN()
	}
	return float64(n)
}

// sshOption finds an option of the SSH server.
func sshOption(config, name string) string {
	for _, line := range lines(config) {
		if strings.HasPrefix(strings.ToLower(line), name+" ") {
			return schema.Trim(line[len(name):])
		}
	}
	return ""
}

// onNodes makes a check of a function that judges one section of each node.
func onNodes(id, name, category, severity string, points int, section string, judge func(nodes []shellNode, points int) result) definition {
	return definition{id, name, category, severity, points, func(e *evidence, points int) result {
		if len(e.shells) == 0 {
			return skipped("SSH", "SSH not configured — enable SSH in connection settings for OS-level checks")
		}
		nodes := where(e.shells, func(n shellNode) bool { _, has := n.sections[section]; return n.answered && has })
		if len(nodes) == 0 {
			return skipped("SSH", "SSH not available")
		}
		r := judge(nodes, points)
		r.entity = fmt.Sprintf("%d nodes", len(nodes))
		return r
	}}
}

// flaws makes a check of a function that names what is wrong on a node.
func flaws(id, name, category, severity string, points int, section, bad, good string, find func(section string) []string) definition {
	return onNodes(id, name, category, severity, points, section, func(nodes []shellNode, points int) result {
		found := findFlaws(nodes, section, find)
		return either(len(found) == 0, bad, points, "", good, firstOf(found))
	})
}

func findFlaws(nodes []shellNode, section string, find func(string) []string) (found []string) {
	for _, n := range nodes {
		for _, flaw := range find(n.sections[section]) {
			found = append(found, n.name+": "+flaw)
		}
	}
	return found
}

func firstOf(found []string) string { return strings.Join(found[:min(3, len(found))], "; ") }

// when is one flaw, or none.
func when(is bool, flaw string) []string {
	if is {
		return []string{flaw}
	}
	return nil
}

// weak finds algorithms of the SSH server that are no longer safe.
func weak(option, what string, names ...string) func(string) []string {
	return func(config string) []string {
		used := strings.ToLower(sshOption(config, option))
		found := where(names, func(name string) bool { return strings.Contains(used, name) })
		return when(len(found) > 0, "weak "+what+" "+strings.Join(found, ", "))
	}
}

func missing(options string, wanted ...string) []string {
	return where(wanted, func(o string) bool { return !strings.Contains(options, o) })
}

// kernelValue checks one line of the network parameters.
func kernelValue(line int, name string, good ...string) func(string) []string {
	return func(section string) []string {
		value := at(lines(section), line)
		return when(!slices.Contains(good, value), name+"="+value)
	}
}

var (
	modules     = []string{"cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "usb_storage", "usb-storage"}
	encrypted   = regexp.MustCompile(`(?i)crypt|luks`)
	passwordAge = regexp.MustCompile(`PASS_MAX_DAYS\s+([0-9]+)`)
	ownedFiles  = []struct {
		path string
		most int64
	}{{"/etc/passwd", 0o644}, {"/etc/shadow", 0o640}, {"/etc/group", 0o644}, {"/etc/gshadow", 0o640}}
)

// shellChecks read what the audit printed on the nodes.
var shellChecks = []definition{
	flaws("os_kernel_modules", "Dangerous kernel modules disabled", "os", "medium", 10, "kernel_modules", warning, "All dangerous kernel modules disabled or blacklisted", func(s string) []string {
		marked := func(mark string) []string {
			return where(modules, func(m string) bool { return strings.Contains(s, mark+m) })
		}
		if loaded := marked("LOADED:"); len(loaded) > 0 {
			return []string{strings.Join(loaded, ", ") + " loaded"}
		}
		open := len(marked("NOT_BLACKLISTED:"))
		return when(open > 0, fmt.Sprintf("%d not blacklisted", open))
	}),
	flaws("os_coredumps_disabled", "Core dumps disabled", "os", "medium", 10, "coredumps", warning, "Core dumps properly disabled on all nodes", func(s string) []string {
		all := lines(s)
		last := all[len(all)-1]
		switch {
		case !slices.Contains(all, "Storage=none"):
			return []string{"systemd coredump not disabled"}
		case strings.Contains(s, "LIMITS_CORE_NOT_SET"):
			return []string{"limits.conf core not set to 0"}
		}
		return when(last != "0", "suid_dumpable="+last)
	}),
	flaws("os_mount_options", "Secure mount options on /dev/shm, /tmp", "os", "medium", 10, "mount_options", warning, "Mount options properly configured on all nodes", func(s string) (found []string) {
		all := append(lines(s), "")
		judge := func(options, where string, wanted ...string) {
			if lacks := missing(options, wanted...); options != "" && options != "NOT_MOUNTED" && len(lacks) > 0 {
				found = append(found, where+" missing "+strings.Join(lacks, ","))
			}
		}
		judge(all[0], "/dev/shm", "nodev", "nosuid", "noexec")
		judge(all[1], "/tmp", "nodev", "nosuid")
		return found
	}),
	flaws("os_auto_updates", "Automatic security updates", "os", "medium", 10, "auto_updates", warning, "Automatic security updates enabled on all nodes", func(s string) []string {
		if strings.Contains(s, "NOT_INSTALLED") {
			return []string{"unattended-upgrades not installed"}
		}
		return when(strings.Contains(s, "disabled") || strings.Contains(s, "UNKNOWN"), "unattended-upgrades not enabled")
	}),
	// The marker names Intel on every node, so an AMD one never passes without
	// the package for Intel. Node has the same oddity.
	flaws("os_cpu_microcode", "CPU microcode installed", "os", "low", 5, "cpu_microcode", warning, "CPU microcode package installed on all nodes", func(s string) []string {
		names := func(maker string) bool { return strings.Contains(strings.ToLower(s), maker) }
		intel, amd := strings.Contains(s, "INTEL_INSTALLED"), strings.Contains(s, "AMD_INSTALLED")
		switch {
		case names("intel") && !intel:
			return []string{"Intel CPU, intel-microcode missing"}
		case names("amd") && !amd:
			return []string{"AMD CPU, amd64-microcode missing"}
		}
		return when(!names("intel") && !names("amd"), "no microcode package detected")
	}),
	onNodes("os_disk_encryption", "Disk encryption (LUKS/ZFS)", "os", "low", 5, "disk_encryption", func(nodes []shellNode, points int) result {
		with := len(where(nodes, func(n shellNode) bool {
			s := n.sections["disk_encryption"]
			return !strings.Contains(s, "NO_LUKS") && encrypted.MatchString(s) ||
				!strings.Contains(s, "NO_ZFS_ENC") && strings.Contains(strings.ToLower(s), "encryption") && !strings.Contains(s, "off")
		}))
		r := result{details: fmt.Sprintf("%d/%d nodes with disk encryption detected", with, len(nodes))}
		r.status, r.earned = share(with, len(nodes), 0.8, 1e-9, points, 0)
		return r
	}),
	flaws("os_sysctl_hardening", "Kernel security parameters", "os", "medium", 10, "sysctl_security", warning, "Kernel security parameters properly configured", func(s string) []string {
		all := lines(s)
		found := slices.Concat(when(at(all, 0) != "1", "dmesg_restrict"), when(at(all, 1) != "1" && at(all, 1) != "2", "kptr_restrict"), when(at(all, 2) != "0", "sysrq="+at(all, 2)),
			when(at(all, 4) != "2", "ASLR="+at(all, 4)), when(at(all, 6) != "1", "hardlinks"), when(at(all, 7) != "1", "symlinks"))
		return when(len(found) > 0, strings.Join(found, ", "))
	}),
	flaws("access_pam_faillock", "Account lockout (PAM faillock)", "os", "medium", 10, "pam_faillock", warning, "PAM account lockout configured on all nodes", func(s string) []string {
		return when(strings.Contains(s, "NOT_CONFIGURED"), "no PAM faillock/tally")
	}),
	flaws("access_password_aging", "Password aging policy", "os", "medium", 10, "password_aging", warning, "Password aging policy configured (<= 365 days) on all nodes", func(s string) []string {
		days := 99999.0
		if m := passwordAge.FindStringSubmatch(s); m != nil {
			days, _ = strconv.ParseFloat(m[1], 64)
		}
		return when(days > 365, "PASS_MAX_DAYS="+loose.Text(days))
	}),
	flaws("access_pw_quality", "Password quality enforcement", "os", "medium", 10, "pw_quality", warning, "Password quality enforcement configured on all nodes", func(s string) []string {
		if strings.Contains(s, "NOT_INSTALLED") {
			return []string{"libpam-pwquality not installed"}
		}
		return when(strings.Contains(s, "NOT_CONFIGURED"), "PAM pwquality not configured")
	}),
	flaws("access_shell_timeout", "Shell idle timeout (TMOUT)", "os", "low", 5, "shell_timeout", warning, "Shell timeout configured on all nodes", func(s string) []string {
		return when(strings.Contains(s, "NOT_SET"), "TMOUT not set")
	}),
	flaws("access_login_banner", "Login warning banner", "os", "low", 5, "login_banner", warning, "Custom login banner configured on all nodes", func(s string) []string {
		return when(strings.Contains(s, "EMPTY") || strings.Count(s, "\n") < 2, "default or empty login banner")
	}),

	flaws("ssh_strong_ciphers", "SSH strong ciphers only", "ssh", "high", 15, "sshd_config", fail, "No weak SSH ciphers detected",
		weak("ciphers", "ciphers", "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "arcfour")),
	flaws("ssh_strong_kex", "SSH strong key exchange", "ssh", "high", 15, "sshd_config", fail, "No weak key exchange algorithms detected",
		weak("kexalgorithms", "KEX", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")),
	flaws("ssh_strong_macs", "SSH strong MACs", "ssh", "medium", 10, "sshd_config", fail, "No weak MAC algorithms detected",
		weak("macs", "MACs", "hmac-md5", "hmac-sha1", "umac-64", "hmac-md5-96", "hmac-sha1-96")),
	onNodes("ssh_root_login", "SSH root login restricted", "ssh", "high", 15, "sshd_config", func(nodes []shellNode, points int) result {
		found := findFlaws(nodes, "sshd_config", func(s string) []string {
			return when(strings.EqualFold(sshOption(s, "permitrootlogin"), "yes"), "PermitRootLogin=yes")
		})
		return either(len(found) == 0, warning, points, "", "Root login restricted (no/prohibit-password) on all nodes", firstOf(found)+" — consider prohibit-password or no")
	}),
	flaws("ssh_max_auth_tries", "SSH MaxAuthTries <= 4", "ssh", "medium", 10, "sshd_config", warning, "MaxAuthTries <= 4 on all nodes", func(s string) []string {
		tries := 6.0 // the default of the SSH server
		if v := sshOption(s, "maxauthtries"); v != "" {
			tries = leading(v, 10)
		}
		return when(tries > 4, "MaxAuthTries="+loose.Text(tries))
	}),
	flaws("ssh_empty_passwords", "SSH empty passwords disabled", "ssh", "critical", 20, "sshd_config", fail, "Empty passwords disabled on all nodes", func(s string) []string {
		return when(strings.EqualFold(sshOption(s, "permitemptypasswords"), "yes"), "PermitEmptyPasswords=yes")
	}),
	flaws("ssh_idle_timeout", "SSH idle timeout configured", "ssh", "medium", 10, "sshd_config", warning, "SSH idle timeout properly configured on all nodes", func(s string) []string {
		interval, times := 0.0, 3.0
		if v := sshOption(s, "clientaliveinterval"); v != "" {
			interval = leading(v, 10)
		}
		if v := sshOption(s, "clientalivecountmax"); v != "" {
			times = leading(v, 10)
		}
		if interval == 0 {
			return []string{"ClientAliveInterval not set"}
		}
		return when(interval*times > 900, "idle timeout > 15min ("+loose.Text(interval)+"×"+loose.Text(times)+"s)")
	}),
	flaws("ssh_file_perms", "SSH file permissions", "ssh", "high", 15, "ssh_perms", fail, "SSH config and host key permissions correct", func(s string) []string {
		all := lines(s)
		found := when(leading(all[0], 8) > 0o600, "sshd_config perm "+all[0]+" (expected 600)")
		for _, line := range all[1:] {
			mode, file, _ := strings.Cut(line, " ")
			file, _, _ = strings.Cut(file, " ")
			name := "host key"
			if file != "" && !strings.HasSuffix(file, "/") {
				name = path.Base(file)
			}
			found = append(found, when(leading(mode, 8) > 0o600, name+" perm "+mode)...)
		}
		return found
	}),

	onNodes("net_ip_forward", "IP forwarding disabled", "network", "medium", 10, "sysctl_net", func(nodes []shellNode, points int) result {
		found := findFlaws(nodes, "sysctl_net", func(s string) []string { return when(lines(s)[0] == "1", "ip_forward=1") })
		if len(found) == 0 {
			return result{status: pass, earned: points, details: "IP forwarding disabled on all nodes"}
		}
		return result{status: warning, earned: 5, details: firstOf(found) + " — expected if node routes traffic"}
	}),
	flaws("net_icmp_redirects", "ICMP redirects disabled", "network", "medium", 10, "sysctl_net", warning, "ICMP redirects properly disabled", func(s string) []string {
		return append(kernelValue(1, "accept_redirects.all", "0")(s), kernelValue(9, "send_redirects.all", "0")(s)...)
	}),
	flaws("net_source_routing", "Source routing disabled", "network", "medium", 10, "sysctl_net", fail, "Source routing disabled on all nodes", kernelValue(4, "source_route.all", "0")),
	flaws("net_syn_cookies", "TCP SYN cookies enabled", "network", "medium", 10, "sysctl_net", fail, "SYN cookies enabled on all nodes", kernelValue(6, "tcp_syncookies", "1")),
	flaws("net_rp_filter", "Reverse path filtering enabled", "network", "medium", 10, "sysctl_net", fail, "Reverse path filtering enabled on all nodes", kernelValue(7, "rp_filter.all", "1", "2")),

	flaws("svc_unnecessary_disabled", "Unnecessary services disabled", "services", "low", 5, "services", warning, "No unnecessary services running (bluetooth, cups, avahi)", func(s string) []string {
		running := where([]string{"bluetooth", "cups", "avahi-daemon"}, func(service string) bool {
			before, _, found := strings.Cut(s, "---"+service+"---")
			return found && schema.Trim(before[strings.LastIndexByte(before, '\n')+1:]) == "active"
		})
		return when(len(running) > 0, strings.Join(running, ", ")+" running")
	}),
	flaws("svc_apparmor", "AppArmor enabled", "services", "medium", 10, "apparmor", warning, "AppArmor active on all nodes", func(s string) []string {
		state := lines(s)[0]
		if state == "" {
			state = "not active"
		}
		return when(state != "active", "AppArmor "+state)
	}),
	flaws("svc_auditd", "Audit daemon installed and running", "services", "medium", 10, "auditd", warning, "auditd installed and running on all nodes", daemon("auditd")),
	flaws("svc_ntp_sync", "NTP time synchronization", "services", "medium", 10, "ntp", fail, "Time synchronization active on all nodes", func(s string) []string {
		// An inactive service has "active" in it too. Node has the same oddity.
		return when(!strings.Contains(s, "NTPSynchronized=yes") && !strings.Contains(s, "active"), "NTP not synchronized")
	}),
	flaws("svc_fail2ban", "Fail2Ban installed and running", "services", "medium", 10, "fail2ban", warning, "Fail2Ban active on all nodes", daemon("fail2ban")),

	flaws("fs_permissions", "Critical file permissions", "filesystem", "high", 15, "file_perms", fail, "File permissions correct on /etc/passwd, shadow, group, gshadow", func(s string) (found []string) {
		all := lines(s)
		for i, file := range ownedFiles[:min(len(ownedFiles), len(all))] {
			if all[i] == "UNKNOWN" {
				continue
			}
			parts := strings.Split(all[i], " ")
			owner := at(parts, 1)
			found = append(found, when(leading(parts[0], 8) > float64(file.most), fmt.Sprintf("%s perm %s (expected <= %o)", file.path, parts[0], file.most))...)
			found = append(found, when(owner != "root", file.path+" owner "+owner+" (expected root)")...)
		}
		return found
	}),
	onNodes("fs_suid_audit", "SUID/SGID files audit", "filesystem", "medium", 10, "suid_files", func(nodes []shellNode, points int) result {
		var found []string
		total := 0.0
		for _, n := range nodes {
			count := counted(n.sections["suid_files"])
			total += count
			found = append(found, n.name+": "+loose.Text(count)+" SUID/SGID files")
		}
		r := result{status: fail, details: firstOf(found)}
		switch each := total / float64(len(nodes)); {
		case each <= 40: // a usual Debian has 20 to 40
			r.status, r.earned = pass, points
			return r
		case each <= 60:
			r.status, r.earned = warning, 5
		case math.IsNaN(each):
			return r
		}
		r.details += " — review and remove unnecessary SUID binaries"
		return r
	}),
	onNodes("fs_world_writable", "No world-writable files", "filesystem", "medium", 10, "world_writable", func(nodes []shellNode, points int) result {
		var found []string
		total := 0.0
		for _, n := range nodes {
			count := counted(n.sections["world_writable"])
			total += count
			found = append(found, when(count > 0, n.name+": "+loose.Text(count)+" world-writable files")...)
		}
		return either(total == 0, warning, points, "", "No world-writable files found outside /tmp", firstOf(found))
	}),
	flaws("fs_integrity", "File integrity monitoring", "filesystem", "medium", 10, "integrity", warning, "File integrity monitoring installed on all nodes", func(s string) []string {
		return when(!strings.Contains(s, "AIDE_INSTALLED") && !strings.Contains(s, "DEBSUMS_INSTALLED"), "no integrity tool (AIDE/debsums)")
	}),

	flaws("log_journald_persistent", "Journald persistent storage", "logging", "medium", 10, "journald", warning, "Journald configured for persistent storage on all nodes", func(s string) []string {
		if strings.Contains(s, "Storage=persistent") {
			return nil
		}
		for line := range strings.SplitSeq(s, "\n") {
			if strings.HasPrefix(line, "Storage=") {
				return []string{line}
			}
		}
		return []string{"Storage not set (default: auto)"}
	}),
	flaws("log_syslog_forwarding", "Syslog remote forwarding", "logging", "medium", 10, "syslog_forwarding", warning, "Remote syslog forwarding configured on all nodes", func(s string) []string {
		return when(strings.Contains(s, "NO_FORWARDING"), "no remote syslog")
	}),
	flaws("log_file_permissions", "Log file permissions", "logging", "low", 5, "log_perms", warning, "Log file permissions properly restricted", func(s string) []string {
		all := append(lines(s), "")
		open := leading(all[1], 10)
		return append(when(leading(all[0], 8) > 0o755, "/var/log perm "+all[0]), when(open > 5, loose.Text(open)+" world-readable log files")...)
	}),
}

// daemon judges a service that must be installed and run.
func daemon(name string) func(string) []string {
	return func(s string) []string {
		if strings.Contains(s, "NOT_INSTALLED") {
			return []string{name + " not installed"}
		}
		return when(strings.Contains(s, "inactive"), name+" not running")
	}
}

// counted reads the number in front of a list of files.
func counted(section string) float64 {
	number, _, _ := strings.Cut(section, "---")
	if number = schema.Trim(number); number == "" {
		return 0
	}
	return leading(number, 10)
}
