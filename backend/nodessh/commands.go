package nodessh

import "strings"

// Commands without a variable part.
const (
	SensorsCommand       = "grep -H . /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp*_label /sys/class/hwmon/hwmon*/temp*_input 2>/dev/null || true"
	SSHFSCheckCommand    = "which sshfs"
	HostnameCommand      = "hostname"
	ShortHostnameCommand = "hostname -s"
	EchoOKCommand        = "echo ok"
)

// Both files are under /var/log because /tmp does not survive a reboot.
const (
	upgradeStatusFile = "/var/log/proxcenter-upgrade.status"
	upgradeLogFile    = "/var/log/proxcenter-upgrade.log"

	// env sets DEBIAN_FRONTEND inside the command the sudoers rule pins.
	// Keeping the caller's value would let it run code as root.
	aptDistUpgrade = "env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade"

	// Proxmox never creates reboot-required, so a newer installed kernel counts
	// too. No single quotes: it goes inside a quoted script.
	rebootRequired = `{ test -f /var/run/reboot-required || { L=$(ls /boot/vmlinuz-* 2>/dev/null | sed "s|^/boot/vmlinuz-||" | sort -V | tail -n 1); [ -n "$L" ] && [ "$L" != "$(uname -r)" ]; }; }`
)

// sudoMark stands before each program that needs root. The runner replaces it.
// Its NUL bytes make a mark that was missed fail instead of running.
const sudoMark = "\x00sudo\x00"

// AsRoot marks one program, with its arguments, as needing root. The rest of
// the command runs as the SSH account.
func AsRoot(command string) string { return sudoMark + command }

func resolveSudo(command string, useSudo bool) string {
	prefix := ""
	if useSudo {
		prefix = "sudo -n "
	}
	return strings.ReplaceAll(command, sudoMark, prefix)
}

// The builders below check their arguments. Node leaves that to each caller.

// UnlockCommand releases a stuck lock of a guest. kind is "qemu" or "lxc".
func UnlockCommand(kind, vmid string) (string, error) {
	id, err := VMID(vmid)
	if err != nil {
		return "", err
	}
	if kind == "lxc" {
		return AsRoot("pct unlock " + id), nil
	}
	return AsRoot("qm unlock " + id), nil
}

// MaintenanceCommand turns high availability maintenance of a node on or off.
func MaintenanceCommand(enable bool, node string) (string, error) {
	node, err := NodeName(node)
	if err != nil {
		return "", err
	}
	action := "disable"
	if enable {
		action = "enable"
	}
	return AsRoot("ha-manager crm-command node-maintenance " + action + " " + node), nil
}

// ScreenshotCommand prints a picture of a VM's screen in base64. QEMU writes
// the file as root, so root must also read and remove it.
func ScreenshotCommand(vmid string) (string, error) {
	id, err := VMID(vmid)
	if err != nil {
		return "", err
	}
	file := "/tmp/pxc-screen-" + id + ".ppm"
	return "trap '" + AsRoot("rm -f "+file) + "' EXIT; " +
		AsRoot("pvesh create /nodes/localhost/qemu/"+id+"/monitor --command 'screendump "+file+"'") + " > /dev/null 2>&1 && " +
		AsRoot("base64 -w0 "+file), nil
}

// PackagesCommand prints the name of the machine, the release of Debian, and a
// line for each package: its state, name, source and the version of the source.
// It only reads, and needs no root.
const PackagesCommand = `hostname -s; . /etc/os-release; echo "$VERSION_CODENAME"; dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${source:Package}|${source:Version}\n'`

// CardsCommand prints a line for each graphics card that the NVIDIA driver of
// the machine holds. It only reads, needs no root, and has no word that a shell
// would change, so it runs in guests too.
const CardsCommand = "nvidia-smi --query-gpu=pci.bus_id,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit --format=csv,noheader,nounits"

// ServerCommand prints the version of Proxmox Backup Server on the machine and
// for how many seconds it has run. It fails on any other machine.
const ServerCommand = `dpkg-query -W -f='${Version}\n' proxmox-backup-server && cat /proc/uptime`

// GuestsCommand lists the units of the guests that run on the node: 100.scope of a
// machine and pve-container@101.service of a container. It only reads, and needs
// no root.
const GuestsCommand = `systemctl list-units --plain --no-legend --no-pager --state=active,activating,deactivating '[1-9]*.scope' 'pve-container@*.service'`

// RebootCommand reboots the node one second after the session has closed.
func RebootCommand() string {
	return "nohup bash -c 'sleep 1 && " + AsRoot("reboot") + "' > /dev/null 2>&1 &"
}

func setUpgradeStatus(status string) string {
	return "echo " + status + " | " + AsRoot("tee "+upgradeStatusFile) + " > /dev/null"
}

// UpgradeCommand starts the package upgrade of a node in the background. Only
// a successful run may reboot. RUNNING is written first, so a poll never reads
// the result of an earlier run.
func UpgradeCommand(autoReboot bool) string {
	done := setUpgradeStatus("COMPLETED")
	if autoReboot {
		done = "if " + rebootRequired + "; then " + setUpgradeStatus("REBOOTING") + "; sleep 2; " + AsRoot("reboot") + " || " + done + "; else " + done + "; fi"
	}
	return setUpgradeStatus("RUNNING") + "; " + AsRoot("rm -f "+upgradeLogFile) + "; nohup bash -c '\n" +
		"set -o pipefail; export DEBIAN_FRONTEND=noninteractive\n" +
		"(" + AsRoot("apt-get update") + " 2>&1 && " + AsRoot(aptDistUpgrade) + " 2>&1) 2>&1 | " + AsRoot("tee -a "+upgradeLogFile) + " > /dev/null\n" +
		"if [ $? -eq 0 ]; then " + done + "; else " + setUpgradeStatus("FAILED") + "; fi\n" +
		"' > /dev/null 2>&1 &"
}

// UpgradeStatusCommand prints the status, the log and whether a reboot is
// needed, with a separator between them. REBOOTING is the last thing a run
// writes before it reboots, so once the node is back it means COMPLETED.
func UpgradeStatusCommand() string {
	return "S=$(cat " + upgradeStatusFile + ` 2>/dev/null || echo UNKNOWN); if [ "$S" = REBOOTING ] && [ $(( $(date +%s) - $(stat -c %Y ` + upgradeStatusFile +
		`) )) -gt $(cut -d. -f1 /proc/uptime) ]; then S=COMPLETED; fi; echo "$S"; echo '---SEPARATOR---'; cat ` + upgradeLogFile +
		" 2>/dev/null; echo '---SEPARATOR---'; if " + rebootRequired + "; then echo YES; else echo NO; fi"
}
