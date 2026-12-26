package balancers

import "regexp"

// The scripts that the machines run, through sh. Each has a name, which stands in the log
// of the node. What differs from one time to the next is an argument, and never a part of
// a script. No argument is a secret.

// script is one task.
type script struct{ name, text string }

func (s script) command(args ...string) []string {
	return append([]string{"sh", "-c", s.text, s.name}, args...)
}

// How a script says no.
const (
	exitRefused = 10 // the program does not take the file. Nothing has changed
	exitKept    = 11 // the program did not load the file. The one before runs again
	exitBusy    = 12 // another script changes this machine
)

const (
	// asks talks to HAProxy.
	asksHAProxy = `s=/run/haproxy/admin.sock; ask() { echo "$1" | socat -t5 - "UNIX-CONNECT:$s" 2>/dev/null; }; runs() { ask "show info" | sed -n 's/^description: *//p'; }
`
	// alone keeps two scripts from changing a machine at once, such as one whose answer
	// was lost and the next one.
	alone = `exec 9>/run/pxc.lock; flock -n 9 || { echo "another change is going on" >&2; exit 12; }
`
)

var (
	// prepareScript brings a machine with the four packages to where the files can come:
	// a folder for root, the settings of the kernel, and cards that are on. Nobody signs
	// in to these machines, and port 22 belongs to the tenant.
	prepareScript = script{"pxc-prepare", `set -e
` + alone + `umask 022
mkdir -p /etc/haproxy/pxc; chown 0:0 /etc/haproxy/pxc; chmod 0700 /etc/haproxy/pxc
[ -s /etc/haproxy/pxc/state ] || echo 1 > /etc/haproxy/pxc/state
cat > /etc/sysctl.d/90-pxc.conf <<'EOF'
# HAProxy listens on the public address also while the other machine has it.
net.ipv4.ip_nonlocal_bind = 1
net.ipv4.ip_forward = 0
# A card answers only for its own addresses.
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
cat > /etc/systemd/system/pxc-cards.service <<'EOF'
[Unit]
Description=Switch on the network cards that nobody else looks after
Before=keepalived.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for c in /sys/class/net/e*; do ip link set dev "$${c##*/}" up; done'

[Install]
WantedBy=multi-user.target
EOF
sysctl -e -q -p /etc/sysctl.d/90-pxc.conf
systemctl daemon-reload
systemctl -q enable haproxy keepalived pxc-cards
systemctl restart pxc-cards
for u in ssh.socket ssh.service; do systemctl -q disable --now $u 2>/dev/null || true; done
`}

	// cardsScript lists the network cards with their hardware addresses.
	cardsScript = script{"pxc-cards", `for c in /sys/class/net/*; do [ -e "$c/address" ] && echo "${c##*/} $(cat "$c/address")"; done; exit 0`}

	// applyScript lets HAProxy take over new.cfg, whose SHA-256 is $1. systemd calls a
	// reload done that HAProxy gave up, so HAProxy itself is asked what it runs.
	applyScript = script{"pxc-apply", alone + `d=/etc/haproxy/pxc; c=/etc/haproxy/haproxy.cfg
` + asksHAProxy + `said=$(haproxy -c -f "$d/new.cfg" 2>&1) || { printf '%s\n' "$said" >&2; rm -f "$d/new.cfg"; exit 10; }
ask "show servers state" > "$d/state.new"; [ -s "$d/state.new" ] || echo 1 > "$d/state.new"
mv -f "$d/state.new" "$d/state"
rm -f "$d/old.cfg"; [ ! -e "$c" ] || cp -p "$c" "$d/old.cfg" || exit 1
mv -fT "$d/new.cfg" "$c" || exit 1
systemctl reload-or-restart haproxy >/dev/null 2>&1
i=0; while [ $i -lt 20 ]; do [ "$(runs)" = "pxc-$1" ] && { rm -f "$d/old.cfg"; exit 0; }; i=$((i+1)); sleep 0.5; done
if [ -e "$d/old.cfg" ]; then mv -fT "$d/old.cfg" "$c"; else rm -f "$c"; fi
systemctl reload-or-restart haproxy >/dev/null 2>&1
echo "HAProxy did not load the new file, so the one before is back" >&2; exit 11
`}

	// aliveScript lets keepalived take over new.conf.
	aliveScript = script{"pxc-alive", alone + `n=/etc/haproxy/pxc/new.conf; k=/etc/keepalived/keepalived.conf
said=$(keepalived -t -f "$n" 2>&1) || { printf '%s\n' "$said" >&2; rm -f "$n"; exit 10; }
if cmp -s "$n" "$k" && systemctl -q is-active keepalived; then rm -f "$n"; exit 0; fi
mv -fT "$n" "$k" || exit 1
systemctl reload-or-restart keepalived && systemctl -q is-active keepalived && exit 0
echo "keepalived does not run" >&2; exit 11
`}

	// restScript lets the other machine have the public address, also after a restart of
	// this one. riseScript takes that back.
	restScript = script{"pxc-rest", alone + `systemctl -q disable --now keepalived
systemctl -q is-active keepalived || exit 0
echo "keepalived does not stop" >&2; exit 1
`}
	riseScript = script{"pxc-rise", alone + `systemctl -q enable --now keepalived
systemctl -q is-active keepalived && exit 0
echo "keepalived does not start" >&2; exit 1
`}

	// lookScript only reads. $1 is the public address.
	lookScript = script{"pxc-look", asksHAProxy + `sum() { if [ -f "$1" ]; then sha256sum < "$1" | cut -d' ' -f1; else echo -; fi; }
echo "file $(sum /etc/haproxy/haproxy.cfg)"
echo "alive $(sum /etc/keepalived/keepalived.conf) $(systemctl is-active keepalived)"
for f in /etc/haproxy/pxc/*.pem; do [ ! -e "$f" ] || echo "pem $(basename "$f" .pem) $(sum "$f")"; done
echo "runs $(runs)"
if ip -4 -o addr show to "$1" | grep -q .; then echo "holds yes"; else echo "holds no"; fi
ask "show stat -1 4 -1" | cut -d, -f1,2,18,37,38 | sed -n 's/^to-/stat to-/p'
`}

	// tidyScript deletes the certificates that are not named.
	tidyScript = script{"pxc-tidy", alone + `for f in /etc/haproxy/pxc/*.pem; do
[ -e "$f" ] || continue; n=$(basename "$f" .pem); keep=
for k in "$@"; do [ "$k" != "$n" ] || keep=1; done
[ -n "$keep" ] || rm -f "$f"; done
`}

	// readyScript says whether the first start of a template is over and has brought the
	// four packages.
	readyScript = script{"pxc-ready", `s=$(cloud-init status 2>/dev/null | sed -n 's/^status: *//p')
case "$s" in done|error|disabled|degraded*) ;; *) echo waits; exit 0 ;; esac
m=; for p in haproxy keepalived socat qemu-guest-agent; do dpkg -s $p >/dev/null 2>&1 || m="$m $p"; done
[ -n "$m" ] || { echo ready; exit 0; }
echo "these packages are missing:$m" >&2; tail -n 5 /var/log/cloud-init-output.log >&2; exit 10
`}

	versionsScript = script{"pxc-versions", `dpkg-query -W -f '${Package} ${Version}\n' haproxy keepalived socat qemu-guest-agent || exit 1
. /etc/os-release; echo "system $VERSION_ID"
`}

	// tryScript lets HAProxy and keepalived read a file of every kind. keepalived wants
	// the cards of its file to be there.
	tryScript = script{"pxc-try", alone + `cd /etc/haproxy/pxc || exit 1
trap 'rm -f try-*.cfg try.conf; ip link del pxca 2>/dev/null' EXIT
n=0; for f in try-*.cfg; do said=$(haproxy -c -f "$f" 2>&1) || { printf 'HAProxy does not take %s: %s\n' "$f" "$said" >&2; exit 10; }; n=$((n+1)); done
[ $n -ge 5 ] || exit 1
ip link add pxca type veth peer name pxcb || exit 1
said=$(keepalived -t -f try.conf 2>&1) || { printf 'keepalived does not take its file: %s\n' "$said" >&2; exit 10; }
exit 0
`}

	// sealScript makes a machine ready to be cloned. Nobody can sign in to it or its
	// clones, nothing updates them behind our back, and what belonged to its first start
	// goes. It looks again at the end, because the clones stand on the internet.
	sealScript = script{"pxc-seal", `set -e
` + alone + `for u in haproxy keepalived; do systemctl -q disable --now $u; done
for u in ssh.socket ssh.service apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service; do systemctl -q disable --now $u 2>/dev/null || true; systemctl -q mask $u; done
sed -i 's/^\([^:]*\):[^:]*:/\1:!*:/' /etc/shadow
cut -d: -f6 /etc/passwd | sort -u | while read -r h; do rm -f "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; done
rm -f /etc/ssh/ssh_host_* /etc/apt/apt.conf.d/90cloud-init-aptproxy /etc/netplan/50-cloud-init.yaml /var/lib/systemd/random-seed
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /var/log/journal/*
cat > /etc/cloud/cloud.cfg.d/99-pxc.cfg <<'EOF'
# Clones get an address and a name from cloud-init, and nothing else.
package_update: false
package_upgrade: false
ssh_deletekeys: false
ssh_genkeytypes: []
EOF
cloud-init clean --logs --machine-id
open=$(awk -F: '$2 !~ /^[!*]/ { print $1 }' /etc/shadow)
[ -z "$open" ] || { echo "these accounts still have a password: $open" >&2; exit 10; }
sync
`}
)

var descriptionForm = regexp.MustCompile(`^pxc-([0-9a-f]{64})$`)
