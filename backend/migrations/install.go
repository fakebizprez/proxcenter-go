package migrations

import (
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Software for migrations is installed on a node as root. That takes
// node.manage on the node, leaves an audit row, and first makes sure which
// machine answers. A file from the internet is checked against the checksum
// here or in openvddk.sh, except the driver image, whose publisher has none.

// proxy is the HTTP proxy set in the options of the cluster, which Proxmox
// itself uses for apt.
type proxy struct {
	url    string // with the password, encoded so that a shell takes it as it is
	shown  string
	secret bool // there is a user or a password in url
}

var (
	proxyURL  = regexp.MustCompile(`^http://[A-Za-z0-9._~%:@\[\]-]+$`)
	proxyHost = regexp.MustCompile(`^(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|[0-9A-Fa-f:.]+)$`)
)

// encodeUser encodes everything a shell or a URL could take for something else.
func encodeUser(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~-", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// proxyOf reads the setting, and takes one that cannot be used for none.
func proxyOf(raw string) proxy {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || !proxyHost.MatchString(u.Hostname()) {
		return proxy{}
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	// curl takes 1080 when the port is not named, and Proxmox takes 80.
	p := proxy{shown: "http://" + host + ":" + cmp.Or(u.Port(), "80")}
	p.url = p.shown
	if user := u.User.Username(); u.User.String() != "" {
		login := encodeUser(user)
		if password, _ := u.User.Password(); password != "" {
			login += ":" + encodeUser(password)
		}
		p.url, p.secret = strings.Replace(p.shown, "http://", "http://"+login+"@", 1), true
	}
	if !proxyURL.MatchString(p.url) {
		return proxy{}
	}
	return p
}

// readProxy returns no proxy when the options cannot be read. The download then
// goes out directly, and says what to do when it fails.
func readProxy(c *api.Call, conn proxmox.Connection) proxy {
	options, err := proxmox.Get[struct {
		Proxy any `json:"http_proxy"`
	}](c.Context(), c.Proxmox, conn, "/cluster/options")
	raw, _ := options.Proxy.(string)
	p := proxyOf(raw)
	if err != nil || raw != "" && p.url == "" {
		c.Log.Warn("downloads do not use the HTTP proxy of the cluster, which cannot be read or used", "connection", conn.ID, "error", err)
	}
	return p
}

// exports makes a script use the proxy. A password comes in as input, because
// everyone on the node can read the command.
func (p proxy) exports() (script, input string) {
	switch {
	case p.url == "":
		return "", ""
	case p.secret:
		return `IFS= read -r http_proxy; export http_proxy https_proxy="$http_proxy"; `, p.url + "\n"
	}
	return "export http_proxy=" + p.url + " https_proxy=" + p.url + "; ", ""
}

// hide takes the password out of what a script printed.
func (p proxy) hide(text string) string {
	if !p.secret {
		return text
	}
	return strings.ReplaceAll(text, p.url, p.shown)
}

func (p proxy) route() string {
	if p.url == "" {
		return ""
	}
	return " (downloads went through the Proxmox HTTP proxy " + p.shown + ")"
}

// download is a file a script takes from the internet, or from /root or
// /var/tmp, where an operator put it on a node without a way out.
type download struct{ file, url, sum string }

// fetch puts a file at a path, which is a word of the shell.
func (d download) fetch(to string) string {
	return `( S=""; for f in /root/` + d.file + ` /var/tmp/` + d.file + `; do if [ -f "$f" ]; then S="$f"; break; fi; done; ` +
		`if [ -n "$S" ]; then cp "$S" ` + to + `; echo "` + d.sum + `  "` + to + ` | sha256sum -c --quiet - >/dev/null 2>&1 || { rm -f ` + to + `; echo "proxcenter: $S does not match the SHA-256 ProxCenter pins for ` + d.file + ` (` + d.sum + `)." >&2; exit 1; }; ` +
		`else curl -fsSL --retry 3 -o ` + to + ` ` + d.url + ` || { echo "proxcenter: Could not download ` + d.file + ` from ` + d.url + `. On a node without direct Internet access, declare its proxy in Datacenter > Options > HTTP proxy, or copy ` + d.file + ` to /root/ on the node, then try again." >&2; exit 1; }; fi )`
}

var (
	// virt-v2v needs rhsrvany.exe for Windows, and Debian does not ship it.
	windowsService = download{"mingw32-srvany-1.1-4.fc38.noarch.rpm", "https://kojipkgs.fedoraproject.org/packages/mingw-srvany/1.1/4.fc38/noarch/mingw32-srvany-1.1-4.fc38.noarch.rpm", "7f2367d1348648175b7fd3db1c2ed6b9289ade3e4b467bf777b220beb82ec2fd"}
	// Without it libguestfs finds no system on a Windows with Compact OS.
	pluginSource = download{"ntfs-3g-system-compression-1.1.tar.gz", "https://github.com/ebiggers/ntfs-3g-system-compression/archive/refs/tags/v1.1.tar.gz", "ac18aa1ccb926c8acbf8093084547bf11feae90c19541eef21116bab81973108"}
	// virt-v2v of Debian 13 with support for Windows Server 2025.
	backport = download{"virt-v2v_2.6.0-1+deb13u1.proxcenter1_amd64.deb", "https://github.com/adminsyspro/virt-v2v-pve/releases/download/v2.6.0-proxcenter1/virt-v2v_2.6.0-1%2Bdeb13u1.proxcenter1_amd64.deb", "ad36ad2c1403eef2cfbc559a0821e1a0088e4873706d6917e92958404d648bcd"}
)

// backportScript never fails, so that the rest of an installation counts.
var backportScript = `if ` + backportFits + `; then T=$(mktemp -d); if ` + backport.fetch(`"$T/virt-v2v.deb"`) +
	` && echo '` + backport.sum + `  '"$T/virt-v2v.deb" | sha256sum -c --quiet && apt-get install -y "$T/virt-v2v.deb"; ` +
	`then echo "virt-v2v ` + backportVersion + ` installed (Windows Server 2025 support)"; ` +
	`else echo "WARNING: virt-v2v ` + backportVersion + ` (Windows Server 2025 support) could not be installed from ` + backport.url + `"; fi; rm -rf "$T"; fi`

var pluginScript = `set -eo pipefail; PLUGIN=$( (ls /usr/lib/*/ntfs-3g/` + pluginSO + ` 2>/dev/null || true) | head -1); ` +
	`if [ -z "$PLUGIN" ]; then ` +
	`  apt-get install -y build-essential pkg-config ntfs-3g-dev autoconf automake libtool curl; ` +
	`  LIBDIR=$( (strings $(command -v ntfs-3g) | grep ntfs-plugin || true) | head -1 | sed 's@/ntfs-3g/.*@@'); ` +
	`  [ -n "$LIBDIR" ] || LIBDIR=/usr/lib/x86_64-linux-gnu; ` +
	`  TMPDIR=$(mktemp -d);   cd "$TMPDIR"; ` +
	`  ` + pluginSource.fetch("plugin.tar.gz") + `;   tar xzf plugin.tar.gz;   cd ntfs-3g-system-compression-*; ` +
	`  autoreconf -i && ./configure --libdir="$LIBDIR" && make && make install; ` +
	`  cd /; rm -rf "$TMPDIR"; ` +
	`  PLUGIN="$LIBDIR/ntfs-3g/` + pluginSO + `"; fi; ` +
	`SD=$( (ls -d /usr/lib/*/guestfs/supermin.d 2>/dev/null || true) | head -1); ` +
	`[ -n "$SD" ] || { echo "libguestfs supermin.d not found (is guestfs-tools installed?)" >&2; exit 1; }; ` +
	`if [ ! -f "$SD/` + pluginTar + `" ]; then   tar czf "$SD/` + pluginTar + `" -C / "${PLUGIN#/}"; ` +
	`  rm -rf /var/tmp/.guestfs-*/appliance.d; fi; echo installed`

// toolScript installs virt-v2v and what it needs. "apt-get update" may fail on
// a node without a subscription, although the packages come from Debian.
var toolScript = `set -eo pipefail; apt-get update -qq || true; apt-get install -y virt-v2v pv nbdkit libnbd-bin guestfs-tools ovmf rpm2cpio cpio wget; ` +
	`if [ ! -f /usr/share/virt-tools/rhsrvany.exe ] && [ ! -f /usr/share/virt-tools/pvvxsvc.exe ]; then ` +
	`  TMPDIR=$(mktemp -d);   cd "$TMPDIR"; ` +
	`  ` + windowsService.fetch("srvany.rpm") + `;   rpm2cpio srvany.rpm | cpio -idm --quiet;   mkdir -p /usr/share/virt-tools; ` +
	`  cp ./usr/i686-w64-mingw32/sys-root/mingw/bin/*.exe /usr/share/virt-tools/;   cd /; rm -rf "$TMPDIR"; fi; ` +
	pluginScript + `; ` + backportScript

const (
	driverURL  = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso"
	driverExit = "/tmp/.virtio-win-download.exit" // has the exit code once the download ended
	driverSize = 700 << 20                        // about
)

// PluginCheck prints "yes" on a node whose libguestfs reads a Windows with
// Compact OS.
const PluginCheck = pluginCheck

// InstallPlugin is the command that makes it so, with its input. hide takes the
// password of a proxy out of what it prints.
func InstallPlugin(c *api.Call, conn proxmox.Connection) (line, input string, hide func(string) string) {
	p := readProxy(c, conn)
	exports, input := p.exports()
	return bash(exports + pluginScript), input, p.hide
}

func bash(script string) string { return "bash -c " + nodessh.Quote(script) }

// change runs a script that changes the node. It goes on when the caller
// leaves, because half an installation is worse than one nobody waits for.
func (n node) change(p proxy, within time.Duration, script func(exports string) string) (nodessh.Result, error) {
	err := n.SSH.VerifyTarget(n.Context(), n.ssh(), n.name, n.at)
	if other := (*nodessh.WrongTargetError)(nil); errors.As(err, &other) {
		return nodessh.Result{}, api.Refuse(other.Status, other.Message)
	}
	if err != nil {
		return nodessh.Result{}, err
	}
	exports, input := p.exports()
	r, err := n.SSH.Run(context.WithoutCancel(n.Context()), n.conn.ID, n.at, nodessh.Command{Op: n.op, Line: script(exports), Stdin: input, Timeout: within})
	r.Output, r.Error = p.hide(r.Output), p.hide(r.Error)
	return r, err
}

func mayInstall(c *api.Call, t target) error {
	return c.Can("node.manage", authz.Node(t.conn.ID, t.node))
}

// install runs one of the installations of the preflight and answers with what
// the script printed.
func install(c *api.Call, t target, action string) error {
	r, err := installed(c, t, action)
	row := audit.Entry{Action: "run", Category: "migration", ResourceType: "node_packages", ResourceID: t.conn.ID + ":" + t.node, Details: object{"action": action, "connectionId": t.conn.ID, "node": t.node}, Status: "success"}
	switch refusal := (*api.Refusal)(nil); {
	case errors.As(err, &refusal):
		row.Status, row.Error = "failure", refusal.Error()
	case err != nil:
		row.Status, row.Error = "failure", "the server failed"
	case !r.Success:
		row.Status, row.Error = "failure", failureIn(r)
	}
	if _, failed := c.Audit.Record(c.Context(), row); failed != nil {
		err = cmp.Or(err, failed)
	}
	if err != nil {
		return err
	}
	answer := object{"success": r.Success, "output": r.Output}
	if r.Error != "" {
		answer["error"] = r.Error
	}
	if r.HostKey != nil {
		answer["hostKey"] = r.HostKey
	}
	if r.Code != "" {
		answer["code"] = r.Code
	}
	return c.JSON(http.StatusOK, answer)
}

func installed(c *api.Call, t target, action string) (nodessh.Result, error) {
	if err := mayInstall(c, t); err != nil {
		return nodessh.Result{}, err
	}
	n, err := toolNode(c, t.conn, t.node)
	if err != nil {
		return nodessh.Result{}, err
	}
	p := readProxy(c, t.conn)
	switch action {
	case "install":
		return n.change(p, 20*time.Minute, func(exports string) string { return bash(exports + toolScript) })
	case "install-virt-v2v-backport":
		return n.change(p, 10*time.Minute, func(exports string) string {
			return bash(exports + backportScript + `; grep -aqF ` + newWindows + ` /usr/bin/virt-v2v-in-place`)
		})
	}
	// The download goes on in the background, and downloadProgress watches it.
	return n.change(p, 0, func(exports string) string {
		before, inside := "", exports
		if p.secret {
			before, inside = exports, ""
		}
		return before + `rm -f ` + driverExit + ` ` + driverISO + ` && mkdir -p /usr/share/virtio-win && nohup bash -c "` + inside + `curl -fL -o ` + driverISO + ` ` + driverURL +
			`; rc=\$?; [ \$rc -eq 0 ] || rm -f ` + driverISO + `; echo \$rc > ` + driverExit + `" > /dev/null 2>&1 & echo $!`
	})
}

// downloadProgress looks at the download of the drivers. Its end is told once,
// because the mark of it is removed.
func downloadProgress(c *api.Call, t target) (any, error) {
	if err := mayInstall(c, t); err != nil {
		return nil, err
	}
	n, err := toolNode(c, t.conn, t.node)
	if err != nil {
		return nil, err
	}
	exit, err := n.run(c.Context(), "cat "+driverExit+" 2>/dev/null || echo RUNNING", 0)
	if err != nil {
		return nil, err
	}
	stat, err := n.run(c.Context(), "stat -c '%s' "+driverISO+" 2>/dev/null || echo 0", 0)
	if err != nil {
		return nil, err
	}
	size, _ := whole(stat.Output)
	answer := object{"downloading": true, "sizeBytes": size, "expectedBytes": driverSize, "percent": min(99, loose.Round(size/driverSize*100, 0)), "done": false}
	code := cmp.Or(strings.TrimSpace(exit.Output), "RUNNING")
	if code == "RUNNING" {
		return answer, nil
	}
	if _, err := n.run(c.Context(), "rm -f "+driverExit, 0); err != nil {
		return nil, err
	}
	answer["downloading"], answer["done"], answer["percent"] = false, true, 100
	if code != "0" || size == 0 {
		answer["percent"], answer["error"] = 0, "curl exit "+code
	}
	return answer, nil
}

//go:embed openvddk.sh
var kitScript string

var ownReason = regexp.MustCompile(`^proxcenter: (.+)$`)

// failureIn picks what an operator must read from the output of a script: its
// own reasons, or else the last lines without the warnings of apt.
func failureIn(r nodessh.Result) string {
	var reasons, lines []string
	for line := range strings.SplitSeq(r.Error+"\n"+r.Output, "\n") {
		if m := ownReason.FindStringSubmatch(strings.TrimSpace(line)); m != nil && !slices.Contains(reasons, m[1]) {
			reasons = append(reasons, m[1])
		}
		if line = strings.TrimRight(line, " \t\r"); line != "" && !strings.HasPrefix(line, "W: ") {
			lines = append(lines, line)
		}
	}
	if reasons != nil {
		return strings.Join(reasons, " ")
	}
	text := []rune(strings.Join(lines[max(0, len(lines)-12):], "\n"))
	return cmp.Or(string(text[max(0, len(text)-1500):]), "no output")
}

// setUp prepares a node for warm migrations from VMware and says whether it is
// ready then.
func setUp(c *api.Call) error {
	t, err := targetOf(c)
	if err != nil {
		return err
	}
	if err := mayInstall(c, t); err != nil {
		return err
	}
	folder := t.String("vddkLibdir")
	if v := t.Object["vddkLibdir"]; v != nil && folder == "" && v != "" {
		return bad("vddkLibdir must be a text")
	}
	if folder = strings.TrimRight(folder, "/"); folder != "" && folder != kitFolder {
		return api.Refuse(http.StatusInternalServerError, fmt.Sprintf(`"Prepare this node" installs OpenVDDK in %s only, not in %s.`, kitFolder, folder))
	}
	n, err := runNode(c, t.conn, t.node)
	if err != nil {
		return err
	}
	p := readProxy(c, t.conn)
	r, err := n.change(p, 15*time.Minute, func(exports string) string { return bash(exports + strings.TrimSuffix(kitScript, "\n")) })
	if err != nil {
		return err
	}
	if !r.Success {
		return api.Refuse(http.StatusInternalServerError, fmt.Sprintf("Warm-migration node provisioning failed on %s (%s): %s%s", t.node, n.at, failureIn(r), p.route()))
	}
	ready, err := n.library(c.Context(), kitFolder)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, ready)
}
