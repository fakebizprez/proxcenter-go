package engine

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// esxi is an ESXi host as the node of the target reaches it: with SSH, and with
// the session of its API. Its secrets are files of root on the node while the
// job runs. They go there as input.
type esxi struct {
	*node
	host     string
	user     string
	port     int
	key      string // the private key, or ""
	pass     string
	enabled  bool   // SSH may be used
	keys     string // of the host, as lines of known_hosts
	files    string // start of the names of the files
	home     string // of virt-v2v, or ""
	converts converterSSH

	trusted, keyed, staged, header bool // what was put on the node
}

// openESXi reads how the host is reached. It sends nothing. anyKey takes a
// stored key also when the connection signs in with its password.
func (j *job) openESXi(s hypervisors.Source, anyKey bool) (*esxi, error) {
	e := &esxi{files: "/tmp/proxcenter-mig-" + j.id + "-esxi"}
	var on bool
	var port *int
	var user, way, key, pass *string
	err := j.DB.QueryRow(j.ctx, `SELECT "sshEnabled", "sshPort", "sshUser", "sshAuthMethod", "sshKeyEnc", "sshPassEnc" FROM "Connection" WHERE id = $1 AND tenant_id = $2`, s.ID, j.tenant).Scan(&on, &port, &user, &way, &key, &pass)
	if err != nil {
		return nil, err
	}
	e.host, e.user, e.port = hostIn(s.BaseURL), "root", 22
	if user != nil && *user != "" {
		e.user = *user
	}
	if port != nil && *port > 0 && *port <= 65535 {
		e.port = *port
	}
	open := func(sealed *string) (string, error) {
		if sealed == nil || *sealed == "" {
			return "", nil
		}
		secret, err := j.Keys.Decrypt(*sealed)
		if err == nil {
			j.hide(strings.TrimSpace(secret))
		}
		return secret, err
	}
	e.enabled = on && (key != nil && *key != "" || pass != nil && *pass != "")
	if key != nil && *key != "" && (anyKey || way != nil && *way == "key") {
		if e.key, err = open(key); err == nil && !strings.HasSuffix(e.key, "\n") {
			e.key += "\n"
		}
	} else {
		e.pass, err = open(pass)
	}
	if err != nil {
		return nil, fmt.Errorf("Cannot open the ESXi SSH credentials: %w", err)
	}
	return e, nil
}

// hostIn is the host of an address, without its port.
func hostIn(address string) string {
	if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	rest, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(address, "https://"), "http://"), "/")
	return portAtEnd.ReplaceAllString(rest, "")
}

var portAtEnd = regexp.MustCompile(`:\d+$`)

func (e *esxi) secret() string { return e.files + ".secret" }
func (e *esxi) known() string {
	if e.home != "" {
		return e.home + "/.ssh/known_hosts"
	}
	return e.files + ".known_hosts"
}
func (e *esxi) cookie() string { return e.files + ".cookie" }

// stage writes a file of root on the node.
func (n *node) stage(path, content string) nodessh.Result {
	return n.feed("umask 077; cat > "+q(path), content)
}

var otherKey = regexp.MustCompile(`(?i)Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|host key for \S+ has changed|No \S+ host key is known|host key (?:is unknown|mismatch)`)

// refusesKey returns an error when a program did not trust the host.
func (e *esxi) refusesKey(outputs ...string) error {
	for _, out := range outputs {
		if otherKey.MatchString(out) {
			return errors.New("The ESXi host " + e.at() + " presented an SSH host key that is not the one confirmed in ProxCenter: the connection was refused before any credential was sent. If the host was reinstalled, run the SSH test of the ESXi connection and trust its new key; otherwise another machine may be answering for it.")
		}
	}
	return nil
}

func (e *esxi) at() string { return fmt.Sprintf("%s:%d", e.host, e.port) }

func (e *esxi) strict() string {
	return "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=" + e.known()
}

const oldExchanges = "-o KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group14-sha256"

// trust makes sure, before a credential goes anywhere, that the host has the
// key that was confirmed in ProxCenter.
func (e *esxi) trust() error {
	if e.trusted {
		return nil
	}
	keys, err := e.SSH.Keys.Known(e.ctx, e.host, e.port)
	if err != nil {
		return err
	}
	if len(keys.Lines) == 0 {
		return errors.New("The SSH host key of the ESXi host " + e.at() + " is not confirmed in ProxCenter. Run the SSH test of the ESXi connection (Settings > Connections), compare the fingerprint it shows with the one the host reports, trust it, then start the migration again. No credential was sent to the host.")
	}
	if e.home != "" {
		folder := q(e.home + "/.ssh")
		if r := e.sh("mkdir -p "+folder+" && chmod 700 "+folder, 0); !r.Success {
			return errors.New("Failed to create ssh dir: " + said(r))
		}
	}
	e.keys, e.keyed = strings.Join(keys.Lines, "\n")+"\n", true
	if r := e.stage(e.known(), e.keys); !r.Success {
		return errors.New("Cannot write the ESXi host keys on the node: " + cmp.Or(r.Error, "unknown error"))
	}
	probe := e.sh(fmt.Sprintf("ssh -i /dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o PreferredAuthentications=publickey %s -o ConnectTimeout=15 -o HostKeyAlgorithms=+ssh-rsa %s -p %d %s true 2>&1", e.strict(), oldExchanges, e.port, q(e.user+"@"+e.host)), 0)
	if err := e.refusesKey(probe.Output, probe.Error); err != nil {
		return err
	}
	e.trusted = true
	e.log(info, "ESXi host key checked against ProxCenter: %s of %s", strings.Join(keys.KeyTypes, ", "), e.at())
	return nil
}

// signIn puts the credentials on the node.
func (e *esxi) signIn() error {
	if e.staged {
		return nil
	}
	if err := e.trust(); err != nil {
		return err
	}
	secret := cmp.Or(e.key, e.pass)
	if secret == "" {
		return nil
	}
	if r := e.stage(e.secret(), secret); !r.Success {
		return errors.New("Cannot stage the ESXi SSH credentials on the node: " + cmp.Or(r.Error, "unknown error"))
	}
	e.staged = true
	return nil
}

// openAPI puts the session of the API on the node, for curl.
func (e *esxi) openAPI(cookie string) error {
	if e.header {
		return nil
	}
	if r := e.stage(e.cookie(), "Cookie: "+unquoted(cookie)+"\n"); !r.Success {
		return errors.New("Cannot stage the ESXi session on the node: " + cmp.Or(r.Error, "unknown error"))
	}
	e.header = true
	return nil
}

// close removes the secrets from the node. The keys of the host stay with a
// mount that is still in use, which may have to connect again.
func (e *esxi) close(mounted bool) {
	for _, f := range []struct {
		path  string
		there bool
	}{{e.secret(), e.staged}, {e.cookie(), e.header}, {e.known(), e.keyed && !mounted}} {
		if f.there {
			e.sh("rm -f "+q(f.path), 0)
		}
	}
}

// login is the start of a command that signs in at the host, and what must run
// before it.
func (e *esxi) login() (setup, ssh string) {
	options := e.strict() + " -o LogLevel=ERROR -o ConnectTimeout=15 -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 " + oldExchanges
	if e.key != "" {
		return "true", "ssh " + options + " -o BatchMode=yes -i " + q(e.secret())
	}
	return `export SSHPASS="$(cat ` + q(e.secret()) + `)"`, "sshpass -e ssh " + options + " -o PreferredAuthentications=keyboard-interactive,password"
}

// onHost is a command that runs another on the host.
func (e *esxi) onHost(ssh, command string) string {
	return fmt.Sprintf("%s -p %d %s %s", ssh, e.port, q(e.user+"@"+e.host), q(command))
}

func inStore(store, path string) string { return "/vmfs/volumes/" + store + "/" + path }

const tidyTime = 5 * time.Minute

// tidy runs a command on the host that cleans up, also after a cancellation.
func (e *esxi) tidy(command string) error {
	if err := e.signIn(); err != nil {
		return err
	}
	at := "/tmp/proxcenter-mig-" + e.id + "-esxiclean"
	files := fmt.Sprintf(`"%[1]s.sh" "%[1]s.out" "%[1]s.stderr" "%[1]s.exit" "%[1]s.esxi-key"`, at)
	setup, ssh := e.login()
	e.sh(fmt.Sprintf("cat > \"%[1]s.sh\" << 'ESXIEOF'\n%[2]s\n%[3]s >%[4]s 2>%[5]s\nEXIT_CODE=$?\n\necho $EXIT_CODE > \"%[1]s.exit\"\nESXIEOF", at, setup, e.onHost(ssh, command), q(at+".out"), q(at+".stderr")), 0)
	pid, err := e.launch(at+".sh", "start ESXi command")
	if err != nil {
		return err
	}
	code, err := e.follow(program{pid: pid, exit: at + ".exit", files: files, every: 3 * time.Second, limit: tidyTime, late: "ESXi command timed out after 5m", deaf: true})
	if err != nil {
		return err
	}
	out := e.read(`cat "` + at + `.out" 2>/dev/null`)
	if code != 0 {
		why := e.read(`cat "` + at + `.stderr" 2>/dev/null | head -c 500`)
		e.sh("rm -f "+files, 0)
		return cmp.Or(e.refusesKey(why), fmt.Errorf("ESXi command failed (exit %d): %s", code, cmp.Or(why, out)))
	}
	e.sh("rm -f "+files, 0)
	return nil
}

// mount shows a datastore of the host as a folder of the node.
func (e *esxi) mount(folder, store string) error {
	if err := e.trust(); err != nil {
		return err
	}
	e.sh(`grep -q '^user_allow_other' /etc/fuse.conf 2>/dev/null || sed -i 's/^#user_allow_other/user_allow_other/' /etc/fuse.conf 2>/dev/null || echo 'user_allow_other' >> /etc/fuse.conf`, 0)
	if err := e.signIn(); err != nil {
		return err
	}
	remote := "/vmfs/volumes/" + store
	setup, ssh := e.login()
	if r := e.sh(setup+" && "+e.onHost(ssh, "readlink -f "+q(remote))+" 2>/dev/null", 0); r.Success && strings.HasPrefix(strings.TrimSpace(r.Output), "/vmfs/") {
		remote = strings.TrimSpace(r.Output)
		e.log(info, "Resolved datastore path: %s -> %s", store, remote)
	} else {
		e.log(warn, "readlink failed for %s, trying ls -la fallback...", store)
		if m := arrow.FindStringSubmatch(e.sh(setup+" && "+e.onHost(ssh, "ls -la "+q(remote))+" 2>/dev/null", 0).Output); m != nil {
			if remote = m[1]; !strings.HasPrefix(remote, "/") {
				remote = "/vmfs/volumes/" + remote
			}
			e.log(info, "Resolved datastore via ls fallback: %s -> %s", store, remote)
		} else {
			e.log(bad, `Could not resolve datastore symlink for "%s". SSHFS/SFTP cannot follow symlinks — mount will likely fail. If it does, check SSH connectivity from the Proxmox node to the ESXi host.`, store)
		}
	}

	strict := "StrictHostKeyChecking=yes,UserKnownHostsFile=" + e.known()
	fast := strict + ",allow_other,reconnect,ServerAliveInterval=15,ServerAliveCountMax=3,cache=yes,max_read=1048576,entry_timeout=3600,negative_timeout=3600,attr_timeout=3600"
	helper := folder + ".ssh-wrapper.sh"
	type attempt struct{ name, options string }
	var tries []attempt
	script := ""
	if e.key != "" {
		e.stage(folder+".esxi-key", e.key)
		script = fmt.Sprintf(`#!/bin/sh
exec ssh -p %d -i %s.esxi-key -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519 %s %s -o Compression=no "$@"`, e.port, folder, oldExchanges, e.strict())
		tries = []attempt{{"key+perf", fast + ",ssh_command=" + helper}, {"key+minimal", strict + ",allow_other,reconnect,ssh_command=" + helper}}
	} else {
		script = fmt.Sprintf(`#!/bin/sh
exec ssh -p %d %s -o HostKeyAlgorithms=+ssh-rsa,ssh-ed25519,ecdsa-sha2-nistp256 %s -o PreferredAuthentications=keyboard-interactive,password -o Compression=no -o Ciphers=aes128-gcm@openssh.com,aes128-ctr,aes256-ctr -o TCPKeepAlive=yes -o IPQoS=throughput "$@"`, e.port, e.strict(), oldExchanges)
		tries = []attempt{{"perf+algo", "password_stdin," + fast + ",ssh_command=" + helper}, {"negotiate", "password_stdin," + strict + ",allow_other,reconnect,ServerAliveInterval=15,cache=yes,entry_timeout=3600,attr_timeout=3600"},
			{"minimal", "password_stdin," + strict + ",allow_other,reconnect,cache=yes"}}
	}
	e.sh(fmt.Sprintf("cat > \"%[1]s\" << 'SSHEOF'\n%[2]s\nSSHEOF\nchmod +x \"%[1]s\"", helper, script), 0)
	var outputs, errs []string
	mounted := false
	for i, t := range tries {
		line := fmt.Sprintf("mkdir -p %[1]s && sshfs -o %[2]s %[3]s %[1]s 2>&1", q(folder), q(t.options), q(e.user+"@"+e.host+":"+remote))
		var r nodessh.Result
		if e.key != "" {
			r = e.sh(line, 0)
		} else {
			r = e.feed(line, e.pass)
		}
		if mounted = r.Success; mounted {
			break
		}
		why := strings.TrimSpace(said(r))
		outputs, errs = append(outputs, r.Output), append(errs, fmt.Sprintf("attempt %d (%s): %s", i+1, t.name, why[:min(len(why), 300)]))
	}
	if !mounted {
		e.sh(fmt.Sprintf(`rm -f "%s" "%s.esxi-key"`, helper, folder), 0)
		return cmp.Or(e.refusesKey(outputs...), fmt.Errorf("Failed to mount ESXi datastore via SSHFS on %[1]s. Underlying errors: %[2]s. Verify: (1) SSH enabled on ESXi (vSphere Client > Configure > Services > SSH > Start), (2) credentials valid (try 'ssh %[3]s@%[4]s' from the Proxmox node), (3) SFTP subsystem available on ESXi (try 'sftp %[3]s@%[4]s').",
			e.at(), strings.Join(errs, " | "), e.user, e.host))
	}
	if r := e.sh(`ls "`+folder+`/" | head -5`, 0); !r.Success || strings.TrimSpace(r.Output) == "" {
		e.unmount(folder)
		return errors.New("SSHFS mount succeeded but datastore appears empty. Check ESXi SSH access and datastore name.")
	}
	e.log(success, "SSHFS mounted: %s:%s → %s", e.host, remote, folder)
	return nil
}

var arrow = regexp.MustCompile(`->\s*(\S+)`)

func (e *esxi) unmount(folder string) {
	e.sh(fmt.Sprintf(`fusermount -uz "%[1]s" 2>/dev/null; rmdir "%[1]s" 2>/dev/null; rm -f "%[1]s.esxi-key" "%[1]s.ssh-wrapper.sh" 2>/dev/null`, folder), 0)
}
