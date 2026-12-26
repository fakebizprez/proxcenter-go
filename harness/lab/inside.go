package lab

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Inside is the system of a machine whose guest agent runs commands: its files, and
// HAProxy and keepalived as far as the scripts of backend/balancers see them. A script is
// known by its name, and not read. That the scripts do the same with the real HAProxy is
// proven by TestRealMachine there.
type Inside struct {
	Files, Modes map[string]string // by path
	// Refuses is what HAProxy says about each new file. Keeps says that it goes on with
	// the file it has, although systemd calls the reload done.
	Refuses string
	Keeps   bool
	// Checks are the targets that do not pass their check, such as "10.0.0.11:80", with
	// the word of HAProxy for why, such as "L4CON" or "L7STS 503".
	Checks map[string]string
	// Loaded and Alive are the files that HAProxy and keepalived run with, or "" when
	// they are off.
	Loaded, Alive string
	// Deaf says that keepalived does not hear the other machine, so it takes the address
	// too.
	Deaf bool
	// Missing are packages that the first start did not bring, and Sealed says that
	// nobody can sign in any more.
	Missing []string
	Sealed  bool

	commands []string
	ended    map[int]obj
}

const (
	proxyConfig = "/etc/haproxy/haproxy.cfg"
	aliveConfig = "/etc/keepalived/keepalived.conf"
	proxyFolder = "/etc/haproxy/pxc/"
	onTheWay    = "/var/lib/.pxc-restore/"
)

func (in *Inside) copy() *Inside {
	if in == nil {
		return nil
	}
	own := *in
	own.Files, own.Modes, own.Checks = maps.Clone(in.Files), maps.Clone(in.Modes), maps.Clone(in.Checks)
	own.commands, own.ended = nil, nil
	return &own
}

// boot starts the services with what is on the disk.
func (in *Inside) boot() {
	if in != nil {
		in.Loaded, in.Alive = in.Files[proxyConfig], in.Files[aliveConfig]
	}
}

// Open looks into a machine, or changes something in it.
func (c *Cluster) Open(vmid int, f func(*Inside)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c.guests[vmid].Inside)
}

// Commands returns what the guest agent of a machine was asked to run, as one text for
// each.
func (c *Cluster) Commands(vmid int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.guests[vmid].Inside.commands)
}

// Holders returns the machines that have a public address. keepalived leaves it where it
// is until its machine fails, also with its node.
func (c *Cluster) Holders(address string) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.holders(address)
}

func (c *Cluster) holders(address string) []int {
	if c.held == nil {
		c.held = map[string]int{}
	}
	fit := func(vmid int) bool {
		g := c.guests[vmid]
		return g != nil && g.Status == "running" && !c.down[g.Node] && g.Inside != nil && g.Inside.Loaded != "" && strings.Contains(g.Inside.Alive, "        "+address+"/")
	}
	all := slices.Sorted(maps.Keys(c.guests))
	if !fit(c.held[address]) {
		delete(c.held, address)
		if i := slices.IndexFunc(all, fit); i >= 0 {
			c.held[address] = all[i]
		}
	}
	return slices.DeleteFunc(all, func(vmid int) bool { return vmid != c.held[address] && !(fit(vmid) && c.guests[vmid].Inside.Deaf) })
}

// settle lets keepalived decide after something has changed.
func (c *Cluster) settle() {
	for address := range c.held {
		c.holders(address)
	}
}

// agent answers what the guest agent of a machine is asked. known is false for a guest
// without a system, and for everything else.
func (c *Cluster) agent(method, call string, vmid int, g *Guest, form url.Values) (answer any, known bool) {
	in := g.Inside
	call = method + " " + call
	if in == nil || !slices.Contains([]string{"POST agent/exec", "GET agent/exec-status", "POST agent/file-write"}, call) {
		return nil, false
	}
	if g.Status != "running" || g.Silent {
		return refuse(500, "QEMU guest agent is not running"), true
	}
	if in.Files == nil {
		in.Files = map[string]string{}
	}
	if in.Modes == nil {
		in.Modes = map[string]string{}
	}
	switch call {
	case "POST agent/exec":
		command := form["command"]
		if len(command) == 0 {
			return refuse(400, "Parameter verification failed. command: property is missing and it is not optional"), true
		}
		in.commands = append(in.commands, strings.Join(command, " "))
		out, why, code := c.does(vmid, g, command)
		c.settle()
		if in.ended == nil {
			in.ended = map[int]obj{}
		}
		pid := 1000 + len(in.commands)
		in.ended[pid] = obj{"exited": 1, "exitcode": code, "out-data": out, "err-data": why}
		return obj{"pid": pid}, true
	case "GET agent/exec-status":
		pid, _ := strconv.Atoi(form.Get("pid"))
		if in.ended[pid] == nil {
			return refuse(500, "Agent error: Invalid parameter 'pid'"), true
		}
		defer delete(in.ended, pid) // the agent tells it once
		return in.ended[pid], true
	}
	raw, err := base64.StdEncoding.DecodeString(form.Get("content"))
	if err != nil || on(form.Get("encode")) || !form.Has("encode") {
		return refuse(500, "the stand-in takes only content in base64, with encode=0"), true
	}
	file := form.Get("file")
	if folder := path.Dir(file); strings.HasPrefix(folder, onTheWay) && in.Modes[folder] == "" {
		return refuse(500, "Agent error: failed to open file '%s' (mode: 'wb'): No such file or directory", file), true
	}
	in.Files[file], in.Modes[file] = string(raw), "666"
	return nil, true
}

var (
	proxySum    = regexp.MustCompile(`(?m)^    description pxc-([0-9a-f]{64})$`)
	proxyPEM    = regexp.MustCompile(` crt (\S+)`)
	proxyTarget = regexp.MustCompile(`^    server (\S+) (\S+) `)
)

func sum(text string) string {
	s := sha256.Sum256([]byte(text))
	return hex.EncodeToString(s[:])
}

// does runs a command. What a script does is known by its name, and that of
// backend/filerestore, which have none, by what they call.
func (c *Cluster) does(vmid int, g *Guest, command []string) (out, why string, code int) {
	in := g.Inside
	if len(command) < 4 || command[0] != "sh" || command[1] != "-c" {
		return "", "", 0
	}
	text, name, args := command[2], command[3], command[4:]
	move := func(from, to string) {
		in.Files[to], in.Modes[to] = in.Files[from], in.Modes[from]
		delete(in.Files, from)
		delete(in.Modes, from)
	}
	const candidate = proxyFolder + "new.cfg"
	switch name {
	case "sh":
		switch {
		case strings.Contains(text, "mktemp -d"):
			folder := strings.TrimSuffix(args[0], "/") + "/" + strings.Replace(args[1], "XXXXXXXX", fmt.Sprintf("%x", random(4)), 1)
			in.Modes[folder] = "700"
			return folder + "\n", "", 0
		case strings.Contains(text, "mv -fT"):
			if _, there := in.Files[args[0]]; !there {
				return "", "mv: cannot stat '" + args[0] + "': No such file or directory", 1
			}
			move(args[0], args[1])
			in.Modes[args[1]] = args[2]
			return "", "", 0
		case strings.Contains(text, "cat -- "):
			for _, part := range args[1:] {
				in.Files[args[0]] += in.Files[part]
				delete(in.Files, part)
			}
			return "", "", 0
		case strings.Contains(text, "rm -rf"):
			for file := range in.Modes {
				if file == args[0] || strings.HasPrefix(file, args[0]+"/") {
					delete(in.Files, file)
					delete(in.Modes, file)
				}
			}
			return "", "", 0
		}
	case "pxc-prepare":
		in.Modes[strings.TrimSuffix(proxyFolder, "/")] = "700"
		return "", "", 0
	case "pxc-cards":
		out = "lo 00:00:00:00:00:00\n"
		for _, key := range slices.Sorted(maps.Keys(g.Config)) {
			if n, err := strconv.Atoi(strings.TrimPrefix(key, "net")); isCard(key) && err == nil {
				out += fmt.Sprintf("ens%d %s\n", 18+n, strings.ToLower(g.card(key).mac))
			}
		}
		return out, "", 0
	case "pxc-apply":
		file, there := in.Files[candidate]
		said := in.Refuses
		if !there {
			said = "[ALERT] Cannot open configuration file/directory " + candidate
		}
		for _, m := range proxyPEM.FindAllStringSubmatch(file, -1) {
			if _, there := in.Files[proxyFolder+m[1]]; !there && said == "" {
				said = "[ALERT] unable to stat SSL certificate from file '" + proxyFolder + m[1] + "'"
			}
		}
		is := proxySum.FindStringSubmatch(file)
		if said == "" && strings.Contains(file, "nonsense") {
			said = "[ALERT] unknown keyword 'nonsense'"
		}
		if said == "" && is == nil {
			said = "[ALERT] the stand-in knows only files of backend/balancers"
		}
		if said != "" {
			delete(in.Files, candidate)
			return "", said, 10
		}
		if in.Keeps || is[1] != args[0] {
			delete(in.Files, candidate)
			return "", "HAProxy did not load the new file, so the one before is back", 11
		}
		move(candidate, proxyConfig)
		in.Loaded = file
		return "", "", 0
	case "pxc-alive":
		if file, there := in.Files[proxyFolder+"new.conf"]; !there || strings.Contains(file, "nonsense") {
			delete(in.Files, proxyFolder+"new.conf")
			return "", "Unknown keyword 'nonsense'", 10
		}
		move(proxyFolder+"new.conf", aliveConfig)
		in.Alive = in.Files[aliveConfig]
		c.holders(publicIn(in.Alive))
		return "", "", 0
	case "pxc-rest":
		in.Alive = ""
		return "", "", 0
	case "pxc-rise":
		in.Alive = in.Files[aliveConfig]
		return "", "", 0
	case "pxc-look":
		return c.show(vmid, in, args[0]), "", 0
	case "pxc-ready":
		if len(in.Missing) > 0 {
			return "", "these packages are missing: " + strings.Join(in.Missing, " "), 10
		}
		return "ready\n", "", 0
	case "pxc-versions":
		return "haproxy 2.8.30-0ubuntu0.24.04.2\nkeepalived 1:2.2.8-1build2\nsocat 1.8.0.0-4build3\nqemu-guest-agent 1:8.2.2+ds-0ubuntu1\nsystem 24.04\n", "", 0
	case "pxc-try":
		tried := 0
		for file := range in.Files {
			if strings.HasPrefix(file, proxyFolder+"try") {
				tried++
				delete(in.Files, file)
			}
		}
		if in.Refuses != "" || tried < 5 {
			return "", cmp.Or(in.Refuses, "there is nothing to try"), 10
		}
		return "", "", 0
	case "pxc-seal":
		in.Sealed, in.Loaded, in.Alive = true, "", ""
		return "", "", 0
	case "pxc-tidy":
		for file := range in.Files {
			if n, is := strings.CutPrefix(file, proxyFolder); is && strings.HasSuffix(n, ".pem") && !slices.Contains(args, strings.TrimSuffix(n, ".pem")) {
				delete(in.Files, file)
			}
		}
		return "", "", 0
	}
	return "", "sh: the stand-in does not know " + name, 127
}

var publicForm = regexp.MustCompile(`virtual_ipaddress \{\n\s+([0-9.]+)/`)

func publicIn(file string) string {
	if m := publicForm.FindStringSubmatch(file); m != nil {
		return m[1]
	}
	return ""
}

// show is what the script pxc-look prints.
func (c *Cluster) show(vmid int, in *Inside, public string) string {
	var b strings.Builder
	of := func(file string) string {
		if text, there := in.Files[file]; there {
			return sum(text)
		}
		return "-"
	}
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(&b, format+"\n", args...) }
	say("file %s", of(proxyConfig))
	say("alive %s %s", of(aliveConfig), map[bool]string{true: "active", false: "inactive"}[in.Alive != ""])
	for _, file := range slices.Sorted(maps.Keys(in.Files)) {
		if n, is := strings.CutPrefix(file, proxyFolder); is && strings.HasSuffix(n, ".pem") {
			say("pem %s %s", strings.TrimSuffix(n, ".pem"), of(file))
		}
	}
	runs := ""
	if m := proxySum.FindStringSubmatch(in.Loaded); m != nil {
		runs = "pxc-" + m[1]
	}
	say("runs %s", runs)
	say("holds %s", map[bool]string{true: "yes", false: "no"}[slices.Contains(c.holders(public), vmid)])
	backend := ""
	for line := range strings.SplitSeq(in.Loaded, "\n") {
		if name, is := strings.CutPrefix(line, "backend "); is {
			backend = name
		}
		if m := proxyTarget.FindStringSubmatch(line); m != nil {
			state, check, code := "UP", "L4OK", ""
			if why := in.Checks[m[2]]; why != "" {
				state = "DOWN"
				check, code, _ = strings.Cut(why, " ")
			}
			say("stat %s,%s,%s,%s,%s", backend, m[1], state, check, code)
		}
	}
	return b.String()
}
