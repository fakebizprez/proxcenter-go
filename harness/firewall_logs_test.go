package harness

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	scenarios["firewall-logs"] = fwLogViews()
	scenarios["firewall-old-logs"] = fwOldLogs()
	scenarios["firewall-old-logs-fail"] = fwOldLogsFail()
	scenarios["firewall-coverage"] = fwCoverage()
	scenarios["firewall-group-usage"] = fwUsage()
}

// fwLogFiles gives the firewall logs as Proxmox does: the file of today, and
// with a time also the older ones. Everything else goes on to the usual
// stand-in, which also notes the calls.
type fwLogFiles struct {
	pve *PVE

	mu     sync.Mutex
	files  map[string][2][]string // the older lines and those of today, by path
	broken map[string]PVERefusal  // what a read of the older lines gets, by path
}

var fwFiles sync.Map // *Side to *fwLogFiles

func (f *fwLogFiles) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	f.mu.Lock()
	defer f.mu.Unlock()
	if files, ok := f.files[path]; ok {
		f.pve.Answer("GET "+path, f.read(path, files, r.URL.Query()))
	}
	f.pve.ServeHTTP(w, r)
}

func (f *fwLogFiles) read(path string, files [2][]string, q url.Values) any {
	lines := files[1]
	since, until := q.Get("since"), q.Get("until")
	if since != "" || until != "" {
		if refusal, ok := f.broken[path]; ok {
			return refusal
		}
		lines = nil
		from, _ := strconv.ParseInt(since, 10, 64)
		to, _ := strconv.ParseInt(until, 10, 64)
		for _, line := range append(files[0][:len(files[0]):len(files[0])], files[1]...) {
			if at := fwTime(line).Unix(); at >= from && (until == "" || at <= to) {
				lines = append(lines, line)
			}
		}
	}
	start, _ := strconv.Atoi(q.Get("start"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	end := len(lines)
	if limit > 0 {
		end = min(end, start+limit)
	}
	rows := list{}
	for i := min(start, end); i < end; i++ {
		rows = append(rows, obj{"n": i + 1, "t": lines[i]})
	}
	return PVEPage{Total: len(lines), Data: rows}
}

func fwTime(line string) time.Time {
	parts := strings.SplitN(line, " ", 6)
	if len(parts) < 6 {
		return time.Time{}
	}
	at, _ := time.Parse("02/Jan/2006:15:04:05 -0700", parts[3]+" "+parts[4])
	return at
}

const fwPacket = "IN=fwbr100i0 OUT=fwbr100i0 PHYSIN=fwln100i0 PHYSOUT=tap100i0 MAC=bc:24:11:00:00:01 SRC=10.0.0.5 DST=192.0.2.10 LEN=60 TOS=0x00 ID=1 DF PROTO=TCP SPT=50000 DPT=%d SEQ=1 SYN "

// fwLogStage adds the connection c-logs, whose nodes have logs. The file of
// today began 50 minutes ago.
func fwLogStage(t testing.TB, s *Side) {
	now := time.Now().UTC().Truncate(time.Second)
	at := func(minutes int) time.Time {
		m := now.Add(-time.Duration(minutes) * time.Minute)
		name := fmt.Sprintf("<%d minutes ago", minutes)
		s.mask.hide(m.Format("02/Jan/2006:15:04:05 -0700"), name+">", strconv.FormatInt(m.Unix()-1, 10), name+", a second before>")
		s.mask.numbers[strconv.FormatInt(m.UnixMilli(), 10)] = name + ", in ms>"
		return m
	}
	other := strings.NewReplacer("100i0", "200i0")
	old := []string{
		fwLine(0, "PVEFW-HOST-IN", at(130), "policy DROP: IN=vmbr0 OUT= SRC=203.0.113.9 DST=192.0.2.1 PROTO=UDP SPT=5353 DPT=5353 LEN=40"),
		fwLine(100, "tap100i0-IN", at(120), "ACCEPT: "+fmt.Sprintf(fwPacket, 22)),
		fwLine(0, "GROUP-web-IN", at(110), fmt.Sprintf(fwPacket, 80)),
	}
	today := []string{
		fwLine(0, "-", at(50), "starting pvefw logger"),
		fwLine(100, "tap100i0-IN", at(40), "ACCEPT: "+fmt.Sprintf(fwPacket, 22)),
		fwLine(100, "tap100i0-IN", at(30), "policy DROP: "+fmt.Sprintf(fwPacket, 23)),
		fwLine(0, "GROUP-web-IN", at(20), fmt.Sprintf(fwPacket, 443)),
		fwLine(0, "GROUP-web-IN", at(19), other.Replace(fmt.Sprintf(fwPacket, 8080))),
		fwLine(0, "group-web-in", at(18), "DROP: "+fmt.Sprintf(fwPacket, 8080)),
		fwLine(0, "GROUP-gone-OUT", at(17), fmt.Sprintf(fwPacket, 1)),
		fwLine(0, "PVEFW-HOST-IN", at(10), "REJECT: IN=vmbr0 OUT= SRC=2001:db8::1 DST=2001:db8::2 PROTO=ICMPv6 TYPE=128 CODE=0 ID=7"),
		fwLine(200, "veth200i0-OUT", at(9), "DROP: IN=fwbr200i0 PHYSIN=veth200i0 SRC=10.0.0.9 DST=10.0.0.5 PROTO=ICMP TYPE=8 CODE=0 ID=7 ID=8"),
		"no such line",
		fwLine(100, "tap100i0-IN", at(1), "ACCEPT: "+fmt.Sprintf(fwPacket, 22)),
	}
	mine := func(lines []string) (out []string) {
		for _, line := range lines {
			if strings.HasPrefix(line, "100 ") {
				out = append(out, line)
			}
		}
		return out
	}
	f := &fwLogFiles{pve: s.PVE, broken: map[string]PVERefusal{}, files: map[string][2][]string{
		"/nodes/pve1/firewall/log":          {old, today},
		"/nodes/pve1/qemu/100/firewall/log": {mine(old), mine(today)},
		"/nodes/pve2/firewall/log":          {nil, nil},
	}}
	fwFiles.Store(s, f)
	server := httptest.NewTLSServer(f)
	t.Cleanup(func() { server.Close(); fwFiles.Delete(s) })
	s.AddStandIn("logs", server.URL, func() []string { return nil }) // the other one has them
	s.mask.hide(strings.TrimPrefix(server.URL, "https://"), "<logs host>")
	s.PVE.Answer("GET /nodes", list{pveNode("pve2"), pveNode("pve1"), obj{"node": "pve3", "status": "offline"}, obj{"node": "pve4"}})
	s.PVE.Answer("GET /nodes/pve4/firewall/log", PVERefusal{403, "Permission check failed (/nodes/pve4, Sys.Syslog)"})
	fwAnswers(t, s)
	tnSQL(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt")
		SELECT 'c-logs', 'logs', type, '{{logs}}', "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`)(t, s)
}

// fwWindow masks the start of a window that ends now.
func fwWindow(seconds int) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		start := time.Now().Unix() - int64(seconds)
		for i := range int64(30) {
			s.mask.hide(strconv.FormatInt(start+i, 10), fmt.Sprintf("<%d seconds ago>", seconds))
		}
	}
}

func fwBreakOld(refusal PVERefusal, paths ...string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		v, _ := fwFiles.Load(s)
		f := v.(*fwLogFiles)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.broken = map[string]PVERefusal{}
		for _, p := range paths {
			f.broken[p] = refusal
		}
	}
}

const (
	fwLogs    = fwPath + "/logs/c-logs?"
	fwOwnLogs = fwLogs + "scope=vm&node=pve1&vmType=qemu&vmid=100"
)

func fwLogViews() []Step {
	steps := append(tnStage("acme"),
		tnGet("no scope", "admin", fwLogs, 400).tnBefore(fwLogStage),
		tnGet("odd scope", "admin", fwLogs+"scope=all", 400),
	)
	for _, w := range []string{"0", "-1", "604801", "1.5", "x", "1e99"} {
		steps = append(steps, tnGet("window "+w, "admin", fwLogs+"scope=cluster&window="+w, 400))
	}
	steps = append(steps,
		tnGet("no group", "admin", fwLogs+"scope=group", 400),
		tnGet("odd group", "admin", fwLogs+"scope=group&group=1x", 400),
		tnGet("odd node", "admin", fwLogs+"scope=node&node=../x", 400),
		tnGet("guest without a node", "admin", fwLogs+"scope=vm&vmType=qemu&vmid=100", 400),
		tnGet("guest of an odd type", "admin", fwLogs+"scope=vm&node=pve1&vmType=kvm&vmid=100", 400),
		tnGet("guest with an odd number", "admin", fwLogs+"scope=vm&node=pve1&vmType=qemu&vmid=0", 400),
		tnGet("guest without a number", "admin", fwLogs+"scope=vm&node=pve1&vmType=qemu", 400),
		tnGet("unknown connection", "admin", fwPath+"/logs/nope?scope=cluster", 404),

		tnGet("a guest", "admin", fwOwnLogs+"&window=2700", 200),
		tnGet("a guest, the last quarter", "admin", fwOwnLogs+"&window=900", 200),
		tnGet("a node", "admin", fwLogs+"scope=node&node=pve1&window=2700", 200),
		tnGet("a node without lines", "admin", fwLogs+"scope=node&node=pve2&window=2700", 200).tnBefore(fwWindow(2700)),
		tnGet("a node that refuses", "admin", fwLogs+"scope=node&node=pve4&window=2700", 500),
		tnGet("a group", "admin", fwLogs+"scope=group&group=WEB&window=2700", 200).tnBefore(fwWindow(2700)),
		tnGet("a group without a definition", "admin", fwLogs+"scope=group&group=gone&window=2700", 200).tnBefore(fwWindow(2700)),
		tnGet("a cluster", "admin", fwLogs+"scope=cluster&window=2700", 200).tnBefore(fwWindow(2700)),
		tnGet("the rules cannot be read", "admin", fwOwnLogs+"&window=2700", 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/rules": PVERefusal{500, "no"}, "GET /cluster/firewall/groups": PVERefusal{500, "no"}})),
		tnGet("the addresses cannot be read", "admin", fwLogs+"scope=node&node=pve1&window=2700", 200).tnBefore(ndDo(fwAnswers, csAnswers(map[string]any{"GET /cluster/firewall/aliases": PVERefusal{500, "no"}, "GET /cluster/firewall/ipset": PVERefusal{500, "no"}}))),

		tnGet("own guest", "acme", fwOwnLogs+"&window=2700", 200).tnBefore(tnBoth(fwAnswers, func(t testing.TB, s *Side) {
			for _, q := range tnAcmeVDC {
				tnSQL(strings.ReplaceAll(q, "{{conn}}", "c-logs"))(t, s)
			}
		})),
		tnGet("guest of someone else", "acme", fwLogs+"scope=vm&node=pve2&vmType=lxc&vmid=200", 404),
		tnGet("a node, as a tenant", "acme", fwLogs+"scope=node&node=pve1", 404),
		tnGet("a group, as a tenant", "acme", fwLogs+"scope=group&group=web", 404),
		tnGet("no scope, as a tenant", "acme", fwLogs, 404),
		tnGet("a scope in capitals, as a tenant", "acme", fwLogs+"scope=VM&node=pve1&vmType=qemu&vmid=100", 404),
		tnGet("the first of two scopes counts, as a tenant", "acme", fwLogs+"scope=vm&scope=node&node=pve1&vmType=qemu&vmid=100&window=900", 200),
		tnGet("Proxmox is down", "admin", fwLogs+"scope=cluster", 500).tnBefore(breakPVE(Down)),
		tnGet("a guest, Proxmox is down", "admin", fwOwnLogs, 500),
		tnLost("database lost", "admin", fwLogs+"scope=cluster").tnBefore(breakPVE(Healthy)),
	)
	return steps
}

// fwOldLogs asks for more than the file of today has.
func fwOldLogs() []Step {
	return append(tnStage(),
		tnGet("a node for three hours", "admin", fwLogs+"scope=node&node=pve1&window=10800", 200).tnBefore(ndDo(fwLogStage, fwWindow(10800))),
		tnGet("again", "admin", fwLogs+"scope=node&node=pve1&window=10800", 200),
		tnGet("a shorter time is known too", "admin", fwLogs+"scope=node&node=pve1&window=7000", 200),
		tnGet("a longer time is read", "admin", fwLogs+"scope=node&node=pve1&window=604800", 200).tnBefore(fwWindow(604800)),
		tnGet("a node without old lines", "admin", fwLogs+"scope=node&node=pve2&window=10800", 200).tnBefore(fwWindow(10800)),
		tnGet("the cluster", "admin", fwLogs+"scope=cluster&window=10800", 200).tnBefore(fwWindow(10800)),
	)
}

// fwOldLogsFail follows a read that failed.
func fwOldLogsFail() []Step {
	const node = "/nodes/pve1/firewall/log"
	return append(tnStage(),
		tnGet("the old lines may not be read", "admin", fwLogs+"scope=node&node=pve1&window=10800", 200).tnBefore(ndDo(fwLogStage, fwWindow(10800), fwBreakOld(PVERefusal{403, "Permission check failed"}, node))),
		tnGet("the old lines fail", "admin", fwLogs+"scope=node&node=pve1&window=10800", 200).tnBefore(ndDo(fwWindow(10800), fwBreakOld(PVERefusal{596, "Connection timed out"}, node))),
		tnGet("the node rests, although it would answer", "admin", fwLogs+"scope=node&node=pve1&window=10800", 200).tnBefore(fwBreakOld(PVERefusal{})),
		tnGet("the lines of today are still read", "admin", fwLogs+"scope=node&node=pve1&window=900", 200),
		tnGet("a group, while the node rests", "admin", fwLogs+"scope=group&group=web&window=10800", 200).tnBefore(fwWindow(10800)),
	)
}

// fwGuestList is a cluster with guests in every state.
var fwGuestList = csAnswers(map[string]any{
	"GET /cluster/resources": list{
		obj{"id": "qemu/100", "type": "qemu", "vmid": 100, "name": "web", "node": "pve1", "status": "running", "tags": "prod; web,,x", "pool": "apps"},
		obj{"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve1", "status": "stopped"},
		obj{"id": "qemu/9", "type": "qemu", "vmid": 9, "name": "template", "node": "pve1", "template": 1},
		obj{"id": "lxc/200", "type": "lxc", "vmid": 200, "name": "dns", "node": "pve2", "tags": ""},
		obj{"id": "lxc/201", "type": "lxc", "vmid": 201, "name": "far", "node": "pve3", "status": "unknown"},
		obj{"id": "qemu/102", "type": "qemu", "vmid": 102, "name": "nowhere"},
		obj{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online"},
		obj{"id": "node/pve2", "type": "node", "node": "pve2"},
		obj{"id": "node/pve3", "type": "node", "node": "pve3", "status": "offline"},
	},
	"GET /nodes/pve1/qemu/100/config":             obj{"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20,firewall=1", "net1": "virtio=BC:24:11:00:00:02,bridge=vmbr0,tag=7", "net2": "virtio=x,tag=20"},
	"GET /nodes/pve1/qemu/101/config":             PVERefusal{500, "no"},
	"GET /nodes/pve2/lxc/200/config":              obj{"net0": "name=eth0,bridge=vmbr0,firewall=10"},
	"GET /nodes/pve1/qemu/100/firewall/options":   obj{"enable": 1, "policy_in": "ACCEPT", "digest": "x"},
	"GET /nodes/pve1/qemu/101/firewall/options":   obj{"enable": "1"},
	"GET /nodes/pve2/lxc/200/firewall/options":    obj{"policy_in": "ACCEPT"},
	"GET /nodes/pve1/qemu/100/firewall/rules":     list{obj{"pos": 0, "type": "group", "action": "web"}, obj{"pos": 1, "type": "group", "action": "db", "enable": 0}, obj{"pos": 2, "type": "group", "action": "web"}, obj{"pos": 3, "type": "in", "action": "DROP"}, obj{"pos": 4, "type": "group", "action": ""}},
	"GET /nodes/pve1/qemu/101/firewall/rules":     PVERefusal{500, "no"},
	"GET /nodes/pve2/lxc/200/firewall/rules":      list{obj{"pos": 0, "type": "group", "action": "db"}},
	"PUT /nodes/pve1/qemu/100/firewall/options":   nil,
	"POST /nodes/pve1/qemu/100/firewall/rules":    nil,
	"PUT /nodes/pve1/qemu/100/config":             nil,
	"DELETE /nodes/pve2/lxc/200/firewall/rules/0": nil,
})

const fwReadAgain = "Go keeps nothing but what it read, so it reads a guest again after a change. Node changes its copy of the network cards without a look."

func fwCoverage() []Step {
	const coverage, guest = fwPath + "/coverage/{{conn}}", fwPath + "/vms/{{conn}}/pve1/qemu/100"
	return append(tnStage(),
		tnGet("coverage", "admin", coverage, 200).tnBefore(fwGuestList),
		tnGet("coverage again", "admin", coverage, 200),
		tnGet("coverage, please read again", "admin", coverage+"?refresh=1", 200),
		tnSend("turn a guest off", "admin", "PUT", guest, obj{"enable": 0}, 200),
		tnGet("coverage reads that guest", "admin", coverage, 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/options": obj{"enable": 0}})),
		tnSend("turn it on", "admin", "PUT", guest, obj{"enable": 1}, 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/options": obj{"enable": 1}})),
		tnSend("turn its cards off", "admin", "PUT", guest+"/nic-firewall", obj{"enable": false}, 200),
		tnGet("coverage follows the cards", "admin", coverage, 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/config": obj{"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20,firewall=0", "net1": "virtio=BC:24:11:00:00:02,bridge=vmbr0,tag=7,firewall=0"}})),
		tnGet("a guest moved", "admin", coverage, 200).tnBefore(csAnswers(map[string]any{
			"GET /cluster/resources":                    list{obj{"type": "qemu", "vmid": 100, "name": "web", "node": "pve2", "status": "running"}},
			"GET /nodes/pve2/qemu/100/firewall/options": obj{"enable": 1}, "GET /nodes/pve2/qemu/100/config": obj{"net0": "virtio=x,firewall=1"}})),
		tnGet("a cluster without guests", "admin", coverage, 200).tnBefore(csAnswers(map[string]any{"GET /cluster/resources": nil})),
		tnGet("unknown connection", "admin", fwPath+"/coverage/nope", 404),
		tnGet("Proxmox is down", "admin", coverage, 500).tnBefore(breakPVE(Down)),
		tnLost("database lost", "admin", coverage).tnBefore(breakPVE(Healthy)),
	)
}

func fwUsage() []Step {
	const usage, guest = fwPath + "/group-usage/{{conn}}", fwPath + "/vms/{{conn}}/pve1/qemu/100"
	return append(tnStage(),
		tnGet("usage", "admin", usage, 200).tnBefore(fwGuestList),
		tnGet("usage again, only what failed is read", "admin", usage, 200),
		tnGet("usage of all", "admin", usage+"?all=1&refresh=1", 200),
		tnSend("add a rule", "admin", "POST", guest, obj{"type": "group", "action": "new"}, 201),
		tnGet("usage reads that guest", "admin", usage, 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve1/qemu/100/firewall/rules": list{obj{"type": "group", "action": "new"}}})),
		tnSend("remove a rule", "admin", "DELETE", fwPath+"/vms/{{conn}}/pve2/lxc/200/rules/0", nil, 200),
		tnGet("usage reads the other guest", "admin", usage, 200).tnBefore(csAnswers(map[string]any{"GET /nodes/pve2/lxc/200/firewall/rules": nil})),
		tnGet("a cluster without guests", "admin", usage, 200).tnBefore(csAnswers(map[string]any{"GET /cluster/resources": list{}})),
		tnGet("unknown connection", "admin", fwPath+"/group-usage/nope", 404),
		tnGet("Proxmox is down", "admin", usage, 500).tnBefore(breakPVE(Down)),
		tnLost("database lost", "admin", usage).tnBefore(breakPVE(Healthy)),
	)
}
