package harness

import (
	"cmp"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	scenarios["resources-rights"] = ivResourceRights()
	scenarios["resources-overview"] = ivResources()
	scenarios["resources-readings"], licensed["resources-readings"] = ivReadings(), true
	scenarios["resources-report"], licensed["resources-report"], prepared["resources-report"] = ivReport(), true, ivRenderer
}

const (
	ivOverview = "/api/v1/resources/overview"
	ivForecast = "/api/v1/resources/forecast-insights"
	ivPlan     = "/api/v1/resources/optimization-plan"
	ivPDF      = "/api/v1/resources/report"

	ivOneRead    = "Node keeps an answer per filter and language. Go keeps what it read of a cluster for the same minute, whoever asks for which part."
	ivLastMinute = "Node shows the clusters of a minute ago, without the one that was added. Go looks at the list each time."
	ivNoScore    = "The health of a day is stored only for a caller who sees all it is made of. Node stores it for anyone."
)

const ivGiB = 1 << 30

// ivPoints is the history of a node or storage, two points a day. It grows by
// the day, and every seventh day is busier.
func ivPoints(from time.Time, days int, cpu, memory, used float64) list {
	var out list
	for i := range days {
		for half := range 2 {
			busy := 0.0
			if i%7 == 3 {
				busy = 0.06
			}
			out = append(out, obj{
				"time": from.AddDate(0, 0, i).Unix() + int64(half)*43200, "cpu": cpu + busy + float64(i)*0.002, "memused": (memory + busy + float64(i)*0.004) * 64 * ivGiB, "memtotal": 64 * ivGiB,
				"netin": 1000 + 10*i + half, "netout": 500 + 3*i, "used": (used + float64(i)*0.003) * 1000, "total": 1000,
			})
		}
	}
	return out
}

// ivLoad is a cluster with a history that begins on the day from. Few days
// make the answers short.
func ivLoad(from time.Time, days int) func(testing.TB, *Side) {
	odd := list{
		obj{"cpu": 0.5}, obj{"time": nil, "cpu": 1}, obj{"time": from.Unix(), "cpu": nil, "mem": 5, "maxmem": 4}, obj{"time": from.Unix(), "cpu": "0.3", "mem": 3, "maxmem": 10, "netin": "7"},
		obj{"time": from.Unix(), "cpu": -1, "memused": "x"}, obj{"time": from.AddDate(0, 0, -4).Unix(), "cpu": 7, "memused": nil}, obj{"time": from.AddDate(0, 0, -9).Unix()},
		obj{"time": from.AddDate(0, 0, -3).Unix(), "memused": 1, "memtotal": 100},
	}
	first := ivPoints(from, days, 0.2, 0.55, 0.6)
	return guAnswers(
		"GET /nodes", list{
			obj{"node": "pve1", "status": "online", "cpu": 0.3125, "maxcpu": 16, "mem": 48 * ivGiB, "maxmem": 64 * ivGiB},
			obj{"node": "pve2", "status": "online", "cpu": 0.62, "maxcpu": 8, "mem": 12 * ivGiB, "maxmem": 64 * ivGiB},
			obj{"node": "pve3", "status": "offline", "maxcpu": 4},
		},
		"GET /cluster/resources", list{
			guGuest("qemu", 100, "pve1", "apps", "prod;web", "name", "web", "maxcpu", 16, "maxmem", 32*ivGiB, "mem", 4*ivGiB, "cpu", 0.05, "netin", 700, "netout", 300),
			guGuest("qemu", 101, "pve2", "", "", "name", "db", "maxcpu", 40, "maxmem", 8*ivGiB, "mem", 7*ivGiB, "cpu", 0.914, "netin", 5),
			guGuest("lxc", 200, "pve2", "apps", "infra", "name", "", "status", "stopped", "maxcpu", 4, "maxmem", 80*ivGiB),
			guGuest("lxc", 201, "pve1", "", "", "name", "small", "maxcpu", 1, "maxmem", 0),
			guGuest("qemu", 102, "pve1", "", "", "name", "held", "status", "paused"),
			guGuest("qemu", 900, "pve1", "", "", "name", "golden", "template", 1, "status", "stopped", "maxmem", 99*ivGiB),
			ivNode("pve1", "online"),
			ivStore("pve1", "local", 900, 1000), ivStore("pve2", "local", 300, 1000), ivStore("pve1", "nfs", 850, 1000, "shared", 1, "plugintype", "nfs"), ivStore("pve2", "nfs", 850, 1000, "shared", 1, "plugintype", "nfs"),
			ivStore("pve1", "empty", 0, 0), ivStore("pve1", "off", 5, 10, "status", "unknown"), ivStore("pve2", "quiet", 95, 100, "plugintype", nil),
		},
		"GET /nodes/pve1/rrddata", append(first, odd...),
		"GET /nodes/pve2/rrddata", ivPoints(from, days, 0.4, 0.1, 0),
		"GET /nodes/pve1/storage/local/rrddata", ivPoints(from, days, 0, 0, 0.76),
		"GET /nodes/pve2/storage/local/rrddata", ivPoints(from, days, 0, 0, 0.3),
		"GET /nodes/pve1/storage/nfs/rrddata", ivPoints(from, days, 0, 0, 0.5),
		"GET /nodes/pve2/storage/quiet/rrddata", PVERefusal{500, "no"},
	)
}

var ivLongAgo = time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)

// ivCopy adds one more connection to the same cluster. Neither side has read
// anything through it yet.
func ivCopy(id, name string) func(testing.TB, *Side) {
	return tnSQL(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "sshEnabled", "sshPort", "sshUser", "sshAuthMethod", "sshPassEnc", "createdAt", "updatedAt")
		SELECT '`+id+`', '`+name+`', type, "baseUrl", "insecureTLS", "apiTokenEnc", "sshEnabled", "sshPort", "sshUser", "sshAuthMethod", "sshPassEnc", now() AT TIME ZONE 'UTC', now() FROM "Connection" WHERE id = '{{conn}}' RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "updatedAt") SELECT 'mh-`+id+`-' || node, '`+id+`', node, ip, "sshAddress", now() FROM "ManagedHost" WHERE "connectionId" = '{{conn}}'`)
}

// ivDays hides the days before today, which are in ids and answers.
func ivDays(_ testing.TB, s *Side) {
	for i := range 45 {
		s.mask.hide(time.Now().UTC().AddDate(0, 0, -i).Format(time.DateOnly), fmt.Sprintf("<%d days ago>", i))
	}
}

// ivLabels hides how the last days are worded in English and French. A step
// that shows the days of ivLongAgo must not come after it, because in March
// they have the same words.
func ivLabels(_ testing.TB, s *Side) {
	french := []string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}
	now := time.Now().UTC()
	s.mask.hide(now.Format("January 2, 2006"), "<today>", fmt.Sprintf("%d %s %d", now.Day(), french[now.Month()-1], now.Year()), "<today in French>")
	var labels []string
	for i := range 45 {
		labels = append(labels, now.AddDate(0, 0, -i).Format("Jan 2"))
	}
	days := slices.Clone(labels)
	slices.SortStableFunc(labels, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, label := range labels {
		s.mask.hide(label, fmt.Sprintf("<label of %d days ago>", slices.Index(days, label)))
	}
}

func ivIn(locale string, s Step) Step {
	s.Header = map[string]string{"Cookie": "NEXT_LOCALE=" + locale}
	return s
}

const ivMia = `INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt")
	SELECT 'c-mia', 'mia', 'theirs', type, "baseUrl", "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`

func ivResourceRights() []Step {
	const path, one = ivOverview, ivOverview + "?connectionId={{conn}}"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		tnGet("read", "admin", path, 200).tnBefore(guAll(ivRename, ivDays, ivLoad(ivLongAgo, 8), tnSQL(tnAcmeVDC...), tnSQL(ivMia), tnTokens("reader: connections:read nodes:read vms:read storage:read"))),
		tnGet("read again", "admin", path, 200),
		tnGet("read one cluster", "admin", one, 200).tnBut("proxmox", ivOneRead),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read with a token", "", path, 401).tnWith("reader"),
		tnGet("read without the permission", "nobody", path, 403),
		tnGet("read as a viewer", "viewer", path, 200),
		tnGet("read with a grant on another connection", "elsewhere", path, 200).tnBut("body.data", ivNarrow),
		tnGet("read one with a grant on another connection", "elsewhere", one, 200).tnBut("body.data", ivNarrow),
		tnGet("read with a grant on the connection", "scoped", path, 200).tnBut("body.data", ivNarrow),
		tnGet("read one with a grant on the connection", "scoped", one, 200),
		tnGet("read with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")).tnBut("body.data", ivNarrow),
		tnGet("read with a grant on a guest", "scoped", path, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")).tnBut("body.data", ivNarrow),
		tnGet("read with a grant on a storage", "scoped", path, 200).tnBefore(ivScope("storage", "{{conn}}:nfs")).tnBut("body.data", ivNarrow),
		tnGet("read with a grant on a tag", "scoped", path, 200).tnBefore(ivScope("tag", "infra")).tnBut("body.data", ivNarrow),
		tnGet("read with a grant on a pool", "member", path, 200).tnBut("body.data", ivNarrow),
		tnGet("read as an IaaS tenant", "acme", path, 200),
		tnGet("read a cluster of the provider as an IaaS tenant", "acme", one, 200),
		tnGet("read as an MSP tenant", "mia", path, 200),
		tnGet("read a cluster of the provider as an MSP tenant", "mia", one, 200),
		tnGet("a new cluster seen by someone with a part of it", "scoped", path+"?connectionId=c-new", 200).tnBefore(guAll(ivCopy("c-new", "new"), ivScope("node", "c-new:pve1"))).tnBut("body.data", ivNarrow, "database", ivNoScore),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

// ivPower answers the command that reads the power of a node.
func ivPower(output string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		s.SSH.ReplyWith(func(string) SSHReply { return SSHReply{Output: output} })
	}
}

const (
	ivZone  = "/sys/class/powercap/intel-rapl:"
	ivZones = ivZone + "0/name:package-0\n" + ivZone + "0:0/name:dram\n" + ivZone + "0:1/name:core\n" + ivZone + "1/name:package-1\n"
	ivWatts = "/proc/uptime:100.00 5.0\n" + ivZones + ivZone + "0/energy_uj:1000000\n" + ivZone + "0:0/energy_uj:5000000\n" + ivZone + "0:1/energy_uj:1\n" + ivZone + "1/energy_uj:90000000\n" + ivZone + "1/max_energy_range_uj:100000000\n" +
		"/proc/uptime:102.00 6.0\n" + ivZones + ivZone + "0/energy_uj:241000000\n" + ivZone + "0:0/energy_uj:25000000\n" + ivZone + "0:1/energy_uj:90000000\n" + ivZone + "1/energy_uj:30000000\n" + ivZone + "1/max_energy_range_uj:100000000\n"
)

func ivResources() []Step {
	of := func(name, id string) Step { return tnGet(name, "admin", ivOverview+"?connectionId="+id, 200) }
	const green = `INSERT INTO settings (key, tenant_id, value) VALUES ('green', 'default', '{"pue": 1.9, "co2Factor": 0.4, "electricityPrice": 0.31, "currency": "CHF", "serverSpecs": {"tdpPerCore": 6, "overheadPerServer": 80, "avgCoresPerServer": 8}}')`
	return cnJoin(guStage(),
		tnGet("a cluster", "admin", ivOverview, 200).tnBefore(guAll(ivRename, ivDays, ivLoad(ivLongAgo, 45), guReady(), tnSQL(ndAddresses), ivPower(ivWatts))),
		tnGet("an unknown cluster", "admin", ivOverview+"?connectionId=nope", 200),
		of("energy settings and other limits", "c-green").tnBefore(guAll(ivLoad(ivLongAgo, 3), ivCopy("c-green", "Green"),
			tnSQL(green, `INSERT INTO settings (key, tenant_id, value) VALUES ('resource_thresholds', 'default', '{"cpu": {"warning": 30, "critical": 40}, "ram": {"warning": 40, "critical": 45}}')`))),
		of("a node that cannot measure its power", "c-virtual").tnBefore(guAll(ivCopy("c-virtual", "virtual"), ivPower("/proc/uptime:100.00 5.0\n/proc/uptime:101.00 6.0\n"))),
		of("a node that says too much", "c-odd").tnBefore(guAll(ivCopy("c-odd", "odd"), ivPower("/proc/uptime:1 5\n"+ivZone+"0/name:package-0\n"+ivZone+"0/energy_uj:0\n/proc/uptime:2 5\n"+ivZone+"0/name:package-0\n"+ivZone+"0/energy_uj:9000000000000\n"))),
		ivIn("fr", of("in French", "c-fr")).tnBefore(guAll(ivCopy("c-fr", "fr"))),
		ivIn("de", of("in German", "c-de")).tnBefore(guAll(ivCopy("c-de", "de"))),
		ivIn("zh-CN", of("in Chinese", "c-zh")).tnBefore(guAll(ivCopy("c-zh", "zh"))),
		ivIn("ko", of("in Korean", "c-ko")).tnBefore(guAll(ivCopy("c-ko", "ko"))),
		ivIn("es", of("in Spanish", "c-es")).tnBefore(guAll(ivCopy("c-es", "es"))),
		ivIn("xx", of("in no known language", "c-xx")).tnBefore(guAll(ivCopy("c-xx", "xx"))),
		of("days with fewer nodes are left out", "c-many").tnBefore(guAll(ivCopy("c-many", "many"), guAnswers(
			"GET /nodes", list{ivNode("pve1", "online", "cpu", 0.02, "maxcpu", 4, "mem", 1, "maxmem", 9), ivNode("pve2", "online", "cpu", 0.02, "maxcpu", 4, "mem", 1, "maxmem", 9), ivNode("pve4", "online", "cpu", 0.02, "maxcpu", 4, "mem", 1, "maxmem", 9), ivNode("pve5", "online", "maxcpu", 0)},
			"GET /nodes/pve2/rrddata", ivPoints(ivLongAgo.AddDate(0, 0, 2), 3, 0.1, 0.2, 0), "GET /nodes/pve4/rrddata", ivPoints(ivLongAgo.AddDate(0, 0, 2), 5, 0.1, 0.01, 0), "GET /nodes/pve5/rrddata", ivPoints(ivLongAgo.AddDate(0, 0, 2), 2, 0.1, 0.3, 0)))),
		of("the days before", "c-old").tnBefore(guAll(ivCopy("c-old", "old"), tnSQL(
			`INSERT INTO health_score_history (id, tenant_id, date, score, cpu_pct, ram_pct, storage_pct, connection_id, created_at) VALUES
				('h1', 'default', to_char(now() AT TIME ZONE 'UTC' - interval '3 days', 'YYYY-MM-DD') || '_c-old', 71, 1.5, NULL, 3, 'c-old', now()), ('h2', 'default', to_char(now() AT TIME ZONE 'UTC' - interval '5 days', 'YYYY-MM-DD') || '_c-old', 72, 1, 2, 3, 'c-old', now()),
				('h3', 'default', to_char(now() AT TIME ZONE 'UTC' - interval '95 days', 'YYYY-MM-DD') || '_c-old', 73, 1, 2, 3, 'c-old', now()), ('h4', 'mia', to_char(now() AT TIME ZONE 'UTC' - interval '5 days', 'YYYY-MM-DD') || '_c-old', 74, 1, 2, 3, 'c-old', now()),
				('h5', 'default', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD') || '_c-old', 75, 1, 2, 3, 'c-old', now())`))),
		of("a history up to today", "c-now").tnBefore(guAll(ivCopy("c-now", "now"), ivLabels, ivLoad(time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -19), 20))),
		of("without a history", "c-bare").tnBefore(guAll(ivCopy("c-bare", "bare"), guAnswers("GET /nodes/pve1/rrddata", list{}, "GET /nodes/pve2/rrddata", PVERefusal{500, "no"}))),
		of("a cluster that says little", "c-empty").tnBefore(guAll(ivCopy("c-empty", "empty"), guAnswers("GET /nodes", nil, "GET /cluster/resources", list{}))),
		of("a cluster that refuses", "c-shut").tnBefore(guAll(ivCopy("c-shut", "shut"), breakPVE(Unauthorized))),
		of("a cluster that is down", "c-down").tnBefore(guAll(ivCopy("c-down", "down"), breakPVE(Down))).tnBut("proxmox", tnRepeated),
		of("a token that cannot be opened", "c-bad").tnBefore(guAll(ivCopy("c-bad", "bad"), breakPVE(Healthy), tnSQL(`UPDATE "Connection" SET "apiTokenEnc" = 'broken' WHERE id = 'c-bad'`))),
	)
}

// ivModel stands in for the server of a language model. It is {{model}}.
type ivModel struct {
	mu    sync.Mutex
	calls []string
	reply func(w http.ResponseWriter, path string)
}

func (m *ivModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	sent, err := decode(body)
	if err != nil {
		sent = string(body)
	}
	call := obj{"call": r.Method + " " + r.URL.Path, "type": r.Header.Get("Content-Type"), "body": sent}
	if key := r.Header.Get("Authorization"); key != "" {
		call["authorization"] = key
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, encode(call))
	w.Header().Set("Content-Type", "application/json")
	m.reply(w, r.URL.Path)
}

func (m *ivModel) take() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	calls := m.calls
	m.calls = nil
	return calls
}

var ivModels sync.Map // *Side to *ivModel

func ivStartModel(t testing.TB, s *Side) {
	m := &ivModel{}
	server := httptest.NewServer(m)
	t.Cleanup(server.Close)
	s.AddStandIn("model", server.URL, m.take)
	ivModels.Store(s, m)
}

// ivSays sets what the model writes, in the form of Ollama and of others.
func ivSays(text string) func(testing.TB, *Side) {
	return ivReplies(func(w http.ResponseWriter, _ string) {
		_, _ = io.WriteString(w, encode(obj{"message": obj{"content": text}, "choices": list{obj{"message": obj{"content": text}}}}))
	})
}

func ivReplies(f func(http.ResponseWriter, string)) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		m, _ := ivModels.Load(s)
		m.(*ivModel).mu.Lock()
		defer m.(*ivModel).mu.Unlock()
		m.(*ivModel).reply = f
	}
}

func ivAssistant(settings string) func(testing.TB, *Side) {
	return tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('ai', 'default', '` + settings + `') ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`)
}

const (
	ivOutlook = "Here it is:\n```json\n" + `{"summary": "  All is well. ", "outlook": [
		{"ref": "[c1]", "resource": "ram", "risk": "low", "explanation": "Too low.", "action": "Wait."}, {"ref": "c1", "resource": "ram", "risk": "high", "explanation": "Twice."},
		{"ref": "estate", "resource": "cpu", "risk": "high", "explanation": " It grows. "}, {"ref": "p1", "resource": "storage", "risk": "high", "action": "Add disks."}, {"ref": "p2", "resource": "cpu", "risk": "high", "action": "No."},
		{"ref": "c1", "resource": "storage", "risk": "high", "action": "No."}, {"ref": "c9", "resource": "cpu", "risk": "high", "action": "No."}, {"ref": "c1", "resource": "cpu", "risk": "urgent", "action": "No."}, {"ref": "c1", "resource": "cpu", "risk": "medium"},
		{"ref": "c1", "resource": "cpu", "risk": "medium", "action": "Add a node."}, 5, null]}` + "\n```\nBye."
	ivRanking = `{"summary": "Start small.", "plan": [{"ref": "l3", "priority": "low", "explanation": "Move them.", "action": "To the busiest."}, {"ref": "l1", "priority": "urgent", "explanation": "Big."}, {"ref": "l1", "explanation": "Twice."}, {"ref": "l9", "action": "No."}, {"ref": "l2"}, null, 5]}`
)

func ivReadings() []Step {
	of := func(path, id string) string { return path + "?connectionId=" + id }
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		tnGet("the forecast by rules", "admin", ivForecast, 200).tnBefore(guAll(ivRename, ivDays, ivLoad(ivLongAgo, 45), ivStartModel, tnSQL(tnAcmeVDC...), tnSQL(ivMia), ivAssistant(`{"enabled": false}`))),
		tnGet("the plan by rules", "admin", ivPlan, 200),
		tnGet("the forecast again", "admin", ivForecast, 200),
		tnGet("the forecast as a visitor", "", ivForecast, 401),
		tnGet("the plan as a visitor", "", ivPlan, 401),
		tnGet("the forecast without the permission", "nobody", ivForecast, 403),
		tnGet("the plan without the permission", "nobody", ivPlan, 403),
		tnGet("the forecast as a viewer", "viewer", ivForecast, 200),
		tnGet("the forecast with a grant on another connection", "elsewhere", ivForecast, 200).tnBut("body.data", ivNarrow),
		tnGet("the plan with a grant on another connection", "elsewhere", ivPlan, 200).tnBut("body.data", ivNarrow),
		tnGet("the forecast of a cluster that is not granted", "elsewhere", of(ivForecast, "{{conn}}"), 200).tnBut("status", ivNarrow, "body", ivNarrow, "proxmox", ivNarrow),
		tnGet("the plan of a cluster that is not granted", "elsewhere", of(ivPlan, "{{conn}}"), 200).tnBut("status", ivNarrow, "body", ivNarrow),
		tnGet("the forecast with a grant on the connection", "scoped", of(ivForecast, "{{conn}}"), 200),
		tnGet("the forecast with a grant on a node", "scoped", ivForecast, 200).tnBefore(ivScope("node", "{{conn}}:pve1")).tnBut("body.data", ivNarrow),
		tnGet("the plan with a grant on a node", "scoped", ivPlan, 200).tnBut("body.data", ivNarrow),
		tnGet("the forecast of an unknown cluster", "admin", of(ivForecast, "nope"), 404),
		tnGet("the plan of an unknown cluster", "admin", of(ivPlan, "nope"), 404),
		tnGet("the forecast as an IaaS tenant", "acme", ivForecast, 200),
		tnGet("the plan as an IaaS tenant", "acme", ivPlan, 200),
		tnGet("the plan of a cluster of the provider", "acme", of(ivPlan, "{{conn}}"), 404),
		tnGet("the plan as an MSP tenant", "mia", ivPlan, 200),
		tnGet("the forecast by a model", "admin", ivForecast, 200).tnBefore(guAll(ivAssistant(`{"enabled": true, "provider": "ollama", "ollamaUrl": "{{model}}/", "ollamaModel": "m1"}`), ivSays(ivOutlook))),
		tnGet("the plan by a model", "admin", ivPlan, 200).tnBefore(ivSays(ivRanking)),
		tnGet("the forecast of the model again", "admin", ivForecast, 200),
		tnGet("a new forecast", "admin", ivForecast+"?refresh=1", 200).tnBefore(ivSays(`{"summary": "", "outlook": [{"ref": "c1", "resource": "ram", "risk": "high", "explanation": "N + 1 is lost."}]}`)),
		tnGet("a forecast that says nothing", "admin", ivForecast+"?refresh=1", 200).tnBefore(ivSays("I cannot.")),
		tnGet("a plan that says nothing", "admin", ivPlan+"?refresh=1", 200).tnBefore(ivSays(`{"plan": {}, "summary": 5}`)),
		tnGet("a model that fails", "admin", ivPlan+"?refresh=1", 200).tnBefore(ivReplies(func(w http.ResponseWriter, _ string) { http.Error(w, "no", 500) })),
		tnGet("a model that does not write JSON", "admin", ivForecast+"?refresh=1", 200).tnBefore(ivReplies(func(w http.ResponseWriter, _ string) { _, _ = io.WriteString(w, "<html>") })),
		ivIn("fr", tnGet("a forecast in French", "admin", ivForecast, 200)).tnBefore(ivSays(ivOutlook)).tnBut("proxmox", ivOneRead),
		ivIn("de", tnGet("a plan in German", "admin", ivPlan, 200)).tnBefore(ivSays(ivRanking)).tnBut("proxmox", ivOneRead),
		ivIn("xx", tnGet("a plan in no known language", "admin", ivPlan+"?refresh=1", 200)),
		tnGet("a compatible server", "admin", ivForecast, 200).tnBefore(ivAssistant(`{"enabled": true, "provider": "openai", "openaiBaseUrl": "{{model}}/v1/", "openaiModel": "m2", "openaiKey": "secret"}`)),
		tnGet("a compatible server without a key", "admin", ivForecast, 200).tnBefore(ivAssistant(`{"enabled": true, "provider": "openai", "openaiBaseUrl": "{{model}}/v1", "openaiModel": "m2", "openaiKey": ""}`)),
		tnGet("a provider without a key", "admin", ivPlan, 200).tnBefore(ivAssistant(`{"enabled": true, "provider": "anthropic", "anthropicModel": "m3"}`)),
		tnGet("a model without a name", "admin", ivForecast, 200).tnBefore(ivAssistant(`{"enabled": true, "provider": "ollama", "ollamaUrl": "{{model}}"}`)),
		tnGet("a forbidden address", "admin", ivForecast, 500).tnBefore(ivAssistant(`{"enabled": true, "provider": "ollama", "ollamaUrl": "http://169.254.169.254/x", "ollamaModel": "m1"}`)).tnBut("body.error", tnHidden),
		tnGet("an address that is none", "admin", ivPlan, 500).tnBefore(ivAssistant(`{"enabled": true, "provider": "ollama", "ollamaUrl": "ftp://example.test", "ollamaModel": "m1"}`)).tnBut("body.error", tnHidden),
		tnGet("the plan of a cluster without waste", "admin", of(ivPlan, "c-calm"), 200).tnBefore(guAll(ivAssistant(`{"enabled": true, "provider": "ollama", "ollamaUrl": "{{model}}", "ollamaModel": "m1"}`), ivCopy("c-calm", "calm"), guAnswers(
			"GET /nodes", list{pveNode("pve1")}, "GET /cluster/resources", list{}))),
		tnGet("the forecast of a calm cluster", "admin", of(ivForecast, "c-calm"), 200).tnBefore(ivAssistant(`{"enabled": false}`)),
		tnGet("the forecast of a cluster that is down", "admin", of(ivForecast, "c-down"), 200).tnBefore(guAll(ivCopy("c-down", "down"), breakPVE(Unauthorized))),
		tnLost("the forecast without a database", "admin", ivForecast).tnBut("body.error", tnHidden),
		tnLost("the plan without a database", "admin", ivPlan).tnBut("body.error", tnHidden),
	)
}

var ivPrinters sync.Map // address to *ivModel

func ivRenderer(t testing.TB) map[string]string {
	m := &ivModel{reply: ivPrints}
	server := httptest.NewServer(m)
	t.Cleanup(server.Close)
	ivPrinters.Store(server.URL, m)
	return map[string]string{"PROXCENTER_REPORTING_URL": server.URL}
}

func ivPrints(w http.ResponseWriter, _ string) {
	w.Header().Set("Content-Type", "application/pdf")
	_, _ = io.WriteString(w, "%PDF-1.7 a report")
}

func ivStartPrinter(_ testing.TB, s *Side) {
	address := s.Setting("PROXCENTER_REPORTING_URL")
	m, _ := ivPrinters.Load(address)
	s.AddStandIn("printer", address, m.(*ivModel).take)
	ivModels.Store(s, m)
}

func ivReport() []Step {
	of := func(id string) string { return ivPDF + "?connectionId=" + id }
	const looks = `INSERT INTO settings (key, tenant_id, value) VALUES ('branding', 'default', '{"enabled": true, "appName": "Acme <Cloud>", "primaryColor": "#112233", "logoUrl": "/api/v1/settings/branding/serve/logo.svg?t=1"}')`
	return cnJoin(cnStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		tnGet("a report", "admin", ivPDF, 200).tnBefore(guAll(ivRename, ivDays, ivLabels, ivStartPrinter, ivLoad(ivLongAgo, 45), tnSQL(tnAcmeVDC...), tnSQL(ivMia))),
		tnGet("a report as a visitor", "", ivPDF, 401),
		tnGet("a report without the permission", "nobody", ivPDF, 403),
		tnGet("a report with a grant on another connection", "elsewhere", ivPDF, 200).tnBut("printer", ivNarrow),
		tnGet("a report of a cluster that is not granted", "elsewhere", of("{{conn}}"), 200).tnBut("status", ivNarrow, "body", ivNarrow, "headers", ivNarrow, "proxmox", ivNarrow, "printer", ivNarrow),
		tnGet("a report with a grant on the connection", "scoped", of("{{conn}}"), 200),
		tnGet("a report with a grant on a node", "scoped", ivPDF, 200).tnBefore(ivScope("node", "{{conn}}:pve1")).tnBut("printer", ivNarrow),
		tnGet("a report of an unknown cluster", "admin", of("nope"), 404),
		tnGet("a report as an IaaS tenant", "acme", ivPDF, 200),
		tnGet("a report as an MSP tenant", "mia", ivPDF, 200),
		ivIn("fr", tnGet("a report in French", "admin", of("c-odd"), 200)).tnBefore(guAll(ivCopy("c-odd", `Île "de" <France> / ../x`), tnSQL(looks,
			`INSERT INTO uploaded_assets (tenant_id, kind, slot, ext, content_type, data, updated_at) VALUES ('default', 'branding', 'logo', 'svg', 'image/svg+xml', '<svg/>', now())`))),
		tnGet("a report without a logo", "admin", ivPDF, 200).tnBefore(tnSQL(`DELETE FROM uploaded_assets`)).tnBut("printer", ivLastMinute),
		ivIn("xx", tnGet("a report in no known language", "admin", of("{{conn}}"), 200)).tnBefore(tnSQL(`UPDATE settings SET value = '{"enabled": false, "appName": "Hidden", "primaryColor": "#445566"}' WHERE key = 'branding'`)),
		tnGet("a report of a cluster that says little", "admin", of("c-empty"), 200).tnBefore(guAll(ivCopy("c-empty", "empty"), guAnswers("GET /nodes", list{ivNode("pve1", "online")}, "GET /cluster/resources", list{}))),
		tnGet("a printer that fails", "admin", ivPDF, 503).tnBefore(ivReplies(func(w http.ResponseWriter, _ string) { http.Error(w, strings.Repeat("no ", 100), 500) })).tnBut("printer", ivLastMinute),
		tnGet("a printer that hangs up", "admin", ivPDF, 503).tnBefore(ivReplies(func(http.ResponseWriter, string) { panic(http.ErrAbortHandler) })).tnBut("printer", ivLastMinute),
		tnLost("a report without a database", "admin", ivPDF).tnBut("body.error", tnHidden),
	)
}
