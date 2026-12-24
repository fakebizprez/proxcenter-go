package harness

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	scenarios["compliance-hardening"], prepared["compliance-hardening"] = cpHardening(), cpRelay
	scenarios["compliance-accepted"], licensed["compliance-accepted"] = cpAccepted(), true
	scenarios["compliance-reports"], prepared["compliance-reports"] = cpReports(), cpBoth(cpRelay, cpRenderer)
	scenarios["compliance-jobs"], licensed["compliance-jobs"], prepared["compliance-jobs"] = cpJobs(), true, cpRenderer
}

const (
	cpHard    = cpRoot + "/hardening/{{conn}}"
	cpAccept  = cpHard + "/acceptances"
	cpFrames  = cpRoot + "/frameworks"
	cpReport  = cpFrames + "/cmmc-l2/report?connectionId={{conn}}"
	cpJob     = cpRoot + "/report-jobs"
	cpOneJob  = cpJob + "/{{job}}"
	cpPDF     = cpOneJob + "/download"
	cpFarAway = 4102444800 // 2100
)

// cpStage is cnStage with SSH access that is still switched off.
func cpStage(users ...string) []Step {
	steps := cnStage(users...)
	for i := range steps {
		if steps[i].Name == "add a connection" {
			steps[i].JSON = obj{"name": "lab", "type": "pve", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken, "sshEnabled": true, "sshUser": "root", "sshAuthMethod": "password", "sshPassword": SSHPassword}
		}
	}
	return steps
}

var cpNoSSH = tnSQL(`UPDATE "Connection" SET "sshEnabled" = false`)

// cpSSH lets SSH reach the first node. The second one refuses the connection,
// so that the order in which the nodes answer does not matter.
func cpSSH(t testing.TB, s *Side) {
	tnSQL(cnSSHPort, `UPDATE "Connection" SET "sshEnabled" = true WHERE id = '{{conn}}'`, `DELETE FROM "ManagedHost"`,
		`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "sshPort", "updatedAt") VALUES ('m1', '{{conn}}', 'pve1', '127.0.0.1', NULL, NULL, now()), ('m2', '{{conn}}', 'pve2', '10.0.0.9', 'localhost', 1, now())`)(t, s)
	s.SSH.ReplyWith(func(string) SSHReply { return SSHReply{Output: cpPrinted} })
}

const cpPrinted = `###CIS_SECTION:kernel_modules###
OK:cramfs
LOADED:usb_storage
###CIS_SECTION:coredumps###
Storage=none
* hard core 0
2
###CIS_SECTION:mount_options###
rw,nosuid,nodev
NOT_MOUNTED
###CIS_SECTION:auto_updates###
INSTALLED
enabled
###CIS_SECTION:sshd_config###
port 22
ciphers aes256-gcm@openssh.com,aes128-cbc
permitrootlogin yes
maxauthtries 3
clientaliveinterval 300
clientalivecountmax 3
###CIS_SECTION:sysctl_net###
1
0
0
0
0
0
1
1
1
0
0
###CIS_SECTION:services###
active
---bluetooth---
inactive
---cups---
###CIS_SECTION:suid_files###
45
---
/usr/bin/<su>
###CIS_SECTION:login_banner###
Debian GNU/Linux
###CIS_SECTION:password_aging###
PASS_MAX_DAYS	99999
###CIS_SECTION:fail2ban###
INSTALLED
active
`

const cpKeySeen = "With a license, Node asks the orchestrator to run the command. Go connects to the node itself and notes when it last saw its key."

// cpAnswers is a cluster with something to say on most checks.
var cpAnswers = guAnswers(
	"GET /cluster/firewall/options", obj{"enable": 1, "policy_out": "drop"},
	"GET /access/users", list{obj{"userid": "root@pam", "enable": 1}, obj{"userid": "ann@pve", "enable": 1, "tokens": list{obj{"tokenid": "test-ci"}}}, obj{"userid": "bob@pve", "enable": 0}, obj{"userid": "eve@pam"}},
	"GET /access/tfa", list{obj{"userid": "root@pam", "type": "totp"}, obj{"userid": "ann@pve"}},
	"GET /cluster/backup", list{obj{"id": "nightly", "enabled": 1, "storage": "nfs"}, obj{"id": "off", "enabled": 0, "storage": "nfs"}, obj{"id": "safe", "storage": "pbs"}, obj{"id": "nowhere"}},
	"GET /storage", list{obj{"storage": "nfs", "type": "nfs"}, obj{"storage": "pbs", "type": "pbs", "encryption-key": "ab:cd"}},
	"GET /cluster/ha/resources", list{obj{"sid": "vm:100"}},
	"GET /cluster/replication", list{obj{"id": "100-0", "disable": 1}},
	"GET /pools", list{obj{"poolid": "apps", "members": list{obj{"id": "qemu/100"}}}, obj{"poolid": "empty"}},
	"GET /nodes/pve1/subscription", obj{"status": "active", "level": "s"},
	"GET /nodes/pve2/subscription", obj{"status": "notfound"},
	"GET /nodes/pve2/apt/repositories", obj{"files": list{obj{"enabled": 1, "uris": list{"https://enterprise.proxmox.com/debian/pve"}}}, "standard-repos": list{obj{"handle": "enterprise", "status": 1}}},
	"GET /nodes/pve1/certificates/info", list{obj{"filename": "pve-ssl.pem", "notafter": 5}, obj{"filename": "pveproxy-ssl.pem", "notafter": cpFarAway, "issuer": "a", "subject": "b"}},
	"GET /nodes/pve2/certificates/info", list{obj{"filename": "pve-ssl.pem", "notafter": 1000}},
	"GET /nodes/pve1/firewall/options", obj{"enable": 1, "log_level_in": "info"},
	"GET /nodes/pve1/qemu/100/firewall/options", obj{"enable": 1, "ipfilter": 1},
	"GET /nodes/pve1/qemu/100/firewall/rules", list{obj{"type": "group", "action": "web"}},
	"GET /nodes/pve1/qemu/100/config", obj{"name": "web", "net0": "virtio=x,bridge=vmbr0,tag=5", "agent": "1,fstrim_cloned_disks=1", "bios": "ovmf", "cpu": "host", "usb0": "host=1234:5678"},
	"GET /nodes/pve2/lxc/200/config", obj{"hostname": "dns", "net0": "name=eth0"},
)

const cpMine = `INSERT INTO compliance_risk_acceptances (id, tenant_id, connection_id, check_id, justification, accepted_by, accepted_at, expires_at) VALUES
	('r1', 'default', '{{conn}}', 'vm_cpu_isolation', 'A lab machine <only>', 'admin@example.test', '2024-01-01', NULL),
	('r2', 'default', '{{conn}}', 'tls_certificates', 'Renewed by hand soon', 'admin@example.test', '2024-01-02', '2099-01-01'),
	('r3', 'default', '{{conn}}', 'admins_tfa', 'It was fine last year', 'admin@example.test', '2024-01-03', '2024-02-01'),
	('r4', 'default', '{{conn}}', 'cluster_fw_enabled', 'Accepted, and it passes', 'admin@example.test', '2024-01-04', NULL),
	('r5', 'mia', '{{conn}}', 'no_default_tokens', 'Accepted by a stranger', 'mia@example.test', '2024-01-05', NULL)`

const cpWeights = `INSERT INTO compliance_profile_checks (id, tenant_id, profile_id, check_id, enabled, weight, control_ref, category) VALUES
	('w1', 'default', 'p-lab', 'vm_ip_filter', true, 1.5, 'A.1', 'vm'), ('w2', 'default', 'p-lab', 'cluster_policy_in', true, 9, '', 'cluster'), ('w3', 'default', 'p-lab', 'root_tfa', false, 1, NULL, NULL),
	('w4', 'default', 'p-lab', 'vm_cpu_isolation', true, 0.1, NULL, NULL), ('w5', 'default', 'p-lab', 'unknown', true, 1, NULL, NULL), ('w6', 'default', 'p-lab', 'ssh_strong_ciphers', true, 1.25, 'A.2', NULL),
	('w7', 'default', 'p-lab', 'admins_tfa', true, 1, NULL, NULL)`

func cpHardening() []Step {
	of := func(name, query string) Step { return tnGet(name, "admin", cpHard+query, 200) }
	return cnJoin(cpStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		of("a cluster that says little", "").tnBefore(guAll(cpNoSSH, tnSQL(tnAcmeVDC...))),
		of("once more", "").tnBefore(cpAnswers), of("read again", "?refresh=1"), of("refresh must be 1", "?refresh=true"),
		of("one node", "?node=pve1"), of("an unknown node", "?node=nope"), of("no node", "?node="),
		of("over SSH", "").tnBefore(cpSSH).tnBut("database.ssh_host_keys", cpKeySeen),
		of("one node over SSH", "?node=pve1&refresh=1"), of("a node without SSH", "?node=pve2"),
		of("accepted risks", "").tnBefore(tnSQL(cpMine)),
		of("a profile", "?profileId=p-lab").tnBefore(guAll(cpProfileRows, tnSQL(cpWeights, `UPDATE compliance_profiles SET is_active = false`))),
		of("a profile on a node", "?profileId=p-lab&node=pve1"), of("an unknown profile", "?profileId=nope"), of("a profile of another tenant", "?profileId=p-mia"), of("a profile without checks", "?profileId=p-all"),
		of("the active profile", "").tnBefore(tnSQL(`UPDATE compliance_profiles SET is_active = true WHERE id = 'p-lab'`)),
		of("another profile than the active one", "?profileId=p-all"),
		of("the active profile of another connection", "").tnBefore(tnSQL(`UPDATE compliance_profiles SET is_active = id = 'p-other'`)),
		of("a machine that hangs up", "?refresh=1").tnBefore(func(_ testing.TB, s *Side) {
			s.SSH.ReplyWith(func(string) SSHReply { return SSHReply{Output: "half", Code: 1} })
		}),
		of("nothing is kept", "").tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('compliance.collection', 'default', '{"cacheMinutes": 0, "guestConcurrency": 1}')`)),
		tnGet("as a visitor", "", cpHard, 401), tnGet("without the permission", "nobody", cpHard, 403), tnGet("with a grant on another connection", "elsewhere", cpHard, 403),
		tnGet("with a grant on the connection", "scoped", cpHard, 403),
		tnGet("as an IaaS tenant", "acme", cpHard, 404), tnGet("of the provider as an MSP tenant", "mia", cpHard, 404),
		tnGet("an unknown connection", "admin", cpRoot+"/hardening/nope", 404),
		of("the cluster is down", "").tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", cpHard).tnBut("body.error", tnHidden),
	)
}

func cpAccepted() []Step {
	add := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", cpAccept, body, status)
	}
	drop := func(name, as, id string, status int) Step {
		return tnSend(name, as, "DELETE", cpAccept+"?checkId="+id, nil, status)
	}
	risk := func(justification, until any) obj {
		return obj{"check_id": "root_tfa", "justification": justification, "expires_at": until}
	}
	const why = "It is a lab without users"
	return cnJoin(cpStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		tnGet("none", "admin", cpAccept, 200).tnBefore(tnSQL(tnAcmeVDC...)),
		add("accept", "admin", risk(why, nil), 200),
		add("accept again", "scoped", risk("  "+why+" at all  ", "2099-05-06"), 200),
		add("accept until a moment", "admin", obj{"check_id": " fs_integrity ", "justification": why, "expires_at": "2099-05-06T10:00:00+02:00"}, 200),
		add("accept with an empty date", "admin", obj{"check_id": "svc_ntp_sync", "justification": why, "expires_at": ""}, 200),
		add("an unknown check", "admin", obj{"check_id": "k8s_run_as_root", "justification": why}, 400), add("no check", "admin", obj{}, 400), add("a check that is a number", "admin", obj{"check_id": 5}, 400),
		add("a short reason", "admin", risk("   too short", nil), 400), add("no reason", "admin", risk(nil, nil), 400), add("a long reason", "admin", risk(strings.Repeat("x", 1001), nil), 400),
		add("a reason as long as it may be", "admin", risk(strings.Repeat("é", 1000), nil), 200), add("a reason with emoji", "admin", risk(strings.Repeat("🙂", 501), nil), 400), add("a short reason with emoji", "admin", risk(strings.Repeat("🙂", 5), nil), 200),
		add("no date", "admin", risk(why, "soon"), 400), add("a date as a number", "admin", risk(why, 4102444800), 400), add("a date in the past", "admin", risk(why, "2024-01-01"), 400), add("a date that is false", "admin", risk(why, false), 400),
		add("a list", "admin", list{}, 400), tnRaw("broken JSON", "admin", "POST", cpAccept, `{`, 400), tnRaw("null", "admin", "POST", cpAccept, `null`, 400),
		tnGet("list", "scoped", cpAccept, 200).tnBefore(tnSQL(`INSERT INTO compliance_risk_acceptances (id, tenant_id, connection_id, check_id, justification, accepted_by, accepted_at, expires_at) VALUES ('old', 'default', '{{conn}}', 'ha_enabled', 'It was fine', 'x', '2024-01-01', '2024-02-01'), ('mia', 'mia', '{{conn}}', 'ha_enabled', 'Hidden', 'x', '2024-01-01', NULL)`)),
		add("accept as a visitor", "", risk(why, nil), 401), add("accept without the permission", "nobody", risk(why, nil), 403), add("accept with a grant on another connection", "elsewhere", risk(why, nil), 403),
		add("accept as an IaaS tenant", "acme", risk(why, nil), 404), add("accept for the provider as an MSP tenant", "mia", risk(why, nil), 404),
		tnGet("list as a visitor", "", cpAccept, 401), tnGet("list without the permission", "nobody", cpAccept, 403), tnGet("list with a grant on another connection", "elsewhere", cpAccept, 403),
		tnGet("list as an IaaS tenant", "acme", cpAccept, 404), tnGet("list of the provider as an MSP tenant", "mia", cpAccept, 404), tnGet("list of an unknown connection", "admin", cpRoot+"/hardening/nope/acceptances", 404),
		drop("withdraw as a visitor", "", "root_tfa", 401), drop("withdraw without the permission", "nobody", "root_tfa", 403), drop("withdraw with a grant on another connection", "elsewhere", "root_tfa", 403),
		drop("withdraw as an IaaS tenant", "acme", "root_tfa", 404), drop("withdraw for the provider as an MSP tenant", "mia", "ha_enabled", 404),
		drop("withdraw an unknown check", "admin", "nope", 400), drop("withdraw no check", "admin", "", 400), drop("withdraw what was not accepted", "admin", "vm_ip_filter", 404),
		drop("withdraw", "scoped", "root_tfa", 200), drop("withdraw again", "admin", "root_tfa", 404),
		tnLost("the database is lost", "admin", cpAccept).tnBut("status", cnUnchecked, "body.error", cnUnchecked),
	)
}

// cpPrinter stands in for the program that makes PDF files. It answers when it
// is told to, so that a scenario can look at a report in the making.
type cpPrinter struct {
	mu     sync.Mutex
	calls  []string
	gate   chan struct{} // nil answers at once
	status int
}

var (
	cpPrinters sync.Map // address or *Side to *cpPrinter
	cpPictures = regexp.MustCompile(`data:image/png;base64,[A-Za-z0-9+/=]+`)
)

func (p *cpPrinter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	page, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	gate := p.gate
	p.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
	}
	short := cpPictures.ReplaceAllStringFunc(string(page), func(picture string) string {
		return fmt.Sprintf("a picture, sha256 %x", sha256.Sum256([]byte(picture)))
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, encode(obj{"call": r.Method + " " + r.URL.Path, "type": r.Header.Get("Content-Type"), "body": short}))
	if p.status != 0 {
		http.Error(w, "no paper", p.status)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	_, _ = io.WriteString(w, "%PDF-1.7 a report")
}

func cpRenderer(t testing.TB) map[string]string {
	p := &cpPrinter{}
	server := httptest.NewServer(p)
	t.Cleanup(server.Close)
	cpPrinters.Store(server.URL, p)
	return map[string]string{"PROXCENTER_REPORTING_URL": server.URL}
}

// cpRecordedOn makes today look like the day a recording was made, and so for
// the days after it, because reports and forecasts name days.
func cpRecordedOn(day string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		then, err := time.Parse(time.DateOnly, day)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		for i := range 7 {
			s.mask.hide(now.AddDate(0, 0, i).Format(time.DateOnly), then.AddDate(0, 0, i).Format(time.DateOnly))
		}
	}
}

func cpStartPrinter(t testing.TB, s *Side) {
	cpRecordedOn("2026-12-24")(t, s)
	address := s.Setting("PROXCENTER_REPORTING_URL")
	p, _ := cpPrinters.Load(address)
	cpPrinters.Store(s, p)
	s.AddStandIn("printer", address, func() []string {
		p := p.(*cpPrinter)
		p.mu.Lock()
		defer p.mu.Unlock()
		calls := p.calls
		p.calls = nil
		return calls
	})
}

// cpPrint changes how the printer answers.
func cpPrint(change func(*cpPrinter)) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		p, _ := cpPrinters.Load(s)
		p.(*cpPrinter).mu.Lock()
		defer p.(*cpPrinter).mu.Unlock()
		change(p.(*cpPrinter))
	}
}

var (
	cpHold = cpPrint(func(p *cpPrinter) { p.gate = make(chan struct{}) })
	cpGo   = cpPrint(func(p *cpPrinter) { close(p.gate); p.gate = nil })
)

// cpPrinted waits until the server had time to take the answer of the printer.
func cpSoon(testing.TB, *Side) { time.Sleep(500 * time.Millisecond) }

func cpReports() []Step {
	of := func(framework, query string) string { return cpFrames + "/" + framework + "/report?" + query }
	const at = "connectionId={{conn}}"
	const looks = `INSERT INTO settings (key, tenant_id, value) VALUES ('branding', 'default', '{"enabled": true, "appName": "Acme \"<Cloud>\" \\ x", "primaryColor": "#fde68a"}')`
	return cnJoin(cpStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		tnGet("frameworks", "admin", cpFrames+"?"+at, 200).tnBefore(guAll(cpAnswers, cpSSH, cpStartPrinter, tnSQL(tnAcmeVDC...), tnSQL(cpMine))).tnBut("database.ssh_host_keys", cpKeySeen),
		tnGet("frameworks with a grant on the connection", "scoped", cpFrames+"?"+at, 200),
		tnGet("frameworks of no connection", "admin", cpFrames, 400), tnGet("frameworks of an unknown connection", "admin", cpFrames+"?connectionId=nope", 404),
		tnGet("frameworks as a visitor", "", cpFrames+"?"+at, 401), tnGet("frameworks without the permission", "nobody", cpFrames+"?"+at, 403), tnGet("frameworks with a grant on another connection", "elsewhere", cpFrames+"?"+at, 403),
		tnGet("frameworks as an IaaS tenant", "acme", cpFrames+"?"+at, 404), tnGet("frameworks of the provider as an MSP tenant", "mia", cpFrames+"?"+at, 404),
		tnGet("a report", "admin", cpReport, 200),
		tnGet("a report with a grant on the connection", "scoped", of("iso-27001-2022", at), 200),
		tnSend("rename the connection", "admin", "PATCH", cnConn, obj{"name": `Lab "one" <x> / ../y é`}, 200),
		tnGet("a report with other looks", "admin", of("nist-800-53-r5", at), 200).tnBefore(tnSQL(looks)),
		tnGet("a report of no connection", "admin", of("cmmc-l2", ""), 400), tnGet("a report on an unknown framework", "admin", of("nope", at), 400), tnGet("a report on the framework of Kubernetes", "admin", of("cis-kubernetes", at), 400),
		tnGet("a report of an unknown connection", "admin", of("cmmc-l2", "connectionId=nope"), 404),
		tnGet("a report as a visitor", "", cpReport, 401), tnGet("a report without the permission", "nobody", cpReport, 403), tnGet("a report with a grant on another connection", "elsewhere", cpReport, 403),
		tnGet("a report as an IaaS tenant", "acme", cpReport, 404), tnGet("a report of the provider as an MSP tenant", "mia", cpReport, 404),
		tnGet("a printer that fails", "admin", cpReport, 503).tnBefore(cpPrint(func(p *cpPrinter) { p.status = 500 })),
		tnGet("a cluster of one node", "admin", of("cis-controls-v8-1", at), 200).tnBefore(guAll(cpPrint(func(p *cpPrinter) { p.status = 0 }), cpNoSSH, guAnswers("GET /nodes", list{pveNode("pve1")}))),
		tnGet("a cluster without nodes", "admin", of("nist-800-171-r3", at), 200).tnBefore(guAll(tnSQL(`DELETE FROM compliance_risk_acceptances`, `INSERT INTO settings (key, tenant_id, value) VALUES ('compliance.collection', 'default', '{"cacheMinutes": 0}')`), breakPVE(Down))).tnBut("proxmox", tnRepeated),
		tnLost("frameworks without a database", "admin", cpFrames+"?"+at).tnBut("status", cnUnchecked, "body.error", cnUnchecked),
		tnLost("a report without a database", "admin", cpReport).tnBut("status", cnUnchecked, "body.error", cnUnchecked),
	)
}

func cpJobs() []Step {
	start := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", cpJob, body, status) }
	lab := obj{"frameworkId": "cmmc-l2", "connectionId": "{{conn}}"}
	return cnJoin(cpStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		tnGet("frameworks", "admin", cpFrames+"?connectionId={{conn}}", 200).tnBefore(guAll(cpAnswers, cpNoSSH, cpStartPrinter, tnSQL(tnAcmeVDC...))),
		start("start", "admin", lab, 202).tnBefore(cpHold).tnSave("job", "data.id"),
		tnGet("look at it", "admin", cpOneJob, 200), tnGet("fetch it too soon", "admin", cpPDF, 409),
		tnGet("look at it as another user", "scoped", cpOneJob, 404), tnGet("fetch it as another user", "scoped", cpPDF, 404), tnGet("look at it as a visitor", "", cpOneJob, 401), tnGet("fetch it as a visitor", "", cpPDF, 401),
		tnGet("look at an unknown one", "admin", cpJob+"/nope", 404), tnGet("fetch an unknown one", "admin", cpJob+"/nope/download", 404),
		tnGet("the printer is done", "nobody", cpJob+"/nope", 404).tnBefore(guAll(cpGo, cpSoon)),
		tnGet("look at the finished one", "admin", cpOneJob, 200), tnGet("fetch it", "admin", cpPDF, 200), tnGet("fetch it again", "admin", cpPDF, 200),
		start("start with a grant on the connection", "scoped", lab, 202).tnBefore(cpPrint(func(p *cpPrinter) { p.status = 500; p.gate = make(chan struct{}) })).tnSave("job", "data.id"),
		tnGet("the printer fails", "nobody", cpJob+"/nope", 404).tnBefore(guAll(cpGo, cpSoon)),
		tnGet("look at the failed one", "scoped", cpOneJob, 200), tnGet("fetch the failed one", "scoped", cpPDF, 409),
		tnGet("look at it after the grant is gone", "scoped", cpOneJob, 403).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_target = 'not-used' WHERE id = 'h2'`)), tnGet("fetch it after the grant is gone", "scoped", cpPDF, 403),
		start("start as a visitor", "", lab, 401), start("start without the permission", "nobody", lab, 403), start("start with a grant on another connection", "elsewhere", lab, 403),
		start("start as an IaaS tenant", "acme", lab, 404), start("start for the provider as an MSP tenant", "mia", lab, 404),
		start("start nothing", "admin", obj{}, 400), start("start without a framework", "admin", obj{"connectionId": "{{conn}}"}, 400), start("start an unknown framework", "admin", obj{"frameworkId": "nope", "connectionId": "{{conn}}"}, 400),
		start("start with numbers", "admin", obj{"frameworkId": 1, "connectionId": 2}, 400), start("start for an unknown connection", "admin", obj{"frameworkId": "cmmc-l2", "connectionId": "nope"}, 404),
		tnRaw("start with broken JSON", "admin", "POST", cpJob, `{`, 400), tnRaw("start with null", "admin", "POST", cpJob, `null`, 400),
		start("first of many", "admin", lab, 202).tnBefore(cpPrint(func(p *cpPrinter) { p.gate = make(chan struct{}) })).tnSave("job", "data.id"),
		start("second", "admin", lab, 202), start("third", "admin", lab, 202), start("fourth", "admin", lab, 202), start("fifth", "admin", lab, 202), start("one too many", "admin", lab, 429),
		tnGet("the printer goes on", "nobody", cpJob+"/nope", 404).tnBefore(guAll(cpGo, cpSoon)),
		start("a new one takes the place of the oldest", "admin", lab, 202).tnBefore(cpHold), tnGet("look at the oldest", "admin", cpOneJob, 404),
		tnGet("the printer ends", "nobody", cpJob+"/nope", 404).tnBefore(guAll(cpGo, cpSoon)),
	)
}
