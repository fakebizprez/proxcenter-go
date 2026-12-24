package harness

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The backup scenarios use the users of tnStage and the Backup Server c-pbs. In
// its datastore main, the tenant acme has the namespace tenant-a and globex has
// tenant-b. The root namespace belongs to nobody.
const (
	bkPBS = "/api/v1/pbs/c-pbs"

	bkOut      = "Node answers a download that fails with plain text. Go does so too, but says less about its own errors."
	bkFormOnly = "Go refuses a name that no Backup Server accepts. Node passes it on."
)

// bkBound gives acme and globex their namespaces on c-pbs.
var bkBound = append(slices.Clone(tnAcmeVDC),
	`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-globex', 'globex', '{{conn}}', 'Globex lab', 'globex-lab', 'theirs')`,
	`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn3', 'v-globex', 'pve2')`,
	`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', 'c-pbs', 'main', 'tenant-a'), ('b2', 'v-globex', 'c-pbs', 'main', 'tenant-b')`)

func bkStage(users ...string) []Step {
	return append(tnStage(users...),
		tnSend("add a backup server", "admin", "POST", "/api/v1/connections", obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}, 201),
		tnGet("name the backup server", "admin", "/api/v1/connections?type=pbs", 200).tnBefore(func(t testing.TB, s *Side) {
			tnSQL(`UPDATE "Connection" SET id = 'c-pbs' WHERE type = 'pbs'`)(t, s)
			tnSQL(bkBound...)(t, s)
			bkAnswers(s)
		}))
}

// bkAnswers adds what the routes ask besides the usual answers.
func bkAnswers(s *Side) {
	const node, store = "/nodes/localhost", "/admin/datastore/main"
	task := func(kind string) string {
		return "UPID:pbs:000002F1:0000061C:00000000:693F5700:" + kind + "::root@pam!harness:"
	}
	for call, data := range map[string]any{
		"GET /access/acl":                                 list{obj{"path": "/", "propagate": true, "roleid": "Admin", "ugid": "root@pam", "ugid_type": "user"}},
		"GET /access/roles":                               list{obj{"roleid": "Admin", "privs": list{"Sys.Audit", "Datastore.Modify"}, "comment": "all"}},
		"GET /access/users":                               list{obj{"userid": "root@pam", "enable": true, "tokens": list{obj{"tokenid": "root@pam!harness"}}}},
		"GET " + node + "/certificates/info":              list{obj{"filename": "proxy.pem", "fingerprint": "AA:BB", "notafter": 1828742400, "san": list{"pbs"}}},
		"GET " + node + "/disks/list":                     list{obj{"name": "sda", "size": 480103981056, "wearout": 1.5, "used": "zfs"}},
		"GET " + node + "/disks/directory":                list{obj{"path": "/mnt/datastore/main", "device": "/dev/sdb1"}},
		"GET " + node + "/disks/zfs":                      list{obj{"name": "tank", "health": "ONLINE", "frag": 1}},
		"GET " + node + "/config":                         obj{"description": "# Notes\n<b>", "http-proxy": "http://proxy"},
		"GET /config/notifications/endpoints/smtp":        list{obj{"name": "mail", "server": "smtp.example.test", "type": "other"}},
		"GET /config/notifications/endpoints/gotify":      list{obj{"name": "push", "server": "https://gotify.example.test"}},
		"GET /config/notifications/endpoints/webhook":     obj{"odd": 1},
		"GET /config/notifications/matchers":              list{obj{"name": "default-matcher", "mode": "all", "target": list{"mail"}}},
		"GET /config/notifications/targets":               list{obj{"name": "mail", "type": "smtp", "origin": "user-created"}},
		"GET /config/remote":                              list{obj{"name": "offsite", "host": "10.0.0.8", "auth-id": "sync@pbs"}},
		"GET " + node + "/apt/repositories":               obj{"digest": "0123", "files": list{}, "errors": list{}, "standard-repos": list{obj{"handle": "enterprise", "status": true}}},
		"GET /config/s3":                                  list{obj{"id": "minio", "endpoint": "s3.example.test"}},
		"GET " + node + "/services":                       list{obj{"service": "proxmox-backup", "state": "running", "desc": "API"}},
		"GET " + node + "/subscription":                   obj{"status": "notfound", "message": "There is no subscription key", "serverid": "ABC"},
		"GET " + node + "/journal":                        list{"cursor-a", "Dec 14 00:00:00 pbs sshd[1]: Started.", "Dec 14 00:00:01 pbs proxmox-backup[2]: ok", 5, nil, "cursor-b"},
		"GET " + node + "/syslog":                         list{obj{"n": 1, "t": "old sshd line"}, obj{"n": 2}},
		"GET /tape/changer":                               list{obj{"name": "lib", "path": "/dev/sg1"}},
		"GET /tape/drive":                                 list{obj{"name": "lto", "path": "/dev/sg2"}},
		"GET /config/tape-backup-job":                     list{obj{"id": "t-weekly", "store": "main", "pool": "weekly", "drive": "lto", "schedule": "sat", "eject-media": true, "latest-only": 1, "notify-user": "root@pam", "max-depth": 2, "group-filter": list{"type:vm"}}},
		"GET /tape/media/list":                            list{obj{"label-text": "L1", "status": "writable"}},
		"GET /config/media-pool":                          list{obj{"name": "weekly", "retention": "keep"}},
		"GET /config/traffic-control":                     list{obj{"name": "slow", "rate-in": "10 MB", "network": list{"10.0.0.0/8"}}},
		"GET " + node + "/apt/update":                     list{obj{"Package": "proxmox-backup-server", "Version": "4.1.3", "OldVersion": "4.1.2"}},
		"GET " + node + "/apt/changelog":                  "proxmox-backup (4.1.3) <stable>\n",
		"POST " + node + "/apt/update":                    task("aptupdate"),
		"PUT " + node + "/config":                         nil,
		"POST " + node + "/apt/repositories":              nil,
		"PUT " + node + "/apt/repositories":               nil,
		"POST " + node + "/services/proxmox-backup/start": task("srvstart"),
		"GET " + store + "/namespace":                     list{obj{"ns": ""}, obj{"ns": "tenant-a"}, obj{"ns": "tenant-b"}},
		"GET " + store + "/groups?ns=tenant-b":            list{obj{"backup-type": "vm", "backup-id": "100", "backup-count": 1, "comment": " their web "}},
		"GET " + store + "/snapshots?ns=tenant-b": list{
			pbsSnapshot("vm", "100", pbsDay1, obj{"protected": false}, "qemu-server.conf.blob", "drive-scsi0.img.fidx")},
		"DELETE " + store + "/snapshots": nil,
		"POST " + store + "/verify":      task("verify_snapshot"),
		"POST " + store + "/gc":          task("garbage_collection"),
		"GET " + store + "/rrd": list{obj{"time": 1765670400, "total": 1000, "used": 333, "avail": 667, "read_bytes": 5.5, "write": 2, "read_ios": 1, "io-write": 3},
			obj{"time": 1765670460, "total": 1000, "used": 250, "read": 7, "io-read": 4, "io_write": 8}, obj{"time": 1765670520}},
		"POST /admin/sync/s-offsite/run":   task("syncjob"),
		"POST /admin/verify/v-nightly/run": task("verificationjob"),
		"POST /tape/backup":                task("tape-backup-job"),
	} {
		s.PBS.Answer(call, data)
	}
	for _, kind := range []string{"sync", "verify", "prune", "tape-backup-job"} {
		s.PBS.Answer("POST /config/"+kind, nil)
		for _, id := range []string{"j1"} {
			s.PBS.Answer("PUT /config/"+kind+"/"+id, nil)
			s.PBS.Answer("DELETE /config/"+kind+"/"+id, nil)
		}
	}
}

// bkServer stands in for a Backup Server that answers what the usual one cannot.
// The first folder of the address says what: "403" refuses with that status, and
// the others give an answer in a wrong form.
type bkServer struct {
	mu    sync.Mutex
	calls []string
}

var bkOdd = map[string]string{
	"null": `{"data":null}`, "none": `{}`, "object": `{"data":{"a":1}}`, "text": "hello", "array": `[]`,
}

func (b *bkServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	call := obj{"method": r.Method, "path": r.URL.EscapedPath(), "query": r.URL.Query(), "authorization": r.Header.Get("Authorization")}
	if len(body) > 0 {
		call["body"] = string(body)
	}
	b.mu.Lock()
	b.calls = append(b.calls, encode(call))
	b.mu.Unlock()
	what := strings.Split(r.URL.Path, "/")[1]
	if status, err := strconv.Atoi(what); err == nil {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, map[int]string{403: "permission check failed", 400: `{"message":" cannot remove protected snapshot "}`, 501: "not implemented", 500: "boom"}[status])
		return
	}
	_, _ = io.WriteString(w, bkOdd[what])
}

func (b *bkServer) take() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	calls := b.calls
	b.calls = nil
	slices.Sort(calls)
	return calls
}

// bkOddServers adds the connections c-403, c-null and so on.
func bkOddServers(names ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		b := &bkServer{}
		server := httptest.NewTLSServer(b)
		t.Cleanup(server.Close)
		s.AddStandIn("odd", server.URL, b.take)
		for i, name := range names {
			tnSQL(`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt", "createdAt")
				SELECT 'c-`+name+`', 'odd `+name+`', type, '{{odd}}/`+name+`', "insecureTLS", "apiTokenEnc", now(), "createdAt" - interval '`+strconv.Itoa(i+1)+` seconds' FROM "Connection" WHERE id = 'c-pbs'`)(t, s)
		}
	}
}

// bkDays names the last days in the results, because the trends begin today.
func bkDays(_ testing.TB, s *Side) {
	now := time.Now().UTC()
	for i := range 100 {
		s.mask.fixed[now.AddDate(0, 0, -i).Format(time.DateOnly)] = "<" + strconv.Itoa(i) + " days ago>"
	}
}

// bkAgo is the time in seconds of noon some days ago.
func bkAgo(days int) int64 {
	return time.Now().UTC().AddDate(0, 0, -days).Truncate(24 * time.Hour).Add(12 * time.Hour).Unix()
}

// bkRefused checks who may not use a route: it is for the provider and the
// tenant that owns the server.
func bkRefused(method, path string, body any) []Step {
	what := method + " " + strings.TrimPrefix(path, bkPBS)
	return []Step{
		tnSend(what+" as a visitor", "", method, path, body, 401),
		tnSend(what+" without the permission", "nobody", method, path, body, 403),
		tnSend(what+" with a grant on another server", "elsewhere", method, path, body, 403),
	}
}

func bkView(s Step, vdc string) Step {
	s.Name += " while looking at " + vdc
	s.Header = map[string]string{"Cookie": "pc_vdc_context=" + vdc}
	return s
}
