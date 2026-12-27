package harness

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	kdf "golang.org/x/crypto/scrypt"
)

const (
	cbPath   = "/api/v1/admin/config-backup"
	cbPass   = "correct horse battery"
	cbRandom = "Encryption is random. TestConfigBackupExchange compares what is inside."
	cbForged = "Node crashes on numbers scrypt cannot take. Go calls the file invalid."
	cbClock  = "The name of the file has the time of the export."
	cbOurs   = "Go also exports replication_plans, replication_guests, site_plans, drill_plans, api_token_mcp, tenant_cost_settings, vdc_budgets, meter_prices, vdc_walls, guest_walls, guest_wall_addresses, dns_servers, dns_grants, dns_zones, dns_freed, dns_links, public_ip_pools, public_ip_grants, public_ips, public_ip_cards, database_platforms, database_sizes, database_grants, balancer_platforms, balancer_templates, balancer_limits, balancers, balancer_machines and balancer_certificates, which belong to features Node does not have."
	cbMore   = "The roles have 59 more rows, because Go has 12 permissions that Node does not have. 47 are in the system roles, and 12 in the role of this scenario that has all."
	cbCrash  = "Node answers a crash without a body. Go says that it failed."
)

func init() {
	scenarios["admin-config-backup"] = cbBackup()
	scenarios["admin-config-restore"] = cbRestore()
}

// cbSecret stands for a secret inside a file.
func cbSecret(plain string) string {
	return "{{pcx-secret:" + base64.StdEncoding.EncodeToString([]byte(plain)) + "}}"
}

// cbSeal makes a file as the format is written down, without the code of the
// server. change may alter it afterwards.
func cbSeal(payload any, change func(obj)) string {
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	if text, ok := payload.(string); ok {
		_, _ = z.Write([]byte(text))
	} else {
		_ = json.NewEncoder(z).Encode(payload)
	}
	_ = z.Close()
	salt, iv := bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{9}, 12)
	key, err := kdf.Key([]byte(cbPass), salt, 1024, 8, 1, 32)
	if err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	sealed := gcm.Seal(nil, iv, packed.Bytes(), nil)
	text, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	b64 := base64.StdEncoding.EncodeToString
	file := obj{
		"format": "proxcenter-config-backup", "version": 1, "createdAt": "2025-06-01T10:00:00.000Z", "appVersion": "1.5.9",
		"kdf": obj{"name": "scrypt", "N": 1024, "r": 8, "p": 1, "salt": b64(salt)}, "cipher": "aes-256-gcm", "iv": b64(iv), "tag": b64(tag), "data": b64(text),
	}
	if change != nil {
		change(file)
	}
	return encode(file)
}

// cbSend uploads a file. A passphrase of "-" is left out.
func cbSend(name, as, what, file, passphrase string, status int) Step {
	const edge = "harness-boundary"
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	_ = w.SetBoundary(edge)
	if file != "-" {
		part, _ := w.CreateFormFile("file", "backup.json")
		_, _ = part.Write([]byte(file))
	}
	if passphrase != "-" {
		_ = w.WriteField("passphrase", passphrase)
	}
	_ = w.Close()
	s := tnRaw(name, as, "POST", cbPath+"/"+what, b.String(), status)
	s.Header = map[string]string{"Content-Type": w.FormDataContentType()}
	return s
}

func cbRefused(what string, send func(name, as string, status int) Step) []Step {
	return []Step{
		send(what+" as a visitor", "", 401),
		send(what+" without the permission", "nobody", 403),
		send(what+" as an administrator who is not a super admin", "elsewhere", 403),
		send(what+" as a super admin of another tenant", "acme", 403),
	}
}

var cbPeople = tnBoth(secMay("elsewhere", "default", "admin.settings"), tnSQL(
	`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g9', 'acme', 'role_super_admin', 'global', 'acme', now())`,
	`DELETE FROM _prisma_migrations`,
	`INSERT INTO _prisma_migrations (id, checksum, migration_name, finished_at, rolled_back_at) VALUES ('1', '', '20260101000000_first', now(), NULL), ('2', '', '20260601000000_second', now(), NULL), ('3', '', '20260701000000_failed', NULL, NULL), ('4', '', '20260801000000_undone', now(), now())`,
	`INSERT INTO install_identities (id, public_key, created_at) VALUES ('here', 'k', '2025-01-01'), ('later', 'k', '2025-02-01')`,
	`CREATE TABLE replication_jobs (n bigserial PRIMARY KEY, name text, status text, run_holder text, run_heartbeat_at timestamptz)`,
	`INSERT INTO replication_jobs (name, status, run_holder, run_heartbeat_at) VALUES ('old', 'active', 'x', now())`,
))

func cbBackup() []Step {
	export := func(name string, body any, status int) Step {
		return tnSend(name, "admin", "POST", cbPath+"/export", body, status)
	}
	good := cbSeal(obj{"migration": "20260601000000_second", "tables": obj{"Connection": list{obj{"id": "a"}, obj{"id": "b"}}, "users": list{obj{}}, "future": list{}, "Zebra": list{}, "audit_logs": list{}}}, nil)
	inspect := func(name, file string, status int) Step {
		return cbSend(name, "admin", "inspect", file, cbPass, status)
	}
	payload := func(v any) string { return cbSeal(v, nil) }
	changed := func(key string, v any) string {
		return cbSeal(obj{"tables": obj{}}, func(file obj) {
			if v == nil {
				delete(file, key)
				return
			}
			file[key] = v
		})
	}
	kdf := func(n, r, p any) string {
		return changed("kdf", obj{"name": "scrypt", "N": n, "r": r, "p": p, "salt": "AAAA"})
	}
	steps := cnJoin(tnStage("nobody", "elsewhere", "acme"),
		cbRefused("export", func(name, as string, status int) Step {
			return tnSend(name, as, "POST", cbPath+"/export", obj{"passphrase": cbPass}, status)
		}),
		export("export with a short passphrase", obj{"passphrase": "eleven char"}, 400),
		export("export without a passphrase", obj{}, 400),
		export("export with a number for a passphrase", obj{"passphrase": 123456789012}, 400),
		tnRaw("export broken JSON", "admin", "POST", cbPath+"/export", `{`, 400),
		tnRaw("export null", "admin", "POST", cbPath+"/export", `null`, 400),
		export("export", obj{"passphrase": cbPass}, 200).tnBefore(tnSQL(
			`INSERT INTO settings (key, tenant_id, value) SELECT 'inside', 'default', json_build_object('a', "apiTokenEnc", 'b', 'enc:' || "apiTokenEnc", 'c', 'AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA==.AAAA') FROM "Connection"`,
			`INSERT INTO settings (key, tenant_id, value) VALUES ('syslog_orchestrator_cursor', 'default', '1')`)).
			tnBut("body.data", cbRandom, "body.iv", cbRandom, "body.tag", cbRandom, "body.kdf.salt", cbRandom, "headers.Content-Disposition", cbClock, "database.audit_logs.added.0.details.tables", cbOurs).
			with(func(s *Step) {
				s.Rewrites = []*Rewrite{{Place: "database.audit_logs.added", Match: regexp.MustCompile(`"rows":500\b`), With: `"rows":441`, Why: cbMore}}
			}),
		Step{Name: "export without a database", As: "admin", Method: "POST", Path: cbPath + "/export", JSON: obj{"passphrase": cbPass}, NoDatabase: true}.tnBut("body", cbCrash, "headers.Content-Type", cbCrash),

		cbRefused("inspect", func(name, as string, status int) Step { return cbSend(name, as, "inspect", good, cbPass, status) }),
		inspect("inspect", good, 200),
		inspect("inspect an old one", payload(obj{"migration": "20260101000000_first", "tables": obj{}, "keyCheck": "x"}), 200),
		inspect("inspect a new one", payload(obj{"migration": "20270101000000_x", "tables": obj{}}), 200),
		inspect("inspect one that does not tell", payload(obj{"migration": nil, "tables": obj{}}), 200),
		tnRaw("inspect what is no form", "admin", "POST", cbPath+"/inspect", `{}`, 400),
		inspect("inspect without a file", "-", 400),
		inspect("inspect an empty file", "", 400),
		cbSend("inspect without a passphrase", "admin", "inspect", good, "-", 400),
		cbSend("inspect with an empty passphrase", "admin", "inspect", good, "", 400),
		cbSend("inspect with a wrong passphrase", "admin", "inspect", good, "something else entirely", 400),
		inspect("inspect a text", "hello", 400),
		inspect("inspect null", "null", 400),
		inspect("inspect another format", changed("format", "other"), 400),
		inspect("inspect another version", changed("version", 2), 400),
		inspect("inspect a text for a version", changed("version", "1"), 400),
		inspect("inspect one without a key", changed("kdf", nil), 400),
		inspect("inspect another way to make a key", changed("kdf", obj{"name": "argon2", "N": 1024, "r": 8, "p": 1, "salt": ""}), 400),
		inspect("inspect one that takes a lot of memory", kdf(1<<21, 8, 1), 400),
		inspect("inspect one with large blocks", kdf(1024, 17, 1), 400),
		inspect("inspect one with many rounds", kdf(1024, 8, 5), 400),
		inspect("inspect one with half a number", kdf(1024.5, 8, 1), 400),
		inspect("inspect one with an odd number", kdf(1000, 8, 1), 500).tnBut("status", cbForged, "body", cbForged, "headers.Content-Type", cbForged),
		inspect("inspect one with other salt", kdf(1024, 8, 1), 400),
		inspect("inspect one with a short tag", changed("tag", "AAAA"), 400),
		inspect("inspect one without an iv", changed("iv", nil), 400),
		inspect("inspect one that was cut", changed("data", "AAAA"), 400),
		inspect("inspect one with a number for data", changed("data", 5), 400),
		inspect("inspect what is not JSON inside", payload("{"), 400),
		inspect("inspect one without tables", payload(obj{"migration": "x"}), 400),
		inspect("inspect a list of tables", payload(obj{"tables": list{}}), 400),
		inspect("inspect a table that is no list", payload(obj{"tables": obj{"users": obj{}}}), 400),
		inspect("inspect a row that is no object", payload(obj{"tables": obj{"users": list{5}}}), 400),
	)
	for i := range steps {
		if steps[i].Name == "export as a visitor" {
			steps[i].Before = cbPeople
		}
	}
	return steps
}

func cbRestore() []Step {
	restore := func(name string, payload any, status int) Step {
		return cbSend(name, "admin", "import", cbSeal(payload, nil), cbPass, status)
	}
	const (
		older = "20260101000000_first"
		when  = "2025-05-01T00:00:00"
	)
	provider := obj{"id": "default", "slug": "default", "name": "Restored", "created_at": when, "updated_at": when, "is_default": true}
	connection := obj{"id": "c-file", "tenant_id": "default", "name": "from the file", "type": "pve", "baseUrl": "https://pve.example.test:8006", "apiTokenEnc": cbSecret("root@pam!file=s"), "updatedAt": when, "a column of tomorrow": 5}
	tables := obj{
		"tenants":              list{provider},
		"Connection":           list{connection},
		"provider_connections": list{obj{"connection_id": "c-file"}},
		"license_mappings":     list{obj{"license_id": "nope", "connection_id": "c-file"}},
		"settings":             list{obj{"key": "k", "tenant_id": "default", "value": obj{"a": cbSecret("inside"), "b": list{"enc:" + cbSecret("prefixed"), nil, 1.5, true}}}},
		"api_tokens":           list{obj{"id": "t", "tenant_id": "default", "name": "t", "token_prefix": "pxc_x", "token_hash": "h", "scopes": list{"a"}, "updated_at": when}},
		"favorites":            list{},
		"replication_jobs":     list{obj{"n": 41, "name": "new", "status": "active", "run_holder": "y", "run_heartbeat_at": when}},
		"future":               list{obj{"a": 1}},
		"audit_logs":           list{obj{"id": "forged"}},
		"rbac_user_permissions": list{obj{"id": "p1", "user_id": "nobody", "permission_id": "vm.view", "scope_type": "global", "tenant_id": "default", "granted_at": when},
			obj{"id": "p2", "user_id": "nobody", "permission_id": "nope", "scope_type": "global", "tenant_id": "default", "granted_at": when}},
	}
	everything := obj{"migration": "20260601000000_second", "tables": tables, "keyCheck": "0000000000000000", "sourceInstall": "there"}
	steps := cnJoin(tnStage("nobody", "elsewhere", "acme"),
		cbRefused("restore", func(name, as string, status int) Step {
			return cbSend(name, as, "import", cbSeal(everything, nil), cbPass, status)
		}),
		restore("restore a newer one", obj{"migration": "20270101000000_x", "tables": tables}, 409),
		cbSend("restore with a wrong passphrase", "admin", "import", cbSeal(everything, nil), "something else entirely", 400),
		cbSend("restore without a file", "admin", "import", "-", cbPass, 400),
		cbSend("restore a damaged one", "admin", "import", cbSeal(everything, func(file obj) { file["data"] = "AAAA" + file["data"].(string)[4:] }), cbPass, 400),
		restore("restore what is no backup", obj{"tables": obj{"users": 5}}, 400),
		restore("restore rows that do not fit", obj{"migration": older, "tables": obj{"settings": list{}, "Connection": list{obj{"id": "half"}}}}, 500).tnBut("body", cbCrash, "headers.Content-Type", cbCrash, "database.audit_logs.added.0.error_message", cbCrash),
		restore("restore nothing", obj{"migration": older, "tables": obj{}}, 200),
		restore("restore", everything, 200),
		tnGet("still signed in", "admin", "/api/v1/admin/pbs-connections/nope/datastores", 502),
		restore("restore it again", obj{"migration": nil, "tables": tables, "sourceInstall": "here"}, 200),
		restore("restore the people", obj{"migration": older, "tables": obj{
			"users":           list{obj{"id": "chief", "tenant_id": "default", "email": "chief@example.test", "password": oldHash(), "name": "Chief", "role": "admin", "created_at": when, "updated_at": when}},
			"user_tenants":    list{obj{"user_id": "chief", "tenant_id": "default", "is_default": true, "joined_at": when}},
			"rbac_user_roles": list{obj{"id": "r1", "user_id": "chief", "role_id": "role_super_admin", "scope_type": "global", "tenant_id": "default", "granted_at": when}},
		}}, 200),
		cbSend("restore after the people are gone", "admin", "import", cbSeal(everything, nil), cbPass, 401),
		signIn("chief", "chief@example.test"),
		cbSend("inspect as who was restored", "chief", "inspect", cbSeal(everything, nil), cbPass, 200),
	)
	for i := range steps {
		if steps[i].Name == "restore as a visitor" {
			steps[i].Before = cbPeople
		}
	}
	return steps
}

// TestConfigBackupExchange proves that Go restores a file that Node made, and
// the other way round.
func TestConfigBackupExchange(t *testing.T) {
	lab := NewLab(t)
	sides := []*Side{lab.Original().Start(t, "node", nil), lab.Start(t, "go", goServer)}
	call := func(s *Side, step Step) []byte {
		t.Helper()
		req, err := http.NewRequest(step.Method, s.URL+step.Path, strings.NewReader(step.Raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", s.URL)
		for k, v := range step.Header {
			req.Header.Set(k, v)
		}
		res, err := s.client("admin").Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s, %s: %d %s %v", s.Name, step.Name, res.StatusCode, body, err)
		}
		return body
	}
	files, contents := make([]string, 2), make([]string, 2)
	for i, s := range sides {
		Observe(t, s, tnStage())
		tnSQL(`INSERT INTO settings (key, tenant_id, value) SELECT 'inside', 'default', json_build_object('of', '`+s.Name+` é <&>', 'token', "apiTokenEnc", 'big', 1234567890123.5) FROM "Connection"`,
			`INSERT INTO uploaded_assets (tenant_id, kind, slot, ext, content_type, data) VALUES ('default', 'logo', '`+s.Name+`', 'png', 'image/png', '\x00ff10')`)(t, s)
		contents[i] = cbContents(t, s)
		step := tnRaw("export", "admin", "POST", cbPath+"/export", encode(obj{"passphrase": cbPass}), 200)
		step.Header = map[string]string{"Content-Type": "application/json"}
		files[i] = string(call(s, step))
	}
	if contents[0] == contents[1] {
		t.Fatal("both have the same configuration, so this proves nothing")
	}
	for i, s := range sides {
		call(s, cbSend("restore", "admin", "import", files[1-i], cbPass, 200))
		got, want := strings.Split(cbContents(t, s), "\n"), strings.Split(contents[1-i], "\n")
		if len(got) != len(want) {
			t.Fatalf("%s has %d lines, want %d", s.Name, len(got), len(want))
		}
		for n := range got {
			if got[n] != want[n] {
				t.Errorf("%s has\n%s\nwant\n%s", s.Name, got[n], want[n])
			}
		}
	}
}

// cbContents is the configuration with its secrets in the clear.
func cbContents(t *testing.T, s *Side) string {
	t.Helper()
	keys, err := s.mask.keys()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, table := range []string{"tenants", "Connection", "provider_connections", "users", "user_tenants", "rbac_roles", "rbac_role_permissions", "rbac_user_roles", "settings", "uploaded_assets"} {
		rows, _ := s.DB.Query(t.Context(), `SELECT row_to_json(t)::text FROM "`+table+`" t ORDER BY 1`)
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		out.WriteString(table + "\n" + strings.Join(found, "\n") + "\n")
	}
	return cbSealed.ReplaceAllStringFunc(out.String(), func(found string) string {
		plain, err := keys.Decrypt(found)
		if err != nil {
			t.Error(err)
		}
		return plain
	})
}

var cbSealed = regexp.MustCompile(`(?:v2:[0-9a-f]{8}:)?[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]{22}==\.[A-Za-z0-9+/]+={0,2}`)
