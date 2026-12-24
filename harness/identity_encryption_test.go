package harness

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() {
	for name, steps := range map[string][]Step{"encryption": encryption(), "encryption-recovery": encryptionRecovery(), "tls-certificates": tlsCertificates()} {
		scenarios[name] = steps
		licensed[name] = true
	}
}

// steadyKeys keeps the keys as the steps leave them. The servers do the rest of
// a rotation in the background, once every process that is alive is ready, and
// one that never is stops them.
func steadyKeys(t testing.TB, s *Side) {
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	s.mask.fixed[host] = "<host>"
	s.mask.fixed["recovery_key_required"] = "recovery_key_required" // looks like a nanoid
	s.mask.learn = func() { nameKeys(t, s) }
	sql(`INSERT INTO encryption_key_holders (process_id, role, node, kids, kek_refs, writes_v2, seen_at) VALUES ('old', 'orchestrator', 'other', '{0a1b2c3d}', '{appsecret:v1}', true, '2099-01-01')`)(t, s)
	sql(`INSERT INTO encryption_key_usage (side, kid, remaining, checked_at) VALUES ('orchestrator', '0a1b2c3d', 3, now()), ('orchestrator', '99999999', 2, now())`)(t, s)
	// These scenarios run long enough to meet a job of Node that has nothing to
	// do with them.
	if _, err := s.DB.Exec(context.Background(), `CREATE FUNCTION skip() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END';
		CREATE TRIGGER skip BEFORE INSERT ON settings FOR EACH ROW WHEN (NEW.key = 'gpu.billing.lastPass') EXECUTE FUNCTION skip()`); err != nil {
		t.Fatal(err)
	}
}

// nameKeys names the new data keys after the order they were made in.
func nameKeys(t testing.TB, s *Side) {
	rows, err := s.DB.Query(context.Background(), `SELECT kid FROM encryption_keys WHERE purpose = 'dek' AND kid <> '0a1b2c3d' ORDER BY created_at`)
	if err != nil {
		return // the step has no database
	}
	defer rows.Close()
	for n := 'A'; rows.Next(); n++ {
		var kid string
		if err := rows.Scan(&kid); err != nil {
			t.Fatal(err)
		}
		s.mask.fixed[kid], s.mask.fixed["rec-"+kid] = "<data key "+string(n)+">", "<copy of data key "+string(n)+">"
	}
}

// lostVaults has the sides whose Vault server refuses everything.
var lostVaults sync.Map

// vault starts a stand-in for a Vault server. Its ciphertext is the plaintext
// after a mark.
func vault(t testing.TB, s *Side) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, down := lostVaults.Load(s); down {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		answer, status := any(obj{}), http.StatusNotFound
		data := func(v obj) { answer, status = obj{"data": v}, http.StatusOK }
		switch path := r.URL.Path; {
		case path == "/v1/auth/approle/login" && body["secret_id"] == "vault-secret":
			answer, status = obj{"auth": obj{"client_token": "t", "lease_duration": 600}}, http.StatusOK
		case path == "/v1/auth/approle/login":
			status = http.StatusBadRequest
		case path == "/v1/transit/encrypt/kek":
			data(obj{"ciphertext": "vault:v1:" + body["plaintext"]})
		case path == "/v1/transit/decrypt/kek":
			data(obj{"plaintext": strings.TrimPrefix(body["ciphertext"], "vault:v1:")})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(server.Close)
	s.variables["vault"] = server.URL
	s.mask.fixed[server.URL] = "<vault>"
}

const (
	encryptionPath = "/api/v1/settings/encryption"
	oneMoreProcess = "Go is one more process that holds the keys."
)

// kepler has the permission to change settings, but is no super admin.
var kepler = idPerson{id: "kepler", grants: []string{"admin.settings", "admin.settings.view"}}

func encryption() []Step {
	status := func(name, as string, status int) Step { return idGet(name, as, encryptionPath, status) }
	rotate := func(name, as string, status int) Step {
		return idSend(name, as, "POST", encryptionPath+"/rotate", nil, status)
	}
	create := func(name, as string, body any, status int) Step {
		s := idSend(name, as, "POST", encryptionPath+"/recovery-key", nil, status)
		s.JSON = body
		return s
	}
	kek := func(name, as string, body any, status int) Step {
		s := idSend(name, as, "PUT", encryptionPath+"/kek", nil, status)
		s.JSON = body
		return s
	}
	settings := func(more ...any) obj {
		o := obj{"PROXCENTER_KEK_VAULT_ADDR": " {{vault}} ", "PROXCENTER_KEK_VAULT_KEY": "kek", "PROXCENTER_KEK_VAULT_ROLE_ID": "role", "PROXCENTER_KEK_VAULT_SECRET_ID": "vault-secret", "PROXCENTER_KEK_FILE": "/etc/passwd"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return obj{"kind": "vault", "settings": o}
	}
	rotator := apiToken{name: "rotato", tenant: "default", creator: "admin", scopes: []string{"vms:read"}}
	steps := start([]idPerson{kepler, vera, tom}, steadyKeys, vault, rotator.add)
	return append(steps,
		status("visitor reads the state", "", 401),
		status("viewer reads the state", "vera", 403),
		status("administrator of settings reads the state", "kepler", 403),
		status("tenant administrator reads the state", "tom", 403),
		status("read the state", "admin", 200).except("body.data.holders", oneMoreProcess),
		status("read the state with a token", "", 401).token(rotator.secret()),

		create("visitor creates a recovery key", "", obj{}, 401),
		create("viewer creates a recovery key", "vera", obj{}, 403),
		create("administrator of settings creates a recovery key", "kepler", obj{}, 403),
		kek("set a key service without a recovery key", "admin", settings(), 409),
		create("create a recovery key", "admin", nil, 201),
		create("create another", "admin", obj{"replace": "yes"}, 409),
		create("replace it", "admin", obj{"replace": true}, 201),

		kek("visitor sets a key service", "", settings(), 401),
		kek("viewer sets a key service", "vera", settings(), 403),
		kek("administrator of settings sets a key service", "kepler", settings(), 403),
		kek("set an unknown one", "admin", obj{"kind": "file", "settings": obj{}}, 400),
		kek("set settings that are a list", "admin", obj{"kind": "vault", "settings": []any{}}, 400),
		kek("set one without a key", "admin", settings("PROXCENTER_KEK_VAULT_KEY", " "), 400),
		kek("set one with a bad certificate", "admin", settings("PROXCENTER_KEK_VAULT_CA_PEM", "x"), 400),
		kek("set one with a wrong login", "admin", settings("PROXCENTER_KEK_VAULT_SECRET_ID", "wrong"), 400),
		kek("set one with an unknown key", "admin", settings("PROXCENTER_KEK_VAULT_KEY", "other"), 400),
		kek("set one of another kind", "admin", obj{"kind": "scaleway"}, 400),
		kek("set the configuration again", "admin", obj{"kind": "config"}, 200),
		kek("set a key service", "admin", settings(), 200),
		status("read the state while the keys move", "admin", 200).except("body.data.holders", oneMoreProcess),
		kek("change it meanwhile", "admin", obj{"kind": "config"}, 409),

		rotate("visitor rotates", "", 401),
		rotate("viewer rotates", "vera", 403),
		rotate("administrator of settings rotates", "kepler", 403),
		rotate("rotate", "admin", 202),
		rotate("rotate again", "admin", 409),
		status("read the state while a key waits", "admin", 200).except("body.data.holders", oneMoreProcess),
		rotate("rotate without a database", "admin", 500).lostSilently(),
	)
}

// loseKeys makes the active data key one that nobody can open, and waits until
// the server under test has noticed. Its copy under the recovery key is good.
func loseKeys(t testing.TB, s *Side) {
	lostVaults.Store(s, true)
	sql(`UPDATE encryption_keys SET kid = CASE kid WHEN '0a1b2c3d' THEN 'deadbeef' ELSE 'rec-deadbeef' END,
			wrapped = CASE kid WHEN '0a1b2c3d' THEN 'AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA==.AAAA' ELSE wrapped END WHERE kid IN ('0a1b2c3d', 'rec-0a1b2c3d')`)(t, s)
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if res, err := http.Get(s.URL + encryptionPath); err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusServiceUnavailable {
				return
			}
		}
	}
	t.Fatal("the server did not notice that the keys are lost")
}

func encryptionRecovery() []Step {
	recovery := func(name, as string, key any, status int) Step {
		return idSend(name, as, "POST", encryptionPath+"/recover", obj{"recoveryKey": key}, status)
	}
	wrong := strings.Repeat("ABCD-", 38) + "AB"
	created := idSend("create a recovery key", "admin", "POST", encryptionPath+"/recovery-key", nil, 201)
	created.Save = map[string]string{"key": "data.recoveryKey"}
	return append(start([]idPerson{kepler, vera, tom}, steadyKeys, vault),
		recovery("visitor recovers", "", wrong, 401),
		recovery("viewer recovers", "vera", wrong, 403),
		recovery("administrator of settings recovers", "kepler", wrong, 403),
		recovery("tenant administrator recovers", "tom", wrong, 403),
		recovery("recover before there is a recovery key", "admin", wrong, 200).except(
			"status", "Node says that it recovered the keys when there is nothing to recover from. Go refuses the key.", "body", "Follows from the refusal.", "database", "Follows from the refusal."),
		created,
		recovery("recover with nothing", "admin", " ", 400),
		recovery("recover with a number", "admin", 5, 400),
		recovery("recover with a short key", "admin", "ABCD", 400),
		recovery("recover with a wrong key", "admin", wrong, 400),
		recovery("recover while nothing is lost", "admin", "{{key}}", 200),
		idSend("set a key service", "admin", "PUT", encryptionPath+"/kek", obj{"kind": "vault", "settings": obj{
			"PROXCENTER_KEK_VAULT_ADDR": "{{vault}}", "PROXCENTER_KEK_VAULT_KEY": "kek", "PROXCENTER_KEK_VAULT_ROLE_ID": "role", "PROXCENTER_KEK_VAULT_SECRET_ID": "vault-secret"}}, 200),

		idGet("use the server while the keys are lost", "admin", "/api/v1/users", 503).prepared(loseKeys),
		idGet("read the state while the keys are lost", "admin", encryptionPath, 503),
		idSend("create a recovery key while the keys are lost", "admin", "POST", encryptionPath+"/recovery-key", obj{"replace": true}, 503),
		recovery("visitor recovers with a wrong key", "", wrong, 400),
		recovery("visitor recovers with nothing", "", nil, 400),
		recovery("viewer recovers with a wrong key", "vera", wrong, 400),
		recovery("visitor recovers with the key", "", "{{key}}", 200),
		idGet("read the state after the recovery", "admin", encryptionPath, 200).except("body.data.holders", oneMoreProcess),
		recovery("visitor recovers again", "", "{{key}}", 401),
	)
}

func tlsCertificates() []Step {
	const path = "/api/v1/settings/tls/certificates"
	steps := start([]idPerson{kepler, vera, tom}, sql(`DELETE FROM tls_certificates`),
		sql(`INSERT INTO tls_certificates (id, source, common_name, san_names, cert_pem, chain_pem, key_encrypted, issuer, serial, fingerprint, not_before, not_after, is_active, created_at)
			SELECT 'cert ' || n, CASE WHEN n = 1 THEN 'uploaded' ELSE 'self_signed' END, 'pc.example.test', CASE WHEN n > 1 THEN '{pc.example.test,10.0.0.1}'::text[] END, 'pem', NULL, 'key', 'CN=CA', 'serial ' || n, 'AA:' || n,
				'2026-01-01', '2027-01-01', n = 21, '2026-01-01'::timestamp + n * interval '1 hour' FROM generate_series(1, 21) n`))
	return append(steps,
		idGet("visitor lists", "", path, 401),
		idGet("viewer lists", "vera", path, 403),
		idGet("administrator of settings lists", "kepler", path, 403),
		idGet("tenant administrator lists", "tom", path, 403),
		idGet("list", "admin", path, 200),
		idGet("list without names", "admin", path, 200).prepared(sql(`DELETE FROM tls_certificates WHERE id <> 'cert 1'`)),
		idGet("list without a database", "admin", path, 500).lostSilently(),
	)
}
