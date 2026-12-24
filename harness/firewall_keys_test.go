package harness

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"strings"
	"testing"
)

func init() {
	scenarios["ssh-host-keys"] = fwHostKeys()
	scenarios["ssh-host-keys-scoped"] = fwScopedKeys()
	scenarios["secure-notes-key"] = fwNotesKey()
	scenarios["ssh-notes-tokens"], licensed["ssh-notes-tokens"] = fwKeyTokens(), true
}

const (
	fwKeys  = "/api/v1/ssh/host-keys"
	fwSudo  = "/api/v1/ssh/sudo-rules"
	fwNotes = "/api/v1/secure-notes/key"

	fwNoSession = "Go cannot look up the session and answers before the route runs, so it does not say what the route was for."
	fwGlobally  = "Trusting or forgetting a key counts for the whole install. Node accepts a grant on one connection, and Go needs one over the whole tenant."
	fwNamed     = "The harness names a random value after the first step that shows it, and in Go that is another one."
	fwNoBody    = "Node writes the hash of the passphrase and the salt into the audit log. Go leaves the body out."
)

// fwAlso adds to the intended differences of a step.
func (s Step) fwAlso(places ...string) Step {
	before := s.Intended
	s = s.tnBut(places...)
	maps.Copy(s.Intended, before)
	return s
}

// fwRefused marks a change that only Go refuses, for want of a grant over the
// whole tenant.
func (s Step) fwRefused(done bool, table, why string) Step {
	const row = "database.audit_logs.added.0."
	s = s.tnBut("status", why, "body", why, row+"error_message", why)
	if done {
		s = s.fwAlso(row+"status", why, "database."+table, why)
	}
	return s
}

func fwPrint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// fwPins are host keys of a node of the connection, of an address it shares
// with another connection, and of hosts of no connection.
var fwPins = tnSQL(
	`DELETE FROM ssh_host_keys`,
	`CREATE TABLE IF NOT EXISTS ssh_known_hosts (host text PRIMARY KEY, key_type text NOT NULL, public_key text NOT NULL, pinned_at timestamptz NOT NULL DEFAULT now())`,
	`INSERT INTO ssh_known_hosts (host, key_type, public_key) VALUES ('legacy.example', 'ssh-rsa', 'bGVnYWN5'), ('node1.example', 'ssh-rsa', 'bGVnYWN5'), ('gone.example', 'ssh-rsa', 'bGVnYWN5')`,
	`INSERT INTO ssh_host_keys (id, host, key_type, key_data, pending_key_data, pending_seen_at, confirmed_at, confirmed_by, last_used_at) VALUES
		('k1', 'node1.example:22', 'ssh-ed25519', 'one', NULL, NULL, now(), 'someone@example.test', now()),
		('k2', 'node1.example:22', 'ssh-rsa', NULL, 'two', now(), NULL, NULL, now()),
		('k3', 'node1.example:2222', 'ssh-ed25519', 'three', 'four', now(), NULL, NULL, now()),
		('k4', 'shared.example:22', 'ssh-ed25519', 'five', NULL, NULL, NULL, NULL, now()),
		('k5', 'gone.example:22', 'ssh-ed25519', NULL, 'six', now(), NULL, NULL, now()),
		('k6', 'fe80::1:22', 'ssh-ed25519', 'seven', NULL, NULL, NULL, NULL, now())`,
	`UPDATE "ManagedHost" SET "sshAddress" = CASE node WHEN 'pve1' THEN 'node1.example' ELSE 'Shared.example' END WHERE "connectionId" = '{{conn}}'`,
	tnSecondConnection,
	`INSERT INTO "ManagedHost" (id, "connectionId", node, "sshAddress", "updatedAt") VALUES ('h-two', 'c-two', 'pve9', 'shared.example', now())`,
)

func fwConfirm(name, as, host, key string, status int) Step {
	return tnSend(name, as, "POST", fwKeys+"/confirm", obj{"host": host, "fingerprint": fwPrint(key)}, status)
}

func fwForget(name, as, host string, status int) Step {
	return tnSend(name, as, "DELETE", fwKeys+"/"+host, nil, status)
}

func fwHostKeys() []Step {
	sflow := func(value string) func(testing.TB, *Side) {
		return tnSQL(`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('sflow.desiredConfig', 'default', '` + value + `', now())
			ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`)
	}
	return append(tnStage(),
		tnGet("list", "admin", fwKeys, 200).tnBefore(fwPins),
		fwConfirm("confirm a key that waits", "admin", "node1.example:22", "two", 200),
		fwConfirm("confirm a changed key", "admin", " NODE1.example:2222 ", "four", 200),
		fwConfirm("confirm the key that was replaced", "admin", "node1.example:2222", "three", 404),
		fwConfirm("confirm a key that is trusted already", "admin", "shared.example:22", "five", 200),
		fwConfirm("confirm the key of an IPv6 address", "admin", "fe80::1:22", "seven", 200),
		fwConfirm("confirm a key of an unknown host", "admin", "other.example:22", "one", 404),
		fwConfirm("confirm without a port", "admin", "node1.example", "one", 400),
		fwConfirm("confirm with port 0", "admin", "node1.example:0", "one", 400),
		fwConfirm("confirm with port 65536", "admin", "node1.example:65536", "one", 400),
		fwConfirm("confirm with an odd port", "admin", "node1.example:0x16", "one", 404),
		fwConfirm("confirm with a slash", "admin", "node1/x:22", "one", 400),
		tnSend("confirm without a fingerprint", "admin", "POST", fwKeys+"/confirm", obj{"host": "node1.example:22"}, 400),
		tnSend("confirm with half a fingerprint", "admin", "POST", fwKeys+"/confirm", obj{"host": "node1.example:22", "fingerprint": "SHA256:abc"}, 400),
		tnRaw("confirm with broken JSON", "admin", "POST", fwKeys+"/confirm", `{`, 400),
		tnGet("list what was confirmed", "admin", fwKeys, 200),
		fwForget("forget one endpoint", "admin", "node1.example%3A2222", 200),
		fwForget("forget a host", "admin", "NODE1.example", 200),
		fwForget("forget it again", "admin", "node1.example", 404),
		fwForget("forget a host with an old key", "admin", "legacy.example", 200),
		fwForget("forget an IPv6 address", "admin", "fe80%3A%3A1", 200),
		fwForget("forget with a slash", "admin", "a%2Fb", 400),
		fwForget("forget with a space", "admin", "a%20b", 400),
		fwForget("forget nothing", "admin", "%20", 400),
		tnGet("list what is left", "admin", fwKeys, 200),

		tnGet("sudo rules", "admin", fwSudo, 200),
		tnGet("sudo rules with a collector", "admin", fwSudo, 200).tnBefore(sflow(`{"collectorTarget": "10.0.0.9:6343", "samplingRate": 512, "pollingInterval": 30}`)),
		tnGet("sudo rules with an odd collector", "admin", fwSudo, 200).tnBefore(sflow(`{"collectorTarget": "10.0.0.9;x", "samplingRate": 512, "pollingInterval": 30}`)),
		tnGet("sudo rules with half a setting", "admin", fwSudo, 200).tnBefore(sflow(`{"collectorTarget": "10.0.0.9:6343", "samplingRate": 1.5, "pollingInterval": 30}`)),
		tnGet("sudo rules with a broken setting", "admin", fwSudo, 200).tnBefore(sflow(`[1]`)),
		tnLost("list, database lost", "admin", fwKeys).tnBut("body.error", fwNoSession),
		tnLost("sudo rules, database lost", "admin", fwSudo).tnBut("body", "Node sends an empty answer.", "headers.Content-Type", "Node sends an empty answer."),
		Step{Name: "forget, database lost", As: "admin", Method: "DELETE", Path: fwKeys + "/shared.example", NoDatabase: true}.tnBut("body.error", fwNoSession),
	)
}

// fwScopedKeys asks as everyone who may not decide for the whole install.
func fwScopedKeys() []Step {
	users := []string{"nobody", "elsewhere", "acme", "acme-else", "other"}
	steps := append(tnStage(users...), tnGet("visitor lists", "", fwKeys, 401).tnBefore(fwPins),
		tnGet("visitor reads the sudo rules", "", fwSudo, 401), fwConfirm("visitor confirms", "", "node1.example:22", "two", 401), fwForget("visitor forgets", "", "node1.example", 401))
	const code = "database.audit_logs.added.0.details.httpStatus"
	ask := func(when string, before func(testing.TB, *Side), users ...string) {
		for i, u := range users {
			s := tnGet(u+" lists, "+when, u, fwKeys, 0)
			if i == 0 {
				s.Before = before
			}
			rules := tnGet(u+" reads the sudo rules, "+when, u, fwSudo, 0)
			changes := []Step{
				fwConfirm(u+" confirms, "+when, u, "node1.example:22", "two", 0),
				fwConfirm(u+" confirms a shared host, "+when, u, "shared.example:22", "five", 0),
				fwForget(u+" forgets, "+when, u, "node1.example%3A2222", 0),
				fwForget(u+" forgets a host of nobody, "+when, u, "gone.example", 0),
			}
			switch u {
			case "elsewhere", "acme-else":
				rules = rules.tnBut("status", tnRule1, "body", tnRule1)
				for i := range changes {
					changes[i] = changes[i].fwRefused(before != nil && i%2 == 0, "ssh_host_keys", fwGlobally).fwAlso(code, fwGlobally)
				}
			case "acme", "other":
				rules = rules.tnBut("body.rules.11.id", fwNamed)
			}
			steps = append(append(steps, s, rules), changes...)
		}
	}
	ask("as they are", nil, users...)
	ask("with this connection", ndDo(fwUnpin, tnSQL(`UPDATE rbac_user_roles SET scope_type = 'connection', scope_target = '{{conn}}' WHERE id = 'g2'`)), "elsewhere")
	return steps
}

// fwUnpin puts the keys back.
var fwUnpin = tnSQL(
	`DELETE FROM ssh_host_keys WHERE host LIKE 'node1%' OR host LIKE 'gone%'`,
	`INSERT INTO ssh_host_keys (id, host, key_type, key_data, pending_key_data, pending_seen_at, last_used_at) VALUES
		('k7', 'node1.example:22', 'ssh-rsa', NULL, 'two', now(), now()), ('k8', 'node1.example:2222', 'ssh-ed25519', 'three', NULL, NULL, now()), ('k9', 'gone.example:22', 'ssh-ed25519', 'six', NULL, NULL, now())`)

// fwProof is a secret of 32 bytes as a browser sends it, and the hash that is
// kept of it.
func fwProof(fill string) (secret, hash string) {
	raw := []byte(strings.Repeat(fill, 32))
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(raw), hex.EncodeToString(sum[:])
}

func fwNotesKey() []Step {
	secretA, a := fwProof("a")
	secretB, b := fwProof("b")
	_, c := fwProof("c")
	const saltA, saltB = "AAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBBBB"
	wrapped := func(hash string) obj { return obj{"fingerprint": hash[:16], "wrappedKey": strings.Repeat("w", 80)} }
	key := func(salt, hash string, more ...any) obj {
		k := obj{"salt": salt, "iterations": 210000, "proofHash": hash}
		for i := 0; i < len(more); i += 2 {
			k[more[i].(string)] = more[i+1]
		}
		return k
	}
	first := key(saltA, a)
	change := key(saltB, b, "proofSecret", secretA, "previousKeys", list{wrapped(a)})
	send := func(name, as, method string, body any, status int) Step {
		return tnSend(name, as, method, fwNotes, body, status)
	}
	const row = "database.audit_logs.added.0."
	noBody := func(s Step) Step { return s.tnBut(row+"details.request", fwNoBody) }
	steps := append(tnStage("nobody", "elsewhere", "acme", "other"), tnGet("a visitor asks", "", fwNotes, 401), send("a visitor sets a key", "", "POST", first, 401))
	for _, who := range []string{"nobody", "elsewhere"} {
		set, replace := send(who+" sets a key", who, "POST", first, 0), noBody(send(who+" changes the key", who, "PUT", change, 0))
		if who == "nobody" {
			set, replace = noBody(set).fwAlso(row+"id", fwNamed), replace.fwAlso(row+"id", fwNamed)
		} else {
			set = set.fwRefused(true, "secure_notes_keys", tnRule1).fwAlso(row+"details", tnRule1, row+"resource_id", tnRule1)
		}
		steps = append(steps, tnGet(who+" asks", who, fwNotes, 0), set, replace, send(who+" removes the key", who, "DELETE", nil, 0))
	}
	steps = append(steps,
		tnGet("none yet", "admin", fwNotes, 200).tnBefore(tnSQL(`DELETE FROM secure_notes_keys`)),
		noBody(send("change none", "admin", "PUT", change, 404)),
		send("remove none", "admin", "DELETE", nil, 404),
	)
	for _, bad := range []struct {
		name string
		body obj
	}{
		{"a short salt", key("AAAA", a)}, {"too few rounds", key(saltA, a, "iterations", 99999)}, {"too many rounds", key(saltA, a, "iterations", 10000001)},
		{"half a round", key(saltA, a, "iterations", 210000.5)}, {"rounds as text", key(saltA, a, "iterations", "210000")}, {"a hash in capitals", key(saltA, strings.ToUpper(a))}, {"no hash", obj{"salt": saltA, "iterations": 210000}},
	} {
		steps = append(steps, noBody(send("set a key with "+bad.name, "admin", "POST", bad.body, 400)))
	}
	steps = append(steps,
		tnRaw("set a key with broken JSON", "admin", "POST", fwNotes, `{`, 400),
		send("set a key", "admin", "POST", key(saltA, a, "previousKeys", list{wrapped(c)}, "passphrase", "not for you"), 201).tnBut("database.secure_notes_keys.added.0.proof_hash", fwNamed),
		noBody(send("set another", "admin", "POST", key(saltB, b), 409)),
		tnGet("the key", "admin", fwNotes, 200).tnBut("body.data.proofHash", fwNamed),
		tnGet("the key, as someone with one connection", "elsewhere", fwNotes, 200).tnBut("body.data.proofHash", fwNamed),
		tnGet("the tenant has none", "acme", fwNotes, 200),
		send("the tenant sets its own", "acme", "POST", key(saltB, c), 201),
		tnGet("another tenant has none", "other", fwNotes, 200),
	)
	for _, bad := range []struct {
		name string
		body obj
	}{
		{"no proof", key(saltB, b, "previousKeys", list{wrapped(a)})}, {"a short proof", key(saltB, b, "proofSecret", "AAAA", "previousKeys", list{wrapped(a)})},
		{"no earlier keys", key(saltB, b, "proofSecret", secretA)}, {"an empty list", key(saltB, b, "proofSecret", secretA, "previousKeys", list{})},
		{"another key first", key(saltB, b, "proofSecret", secretA, "previousKeys", list{wrapped(c), wrapped(a)})}, {"a key twice", key(saltB, b, "proofSecret", secretA, "previousKeys", list{wrapped(a), wrapped(a)})},
		{"an odd wrapped key", key(saltB, b, "proofSecret", secretA, "previousKeys", list{obj{"fingerprint": a[:16], "wrappedKey": "x"}})}, {"null as a key", key(saltB, b, "proofSecret", secretA, "previousKeys", list{nil})},
		{"the same passphrase", key(saltB, a, "proofSecret", secretA, "previousKeys", list{wrapped(a)})},
	} {
		steps = append(steps, noBody(send("change the key with "+bad.name, "admin", "PUT", bad.body, 400)))
	}
	return append(steps,
		send("change the key", "admin", "PUT", change, 200).tnBut("database.secure_notes_keys.added.0.proof_hash", fwNamed, "database.secure_notes_keys.removed.0.proof_hash", fwNamed),
		noBody(send("change it with the old proof", "admin", "PUT", key(saltA, c, "proofSecret", secretA, "previousKeys", list{wrapped(a)}), 409)),
		send("change it again", "admin", "PUT", key(saltA, c, "iterations", 10000000, "proofSecret", secretB, "previousKeys", list{wrapped(b), wrapped(a)}), 200).tnBut("database.secure_notes_keys.removed.0.proof_hash", fwNamed),
		tnGet("the key with the earlier ones", "admin", fwNotes, 200),
		tnGet("earlier keys that cannot be read", "admin", fwNotes, 200).tnBefore(tnSQL(`UPDATE secure_notes_keys SET previous_keys = '[{"fingerprint": "x"}]' WHERE tenant_id = 'default'`)),
		send("the tenant removes its own", "acme", "DELETE", nil, 200),
		send("remove the key", "admin", "DELETE", nil, 200),
		tnGet("none any more", "admin", fwNotes, 200),
		tnLost("database lost", "admin", fwNotes).tnBut("body", "Node sends an empty answer.", "headers.Content-Type", "Node sends an empty answer."),
		Step{Name: "remove, database lost", As: "admin", Method: "DELETE", Path: fwNotes, NoDatabase: true}.tnBut("body", "Node sends an empty answer.", "headers.Content-Type", "Node sends an empty answer."),
	)
}

func fwKeyTokens() []Step {
	steps := []Step{
		tnGet("list keys", "", fwKeys, 401).tnWith("writer"), tnGet("sudo rules", "", fwSudo, 401).tnWith("writer"),
		fwConfirm("confirm a key", "", "node1.example:22", "two", 401).tnWith("writer"), fwForget("forget a key", "", "node1.example", 401).tnWith("writer"),
	}
	for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
		steps = append(steps, tnSend("notes key: "+method, "", method, fwNotes, nil, 401).tnWith("writer"))
	}
	steps[0].Before = ndDo(fwPins, tnTokens("writer: connections:read connections:write nodes:read vms:read vms:write"))
	return append(tnStage(), steps...)
}
