package assistant

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSignsCards(t *testing.T) {
	s, err := newSigner("secret")
	if err != nil {
		t.Fatal(err)
	}
	n := 100
	me := binding{"u1", "default", "c1"}
	signed, err := s.sign(card{ID: "a", Kind: "reboot", Tier: "disruptive", Target: target{Conn: "c", Node: "pve1", VMID: &n, GuestKind: "qemu", Name: `we"b <1>` + "\u2028"}, Params: row{}, Preflight: preflight{OK: true, Checks: []check{}}, Expires: 5}, me)
	if err != nil {
		t.Fatal(err)
	}
	sent := func(change func(row)) row {
		raw, _ := json.Marshal(signed)
		var out row
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		change(out)
		return out
	}
	same := func(row) {}
	other, _ := newSigner("another secret")
	for _, tt := range []struct {
		name   string
		signer signer
		who    binding
		change func(row)
		want   bool
	}{
		{"as it was", s, me, same, true},
		{"shown checks", s, me, func(c row) { c["preflight"] = row{"ok": false} }, true},
		{"another user", s, binding{"u2", "default", "c1"}, same, false},
		{"another tenant", s, binding{"u1", "acme", "c1"}, same, false},
		{"another conversation", s, binding{"u1", "default", "c2"}, same, false},
		{"nobody", s, binding{"", "default", "c1"}, same, false},
		{"another server", other, me, same, false},
		{"another guest", s, me, func(c row) { c["target"].(row)["vmid"] = 101.0 }, false},
		{"another kind", s, me, func(c row) { c["kind"] = "shutdown" }, false},
		{"another tier", s, me, func(c row) { c["tier"] = "safe" }, false},
		{"later", s, me, func(c row) { c["expiresAt"] = 6.0 }, false},
		{"something more", s, me, func(c row) { c["step"] = 1.0 }, false},
		{"another case", s, me, func(c row) { c["Kind"] = "shutdown" }, false},
		{"something less", s, me, func(c row) { delete(c, "params") }, false},
		{"no signature", s, me, func(c row) { delete(c, "token") }, false},
		{"an empty signature", s, me, func(c row) { c["token"] = "" }, false},
		{"a longer signature", s, me, func(c row) { c["token"] = c["token"].(string) + "AA" }, false},
		{"a signature that is no text", s, me, func(c row) { c["token"] = row{} }, false},
	} {
		got, ok := tt.signer.verify(sent(tt.change), tt.who)
		if ok != tt.want || ok && (got.Kind != "reboot" || *got.Target.VMID != 100 || got.Preflight.OK) {
			t.Errorf("%s: got %+v, %t", tt.name, got, ok)
		}
	}
	if _, err := s.sign(card{}, binding{"u1", "", "c1"}); err == nil {
		t.Error("signed a card for no tenant")
	}
	if _, err := newSigner(""); err == nil {
		t.Error("signs without a secret")
	}
	if !signed.expired() || (card{Expires: time.Now().Add(time.Minute).UnixMilli()}).expired() {
		t.Error("does not know which card has expired")
	}
}

func TestWritesAsJavaScriptDoes(t *testing.T) {
	var v any
	if err := json.Unmarshal([]byte(`{"b":[1,2.50,1767225600000,-7,true,null],"a":"<&>\"\\\u0001\n\u2028é","\ud83d\ude00":1,"\uffee":2,"B":{}}`), &v); err != nil {
		t.Fatal(err)
	}
	// A letter outside the first plane sorts by its halves, so before U+FFEE.
	want := `{"B":{},"a":"<&>\"\\\u0001\n` + "\u2028" + `é","b":[1,2.5,1767225600000,-7,true,null],"😀":1,"` + "\uffee" + `":2}`
	if got := canonical(v); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestNamesWhatAnActionDoes(t *testing.T) {
	n := 7
	guest, host := target{Node: "pve1", VMID: &n, Name: "web", GuestKind: "lxc"}, target{Node: "pve1", Name: "pve1"}
	for _, tt := range []struct {
		card
		text, tier string
	}{
		{card{Kind: "start", Target: guest}, "start web (7) on pve1", "safe"},
		{card{Kind: "reboot", Target: guest}, "reboot web (7) on pve1", "disruptive"},
		{card{Kind: "migrate", Target: guest, Params: row{"target": "pve2"}}, "migrate web (7) from pve1 to pve2", "disruptive"},
		{card{Kind: "snapshot", Target: guest, Params: row{"name": "x"}}, `snapshot web (7) on pve1 as "x"`, "safe"},
		{card{Kind: "backup_add", Target: guest, Params: row{"jobId": "b1"}}, "add web (7) to backup job b1", "safe"},
		{card{Kind: "drs_apply", Target: guest}, "apply the DRS move of web (7) on pve1", "safe"},
		{card{Kind: "maintenance", Target: host, Params: row{"mode": "enter"}}, "put pve1 in maintenance", "disruptive"},
		{card{Kind: "maintenance", Target: host, Params: row{"mode": "exit"}}, "take pve1 out of maintenance", "disruptive"},
	} {
		if got := tt.card.String(); got != tt.text || tierOf(tt.Kind, tt.Target) != tt.tier {
			t.Errorf("%s: got %q, %s", tt.Kind, got, tierOf(tt.Kind, tt.Target))
		}
	}
}

func TestWordsOfTheUser(t *testing.T) {
	for _, tt := range []struct {
		text, term string
		want       bool
	}{
		{"reboot vm 104 please", "104", true}, {"reboot vm 104 please", "10", false}, {"put pve12 in maintenance", "pve1", false}, {"put pve1 in maintenance.", "pve1", true},
		{"restart db-01-replica", "db-01", false}, {"snapshot (db-01), then", "DB-01", true}, {"anything", "", false}, {"éweb", "web", false}, {"web-old and web", "web", true},
		{"web", "web", true}, {"my_web", "web", false}, {"it is web's turn", "web", true},
	} {
		if got := inWords(tt.text, tt.term); got != tt.want {
			t.Errorf("%q in %q: got %t", tt.term, tt.text, got)
		}
	}
	n := 104
	web, host := target{Name: "win2025", Node: "pve1", VMID: &n}, target{Name: "pve1", Node: "pve1"}
	for _, tt := range []struct {
		name              string
		seen, typed       string
		of                target
		typedOnly, byHost bool
		want              bool
	}{
		{"its name", "reboot win2025", "reboot win2025", web, true, false, true},
		{"its number", "reboot 104", "reboot 104", web, true, false, true},
		{"a number of the assistant", "up for 104 days", "how long?", web, false, false, false},
		{"a name of the assistant", "win2025 is off", "start it", web, false, false, true},
		{"a name of the assistant, for something that interrupts", "win2025 is on", "stop it", web, true, false, false},
		{"its node", "empty pve1", "empty pve1", web, false, true, true},
		{"its node, for a restart", "restart pve1", "restart pve1", web, true, false, false},
		{"a node", "update pve1", "update pve1", host, true, false, true},
		{"another node", "update pve10", "update pve10", host, true, false, false},
	} {
		if err := (&permitted{seen: tt.seen, typed: tt.typed}).grounds(tt.of, tt.typedOnly, tt.byHost); (err == nil) != tt.want {
			t.Errorf("%s: got %v", tt.name, err)
		}
	}
}

func TestNamesASnapshotByTheClockOfTheReader(t *testing.T) {
	at := time.Date(2026, 1, 2, 23, 30, 0, 0, time.UTC)
	if got := (&question{}).snapshotName(at); got != "ai-20260102-2330" || !snapshotName.MatchString(got) {
		t.Errorf("got %q", got)
	}
	if got := (&question{zone: time.FixedZone("x", 3600)}).snapshotName(at); got != "ai-20260103-0030" {
		t.Errorf("got %q", got)
	}
}
