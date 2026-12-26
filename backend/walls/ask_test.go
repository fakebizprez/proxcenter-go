package walls

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// A page can show what blocking and opening would do before anybody presses a button,
// and what it shows is what is done then.
func TestAskAboutOutbound(t *testing.T) {
	s := standing(t)
	s.person("viewer", "acme", "role_tenant_viewer", "global", "")
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	path := s.path(100)
	for query, want := range map[string]string{"?outbound=blocked": "NO_NAME_SERVERS", "?outbound=maybe": "outbound"} {
		if r := s.ask("viewer", "GET", path+query, ""); r.status != map[string]int{"NO_NAME_SERVERS": 409, "outbound": 400}[want] || !strings.Contains(r.text, want) {
			t.Errorf("%s: %d %s", query, r.status, r.text)
		}
	}
	s.lab.NameServers("192.0.2.53")
	s.lab.Wall(100, setting{}, setting{"type": "in", "action": "DROP", "enable": 1, "comment": "sleeps"})
	s.lab.Changes()
	look := s.ask("viewer", "GET", path+"?outbound=blocked", "")
	for _, line := range []string{"The guest may ask the name server 192.0.2.53.", "The guest opens no other connection by itself any more. What is open now stays open until it ends."} {
		if !slices.Contains(look.Data.Changes, line) {
			t.Errorf("it does not say %q: %d %s", line, look.status, look.text)
		}
	}
	if fmt.Sprint(look.Data.Wakes) != "[The rule “in DROP sleeps” takes effect.]" || look.Data.Outbound.Blocked {
		t.Errorf("the look says %s", look.text)
	}
	if changes := s.lab.Changes(); len(changes) != 0 {
		t.Errorf("the look changed %q", changes)
	}
	if r := s.put("admin", 100, `{"outbound":{"blocked":true},"seen":"`+look.Data.Seen+`"}`); r.status != http.StatusOK || !r.Data.Outbound.Blocked {
		t.Fatalf("after the look: %d %s", r.status, r.text)
	}
	if look = s.ask("viewer", "GET", path+"?outbound=open", ""); !slices.Contains(look.Data.Changes, "What the guest sends is not blocked any more.") || !look.Data.Outbound.Blocked {
		t.Errorf("opening it would do %s", look.text)
	}
	if r := s.put("admin", 100, `{"outbound":{"blocked":false},"seen":"`+look.Data.Seen+`"}`); r.status != http.StatusOK || r.Data.Outbound.Blocked {
		t.Fatalf("opened: %d %s", r.status, r.text)
	}

	// What went out was refused before the wall, and is so again.
	s.lab.Wall(100, setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "REJECT"})
	s.ordered(100, block)
	if look = s.ask("viewer", "GET", path+"?outbound=open", ""); !slices.Contains(look.Data.Changes, "What goes out gets REJECT again unless a rule says otherwise, as before the wall.") || strings.Contains(look.text, "not blocked any more") {
		t.Errorf("opening it would do %s", look.text)
	}
	s.ordered(100, unlock)
	if options := s.lab.WallOptions(100); options["policy_out"] != "REJECT" {
		t.Errorf("the options are %v", options)
	}

	// Whether anything is filtered at all depends on the firewall of the cluster.
	is := func(want string) {
		t.Helper()
		if got := s.get(100).ClusterFirewall; got != want {
			t.Errorf("the firewall of the cluster is %q, want %q", got, want)
		}
	}
	is("on")
	s.lab.Firewall(false)
	is("off")
	if r := s.ask("viewer", "GET", path+"?outbound=blocked", ""); r.Code != "CLUSTER_FIREWALL_OFF" {
		t.Errorf("with the firewall of the cluster off: %d %s", r.status, r.text)
	}
	s.lab.Firewall(true)
	s.on(100)
	s.lab.Power("pve1", false)
	is("")
}

// A refusal names the value it is about, so that a form can show it there.
func TestWhichValueIsWrong(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.lab.Put(103, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"name": "peer", "smbios1": "uuid=peer", "net0": "virtio=BC:24:11:00:01:03,bridge=front,firewall=1", "ipconfig0": "ip=10.0.0.2/28"}})
	s.on(100)
	s.on(103)
	allowed := func(second string) string {
		return `{"outbound":{"blocked":true,"allowed":[{"to":"192.0.2.1"},` + second + `]}}`
	}
	more := func(second string) string {
		return `{"spoofing":{"extra":[{"card":"net0","address":"10.0.0.8"},` + second + `]}}`
	}
	for body, field := range map[string]string{
		allowed(`{"to":"10.20.0.300"}`):                                           "outbound.allowed.1.to",
		allowed(`{"to":"192.0.2.2","proto":"tcp","ports":"99999"}`):               "outbound.allowed.1.ports",
		allowed(`{"to":"192.0.2.2","ports":"80"}`):                                "outbound.allowed.1.ports",
		allowed(`{"to":"192.0.2.2","proto":"sctp"}`):                              "outbound.allowed.1.proto",
		allowed(`{"to":"192.0.2.2","note":"a\nb"}`):                               "outbound.allowed.1.note",
		`{"outbound":{"blocked":true,"dns":["192.0.2.53","web"]}}`:                "outbound.dns",
		`{"outbound":{"blocked":true,"dns":["127.0.0.1"]}}`:                       "outbound.dns",
		more(`{"card":"net0","address":"10.0.0.300"}`):                            "spoofing.extra.1.address",
		more(`{"card":"net0","address":"10.0.0.1"}`):                              "spoofing.extra.1.address",
		more(`{"card":"net0","address":"10.0.0.2"}`):                              "spoofing.extra.1.address", // of another guest
		more(`{"card":"net7","address":"10.0.0.9"}`):                              "spoofing.extra.1.card",
		more(`{"card":"net0","address":"10.0.0.9","note":"` + "a\\u0000b" + `"}`): "spoofing.extra.1.note",
	} {
		r := s.put("root", 100, body)
		var said struct {
			Error   string
			Details struct{ FieldErrors map[string][]string }
		}
		_ = json.Unmarshal([]byte(r.text), &said)
		if r.status != 400 && r.status != 409 || len(said.Details.FieldErrors) != 1 || len(said.Details.FieldErrors[field]) != 1 || said.Details.FieldErrors[field][0] != said.Error || said.Error == "" {
			t.Errorf("%s: %d %s, want something at %s", body, r.status, r.text, field)
		}
	}
}
