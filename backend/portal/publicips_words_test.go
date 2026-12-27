package portal

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// TestPublicIPsAreWorded finds a code in the routes of a tenant that nobody thought of on
// the pages, and words for one that no route has any more.
func TestPublicIPsAreWorded(t *testing.T) {
	of := areas[slices.IndexFunc(areas, func(a area) bool { return a.path == "public-ips" })].words
	// These stand at the field that they name, or have the words of every page.
	known := []string{"INVALID", "NOT_FOUND"}
	code, found := regexp.MustCompile(`"([A-Z]+(?:_[A-Z]+)+|INVALID)"[,}]`), map[string]bool{"IN_USE": true} // that one is in backend/vdc
	for _, name := range []string{"publicips", "addresses", "take", "attach", "guest", "cards", "engine", "rules"} {
		text, err := os.ReadFile(filepath.Join("..", "publicips", name+".go"))
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(text)) {
			if !strings.Contains(line, "refuse(") && !strings.Contains(line, `"code":`) {
				continue
			}
			for _, m := range code.FindAllStringSubmatch(line, -1) {
				if found[m[1]] = true; slices.Contains(known, m[1]) {
					continue
				}
				if _, ok := of[m[1]]; !ok {
					t.Errorf("%s: %s has no words", name, m[1])
				}
			}
		}
	}
	found["PUBLIC_IP_GUEST"] = found["PUBLIC_IP_GUEST"] || strings.Contains(read(t, "../publicips/guest.go"), `"PUBLIC_IP_GUEST"`)
	for key := range of {
		if !found[key] {
			t.Errorf("no route answers with %s", key)
		}
	}
	// What an attachment changes besides has words of its own. A new code would only be made
	// readable, and that is not enough to decide by.
	effect := regexp.MustCompile(`(?m)^\t(?:usedNow|needsRestart|newHostKeys|byHand|losesWay|hasLease|firewallOn)\s+= "([A-Z_]+)"`)
	codes := effect.FindAllStringSubmatch(read(t, "../publicips/attach.go"), -1)
	if len(codes) != 7 {
		t.Errorf("the effects are %q", codes)
	}
	for _, m := range codes {
		p := ipPlan{Effects: []string{m[1]}}
		if text := string(p.changes(publicIP{}, machine{Name: "web-01"}, "public")[1].Is.(ui.Text)); strings.Contains(strings.ToLower(text), strings.ToLower(strings.ReplaceAll(m[1], "_", " "))+".") {
			t.Errorf("%s has no words: %s", m[1], text)
		}
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	text, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// Every sentence of a refusal because of a public address is one that a person can do
// something with.
func TestPublicAddressSentences(t *testing.T) {
	for said, want := range map[string]string{
		"net1 belongs to the public address 203.0.113.10 of this guest, so it cannot change. Take the address off first.":                                                        "net1 belongs to the public address 203.0.113.10 of this machine, so it stays as it is. Take the address off first.",
		"This guest has the public address 203.0.113.10 and can have one way out, but net0 and net1 would have a gateway. Leave out the new one.":                                "This machine has the public address 203.0.113.10, and can have one way out only. Take the address off first.",
		"Rollback refused: in the snapshot nothing holds net1 with the public address 203.0.113.10 to it, because the firewall of the card is off.":                              "In this snapshot nothing holds the machine to its public address. Choose another snapshot.",
		"The backup has net1 with a public address, which the guest does not have now. The card has to be taken out before the first start, so restore it without a live start.": "The backup has net1 with a public address, which the machine does not have now. Restore it without starting it.",
		"Something that nobody foresaw about a guest.": "Something that nobody foresaw about a machine.",
	} {
		no := &problem{}
		if no.say, no.do = common["PUBLIC_ADDRESS"].in(said); no.whole() != want {
			t.Errorf("%q becomes %q", said, no.whole())
		}
	}
	for text, want := range map[string]string{"The guest guest-7 left.": "The machine guest-7 left.", "a guest, this guest (guest)": "a machine, this machine (machine)", "guests": "guests"} {
		if got := asMachines(text); got != want {
			t.Errorf("%q becomes %q", text, got)
		}
	}
}

// What should not be open to the whole internet is asked about, and what everybody opens
// is not.
func TestDelicateOpenings(t *testing.T) {
	for o, want := range map[opening]bool{
		{Proto: "tcp", Ports: "80,443"}: false, {Proto: "udp", Ports: "51820"}: false, {Proto: "icmp"}: false, {Proto: "tcp", Ports: "22", From: "198.51.100.7"}: false,
		{Proto: "tcp", Ports: "22"}: true, {Proto: "tcp", Ports: "443, 22"}: true, {Proto: "tcp", Ports: "20:25"}: true, {Proto: "tcp", Ports: "20-25"}: true, {Proto: "tcp", Ports: "22", From: "0.0.0.0/0"}: true,
		{Proto: "tcp", Ports: "8000:8010"}: false, {Proto: "udp", Ports: "10000:20000"}: true, {Proto: "tcp", Ports: "web"}: false,
	} {
		if got := o.asksBack(); got != want {
			t.Errorf("%+v asks back: %v", o, got)
		}
	}
	if got := (opening{Proto: "tcp", Ports: "1:65535"}).knownAs(); !strings.Contains(got, "more)") {
		t.Errorf("everything is known as %s", got)
	}
}
