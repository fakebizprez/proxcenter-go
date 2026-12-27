package balancers

import (
	"maps"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/filerestore"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// The stand-in does what the real programs do in TestRealMachine.
func TestStandInMachine(t *testing.T) {
	s := newStage(t)
	s.lab.Put(9001, lab.Guest{Kind: "qemu", Status: "running", Inside: &lab.Inside{}, Config: object{"agent": "enabled=1", "net0": "virtio=BC:24:11:00:00:0A,bridge=front"}})
	conn, err := s.Loader.PVE(t.Context(), proxmox.System("default"), "c1")
	if err != nil {
		t.Fatal(err)
	}
	agent := filerestore.NewAgent(s.Proxmox, conn, "pve1", 9001)
	b := box{agent}
	if err := b.prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cards, err := b.cards(t.Context()); err != nil || !maps.Equal(cards, map[string]string{"00:00:00:00:00:00": "lo", "BC:24:11:00:00:0A": "ens18"}) {
		t.Errorf("the cards: %v, %v", cards, err)
	}
	var all []certificate
	sums := map[string]string{}
	for _, id := range []string{one, two} {
		file := selfMade(t, "www.example.test")
		sums[id] = sumOf(string(file))
		all = append(all, certificate{sums[id], file})
	}
	with := setupOf("small", httpsListener(), tcpListener())
	with.Certificates = sums
	behaves(t, b, with, all, func(on bool) { s.lab.Open(9001, func(in *lab.Inside) { in.Keeps = on }) })
	s.lab.Open(9001, func(in *lab.Inside) { in.Checks = map[string]string{"10.0.0.12:5433": "L7STS 503"} })
	got, err := b.look(t.Context(), ip("203.0.113.20"))
	if err != nil || got.Targets[one][3].State != "up" || got.Targets[one][7] != (condition{"down", "answers 503"}) {
		t.Errorf("the targets: %v, %v", got.Targets, err)
	}
	if err := agent.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.lab.Open(9001, func(in *lab.Inside) {
		for file, mode := range in.Modes {
			if strings.HasPrefix(file, "/var/lib/") || strings.HasSuffix(file, ".pem") && mode != "600" {
				t.Errorf("%s with %s is left", file, mode)
			}
		}
	})
	for _, command := range s.lab.Commands(9001) {
		for _, c := range all {
			if strings.Contains(command, "PRIVATE") || strings.Contains(command, string(c.Content)) {
				t.Errorf("a key is in a command: %s", command)
			}
		}
	}
	s.lab.Change(9001, func(g *lab.Guest) { g.Silent = true })
	if err := b.prepare(t.Context()); err == nil {
		t.Error("a silent agent runs a script")
	}
}

func TestReadLook(t *testing.T) {
	sum, pem, bad := strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	got, err := readLook("file " + sum + "\nalive " + pem + " active\npem " + pem + " " + pem + "\npem " + bad + " " + sum + "\nruns pxc-" + sum + "\nholds yes\n" +
		"stat to-" + one + ",t1,UP,L7OK,200\nstat to-" + one + ",t2,DOWN,L7STS,503\nstat to-" + one + ",t3,DOWN 1/2,L4CON,\nstat to-" + one + ",t4,UP 2/3,* L4TOUT,\n" +
		"stat to-" + two + ",t1,UP,INI,\nstat to-" + two + ",t2,no check,,\nstat to-" + two + ",t3,DOWN,L6RSP,\nstat to-" + two + ",t4,DOWN,L9NEW,\n")
	if err != nil {
		t.Fatal(err)
	}
	if got.File != sum || got.Alive != pem || !got.AliveRuns || got.Runs != sum || !got.Holds || !maps.Equal(got.Certificates, map[string]bool{pem: true, bad: false}) {
		t.Errorf("%+v", got)
	}
	for id, want := range map[string]map[int]condition{
		one: {1: {"up", ""}, 2: {"down", "answers 503"}, 3: {"down", "refuses the connection"}, 4: {"up", ""}},
		two: {1: {"unknown", "was not checked yet"}, 2: {"unknown", "was not checked yet"}, 3: {"down", "makes no TLS connection"}, 4: {"down", "does not pass the check"}},
	} {
		if !maps.Equal(got.Targets[id], want) {
			t.Errorf("%s: %v", id, got.Targets[id])
		}
	}
	// HAProxy is off, and nobody made a file yet.
	got, err = readLook("file -\nalive - inactive\nruns \nholds no\n")
	if err != nil || got.File != "" || got.Alive != "" || got.AliveRuns || got.Runs != "" || got.Holds || len(got.Targets) != 0 {
		t.Errorf("%+v, %v", got, err)
	}
	// Half an answer says nothing about the other half.
	for _, text := range []string{"", "file " + sum + "\n", "file x\nalive - active\nruns \nholds no\n", "file -\nalive - active\nruns pxc-1\nholds perhaps\n"} {
		if got, err := readLook(text); err == nil {
			t.Errorf("%q: %+v", text, got)
		}
	}
}
