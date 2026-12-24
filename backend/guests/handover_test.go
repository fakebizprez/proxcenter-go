package guests

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// machine is a node whose files are in a folder. Its commands really run.
type machine struct {
	t    *testing.T
	root string
	// lost has the beginnings of commands whose answer gets lost: after they
	// ran, or before they reach the node.
	lost map[string]bool
	down bool // no command after a lost one gets through
	dead bool
}

func newMachine(t *testing.T) *machine {
	m := &machine{t: t, root: t.TempDir(), lost: map[string]bool{}}
	for _, dir := range []string{"etc/pve/nodes/pve1/qemu-server", "etc/pve/nodes/pve2/qemu-server", "etc/pve/firewall", "var/lib"} {
		if err := os.MkdirAll(filepath.Join(m.root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func (m *machine) run(line, input string) nodessh.Result {
	if m.dead {
		return nodessh.Result{Error: "no route to host"}
	}
	for start, ran := range m.lost {
		if !strings.HasPrefix(line, start) {
			continue
		}
		if ran {
			m.do(line, input)
		}
		m.dead = m.down
		delete(m.lost, start)
		return nodessh.Result{Error: "SSH connection timeout (30s)"}
	}
	return m.do(line, input)
}

func (m *machine) do(line, input string) nodessh.Result {
	line = strings.NewReplacer("/etc/pve/", m.root+"/etc/pve/", "/var/lib/", m.root+"/var/lib/").Replace(line)
	cmd := exec.Command("sh", "-c", line)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	return nodessh.Result{Success: err == nil, Output: strings.TrimSpace(string(out))}
}

func (m *machine) write(path, text string) {
	if err := os.WriteFile(m.root+path, []byte(text), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) read(path string) string {
	data, err := os.ReadFile(m.root + path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		m.t.Fatal(err)
	}
	return string(data)
}

func TestTheGuestIsNeverOnBothClusters(t *testing.T) {
	const (
		here, there, rules = "/etc/pve/nodes/pve1/qemu-server/100.conf", "/etc/pve/nodes/pve2/qemu-server/100.conf", "/etc/pve/firewall/100.fw"
		before, after      = "name: web\nscsi0: ceph:vm-100-disk-0\n", "name: web\nscsi0: shared:vm-100-disk-0\n"
		wall               = "[OPTIONS]\nenable: 1\n"
		write              = "[ ! -e '" + there
	)
	for name, tt := range map[string]struct {
		source, target map[string]bool
		down           bool   // the target answers nothing after a lost command
		taken          string // what another guest has on the target
		hidden         bool   // the target does not show the guest
		code           string
		at             string // "source", "target" or "archive"
	}{
		"nothing goes wrong":                         {at: "target"},
		"taking it away worked, the answer is lost":  {source: map[string]bool{"mkdir": true}, code: "DETACH_FAILED", at: "source"},
		"taking it away did not work":                {source: map[string]bool{"mkdir": false}, code: "DETACH_FAILED", at: "source"},
		"the check gets no answer":                   {source: map[string]bool{"cat ": false}, code: "CONF_CHANGED", at: "source"},
		"giving it back worked, the answer is lost":  {source: map[string]bool{"cat ": false, "mv '/var": true}, code: "CONF_CHANGED", at: "source"},
		"the write worked, the answer is lost":       {target: map[string]bool{write: true}, code: "TARGET_WRITE_FAILED", at: "source"},
		"the write did not work":                     {target: map[string]bool{write: false}, code: "TARGET_WRITE_FAILED", at: "source"},
		"the write worked and the target is gone":    {target: map[string]bool{write: true}, down: true, code: "ROLLBACK_FAILED", at: "archive"},
		"the target is gone before the write":        {target: map[string]bool{write: false}, down: true, code: "ROLLBACK_FAILED", at: "archive"},
		"another guest took the number":              {taken: "name: other\n", code: "TARGET_WRITE_FAILED", at: "source"},
		"the rules worked, the answer is lost":       {target: map[string]bool{"tee '" + rules: true}, code: "TARGET_WRITE_FAILED", at: "source"},
		"the rules got lost and the target is gone":  {target: map[string]bool{"tee '" + rules: true}, down: true, code: "ROLLBACK_FAILED", at: "archive"},
		"the target does not show the guest":         {hidden: true, code: "TARGET_NOT_VISIBLE", at: "source"},
		"the removal worked, the answer is lost":     {hidden: true, target: map[string]bool{"rm -f": true}, code: "TARGET_NOT_VISIBLE", at: "source"},
		"the target is gone before the file is away": {hidden: true, target: map[string]bool{"rm -f": false}, down: true, code: "ROLLBACK_FAILED", at: "archive"},
	} {
		t.Run(name, func(t *testing.T) {
			source, target := newMachine(t), newMachine(t)
			source.write(here, before)
			source.write(rules, wall)
			if tt.taken != "" {
				target.write(there, tt.taken)
			}
			for part, ran := range tt.source {
				source.lost[part] = ran
			}
			for part, ran := range tt.target {
				target.lost[part] = ran
			}
			target.down = tt.down
			m := carrying{
				passage: &passage{guest: guest{"c", "qemu", "pve1", "100"}, toNode: "pve2"}, cargo: cargo{before: before, after: after, rules: wall},
				archive: archiveFolder + "/100-x", source: source.run, target: target.run,
			}
			err := m.carry(func() error {
				if tt.hidden {
					return errors.New("no such guest")
				}
				return nil
			})

			var refused *api.Refusal
			code := ""
			if errors.As(err, &refused) {
				code = refused.Body.(failed).Code
			}
			if code != tt.code {
				t.Errorf("answered %v, want %q", err, tt.code)
			}
			at := func(m *machine, conf string) [2]string { return [2]string{m.read(conf), m.read(rules)} }
			none := [2]string{"", ""}
			wantHere, wantThere, wantKept := none, none, none
			switch tt.at {
			case "source":
				wantHere, wantThere[0] = [2]string{before, wall}, tt.taken
			case "target":
				wantThere, wantKept = [2]string{after, wall}, [2]string{before, wall}
			case "archive":
				wantKept = [2]string{before, wall}
				wantThere = at(target, there) // whatever it is, the source stays without the guest
				if manual := refused.Body.(failed).Manual; len(manual) != 2 || !strings.HasPrefix(manual[0], "on pve2: rm -f ") || !strings.HasPrefix(manual[1], "on pve1: mv ") {
					t.Errorf("the commands to finish it are %q", manual)
				}
			}
			kept := [2]string{source.read(m.archive + ".conf"), source.read(m.archive + ".fw")}
			if got := at(source, here); got != wantHere {
				t.Errorf("the source has %q, want %q", got, wantHere)
			}
			if got := at(target, there); got != wantThere {
				t.Errorf("the target has %q, want %q", got, wantThere)
			}
			if kept != wantKept {
				t.Errorf("the archive has %q, want %q", kept, wantKept)
			}
		})
	}
}
