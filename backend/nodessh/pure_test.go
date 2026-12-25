package nodessh

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

type inOut[T any] struct {
	In    string
	Out   T
	Error string
}

// vectors holds what the Node functions returned, from testdata/vectors.ts.
type vectors struct {
	PPK         []struct{ Text, Passphrase, Public string }
	PPKErrors   []struct{ Text, Passphrase, Out string }
	Constants   map[string]string
	Unlock      []struct{ Kind, ID, Out string }
	Screenshot  []inOut[string]
	Maintenance []struct {
		Node   string
		Enable bool
		Out    string
	}
	VMID, Node, Storage, Bridge, Path, Quote []inOut[string]
	Sudo                                     struct {
		Marked, Account, Root string
		Wrapped               []inOut[string]
	}
	SudoRules []struct {
		Target string
		Pinned bool
		Rules  json.RawMessage
		Check  string
	}
	QuotedRules             []SudoRule
	QuotedCheck, EmptyCheck string
	SudoOutput              []inOut[json.RawMessage]
	PVEProfiles             []string
	PBSProfiles             []string
	SudoRefusals            []struct {
		Error   string
		Wrapped bool
		Out     string
	}
	Address, PrivateIP []inOut[bool]
	Hostname           []inOut[string]
	Networks           []struct {
		In  []Interface
		Out string
	}
	Endpoint []struct {
		Host      string
		Port      int
		Out, Text string
	}
	Keys            []struct{ In, Type, Fingerprint string }
	HostKeyMessages []struct{ State, Out string }
	TargetErrors    []struct{ Host, Reason, Out string }
	Refusals        []struct {
		Op     Op
		Reason Reason
		Out    struct{ Error, Code string }
	}
}

func load[T any](t *testing.T, file string) T {
	t.Helper()
	var v T
	raw, err := os.ReadFile(filepath.Join("testdata", file))
	if err == nil {
		err = json.Unmarshal(raw, &v)
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got %#v\nwant %#v", what, got, want)
	}
}

func sameJSON(t *testing.T, what string, got any, want json.RawMessage) {
	t.Helper()
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if json.Unmarshal(raw, &a) != nil || json.Unmarshal(want, &b) != nil {
		t.Fatal("not JSON")
	}
	same(t, what, a, b)
}

func TestValidatorsMatchNode(t *testing.T) {
	v := load[vectors](t, "vectors.json")
	for _, c := range []struct {
		name  string
		check func(string) (string, error)
		cases []inOut[string]
	}{{"vmid", VMID, v.VMID}, {"node", NodeName, v.Node}, {"storage", StorageName, v.Storage}, {"bridge", BridgeName, v.Bridge}, {"path", AbsPath, v.Path}} {
		if len(c.cases) == 0 {
			t.Fatalf("no cases for %s", c.name)
		}
		for _, k := range c.cases {
			got, err := c.check(k.In)
			message := ""
			if err != nil {
				message = err.Error()
				var invalid *InvalidArgError
				if !errors.As(err, &invalid) {
					t.Errorf("%s %q: %T", c.name, k.In, err)
				}
			}
			same(t, c.name+" "+k.In, []string{got, message}, []string{k.Out, k.Error})
		}
	}
	for _, k := range v.Quote {
		same(t, "quote", Quote(k.In), k.Out)
		out, err := exec.Command("/bin/sh", "-c", "printf %s "+Quote(k.In)).Output()
		if err != nil || string(out) != k.In {
			t.Errorf("the shell read %q as %q (%v)", k.In, out, err)
		}
	}
}

func TestCommandsMatchNode(t *testing.T) {
	v := load[vectors](t, "vectors.json")
	same(t, "constants", map[string]string{
		"hwmon": SensorsCommand, "sshfs": SSHFSCheckCommand, "hostname": HostnameCommand, "shortHostname": ShortHostnameCommand, "echoOk": EchoOKCommand,
		"reboot": RebootCommand(), "upgrade": UpgradeCommand(false), "upgradeReboot": UpgradeCommand(true), "upgradeStatus": UpgradeStatusCommand(),
	}, v.Constants)
	check := func(op Op, got string, err error, want string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		same(t, string(op), got, want)
		for _, sudo := range []bool{false, true} {
			if reason := judge(op, resolveSudo(got, sudo)); reason != "" {
				t.Errorf("%s refuses its own command: %s", op, reason)
			}
		}
	}
	for _, c := range v.Unlock {
		got, err := UnlockCommand(c.Kind, c.ID)
		check(OpUnlock, got, err, c.Out)
	}
	for _, c := range v.Screenshot {
		got, err := ScreenshotCommand(c.In)
		check(OpScreenshot, got, err, c.Out)
	}
	for _, c := range v.Maintenance {
		got, err := MaintenanceCommand(c.Enable, c.Node)
		check(OpMaintenance, got, err, c.Out)
	}
	same(t, "marks for an account", resolveSudo(v.Sudo.Marked, true), v.Sudo.Account)
	same(t, "marks for root", resolveSudo(v.Sudo.Marked, false), v.Sudo.Root)
}

func TestBuildersRefuseInjection(t *testing.T) {
	for _, bad := range []string{"", "100;id", "100 $(id)", "1' ; id ; '", "`id`", "0100", "-x", "100\nid", "a b", sudoMark, "100" + sudoMark + "id"} {
		if c, err := UnlockCommand("qemu", bad); err == nil {
			t.Errorf("unlock %q: %q", bad, c)
		}
		if c, err := ScreenshotCommand(bad); err == nil {
			t.Errorf("screenshot %q: %q", bad, c)
		}
		if bad == "0100" {
			continue // a valid node name
		}
		if c, err := MaintenanceCommand(true, bad); err == nil {
			t.Errorf("maintenance %q: %q", bad, c)
		}
	}
}

type corpusEntry struct {
	Op      Op
	Command string
	OK      bool
}

func TestCatalogGivesNodesVerdicts(t *testing.T) {
	corpus := load[[]corpusEntry](t, "catalog-corpus.json")
	accepted, refused := 0, 0
	for _, c := range corpus {
		reason := judge(c.Op, c.Command)
		if (reason == "") != c.OK {
			t.Errorf("%s %q: %q, want ok %v", c.Op, c.Command, reason, c.OK)
		}
		if !c.OK {
			refused++
			continue
		}
		accepted++
		for _, tail := range []string{"\n", "; id", " && id", "\nid", " "} {
			// A sudo check takes more lines, but only its own.
			if judge(c.Op, c.Command+tail) == "" {
				t.Errorf("%s accepts %q after its command", c.Op, tail)
			}
		}
	}
	if accepted == 0 || refused == 0 {
		t.Fatal("the corpus is one-sided")
	}
	same(t, "no operation", judge("", "hostname"), NoOperation)
	same(t, "unknown operation", judge("nope", "hostname"), UnknownOperation)
	same(t, "migration", judge(OpMigrateVMware, "echo ok"), Reason(""))

	ops := []Op{OpSensors, OpPower, OpToolCheck, OpMaintenance, OpUpgrade, OpUpgradeStatus, OpReboot, OpScreenshot, OpUnlock, OpGuestMACs, OpCephFlag, OpCephOKToStop,
		OpCephProvision, OpSFlowProbe, OpSFlowSetup, OpTest, OpSudoCheck, OpCompliance, OpReachability, OpConfigStamps, OpPackages, OpCards, OpServer}
	same(t, "operations", len(catalog()), len(ops))
	for _, op := range ops {
		if len(catalog()[op]) == 0 {
			t.Errorf("%s has no shapes", op)
		}
	}
}

func TestCatalogIsNodesFile(t *testing.T) {
	for ours, theirs := range map[string]string{"catalog.json": "ssh-catalog.json", "testdata/catalog-corpus.json": "ssh-catalog-corpus.json"} {
		want, err := os.ReadFile(filepath.Join("../../legacy/frontend/src/lib/ssh/catalog", theirs))
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("the Node code is gone")
		}
		got, err2 := os.ReadFile(ours)
		if err != nil || err2 != nil || string(got) != string(want) {
			t.Errorf("%s differs from %s", ours, theirs)
		}
	}
}

func TestSudoRulesMatchNode(t *testing.T) {
	v := load[vectors](t, "vectors.json")
	for _, c := range v.SudoRules {
		rules, pinned := SudoRules(c.Target)
		same(t, "pinned "+c.Target, pinned, c.Pinned)
		sameJSON(t, "rules "+c.Target, rules, c.Rules)
		same(t, "check "+c.Target, SudoCheckCommand(rules), c.Check)
		if reason := judge(OpSudoCheck, SudoCheckCommand(rules)); reason != "" {
			t.Errorf("the catalog refuses the check: %s", reason)
		}
	}
	same(t, "quoted words", SudoCheckCommand(v.QuotedRules), v.QuotedCheck)
	same(t, "no rules", SudoCheckCommand(nil), v.EmptyCheck)
	same(t, "PVE profiles", SudoProfiles("pve"), v.PVEProfiles)
	same(t, "PBS profiles", SudoProfiles("pbs"), v.PBSProfiles)
	rules, _ := SudoRules("")
	for _, c := range v.SudoOutput {
		sameJSON(t, "parse "+c.In, ParseSudoCheck(c.In, rules), c.Out)
	}
}

// Each privileged program of an accepted command must have a sudo rule.
func TestSudoRulesAllowTheCommands(t *testing.T) {
	rules, _ := SudoRules("")
	allowed := func(argv string) bool {
		program, args, _ := strings.Cut(argv, " ")
		for _, r := range rules {
			if program != r.Path && program != filepath.Base(r.Path) {
				continue
			}
			if (r.Args == "" && args == "") || (r.Args != "" && regexp.MustCompile(r.Args).MatchString(args)) {
				return true
			}
		}
		return false
	}
	unlock, _ := UnlockCommand("qemu", "100")
	container, _ := UnlockCommand("lxc", "101")
	maintenance, _ := MaintenanceCommand(true, "pve1")
	seen := 0
	for _, command := range []string{unlock, container, maintenance, RebootCommand(), UpgradeCommand(true)} {
		for part := range strings.SplitSeq(resolveSudo(command, true), "sudo -n ") {
			if seen++; strings.HasPrefix(command, sudoMark) && part == "" {
				continue
			}
			argv := strings.TrimSpace(regexp.MustCompile(`( 2>&1| > |\||;|&&|\)|'|\n).*`).ReplaceAllString(strings.ReplaceAll(part, "\n", ";"), ""))
			if strings.HasPrefix(argv, "echo ") || argv == "nohup bash -c" {
				continue // what comes before the first sudo
			}
			if !allowed(argv) {
				t.Errorf("no sudo rule allows %q", argv)
			}
		}
	}
	for _, bad := range []string{"qm destroy 100", "reboot -f", "sh -c id", "tee /etc/sudoers.d/x", "rm -f /var/log/proxcenter-upgrade.log /etc/shadow", "apt-get install foo", "env DEBIAN_FRONTEND=noninteractive /bin/sh"} {
		if allowed(bad) {
			t.Errorf("a sudo rule allows %q", bad)
		}
	}
}

// The script runs in a real shell with a stand-in sudo that allows only
// "qm unlock 100".
func TestSudoCheckRunsInAShell(t *testing.T) {
	dir := t.TempDir()
	qm := filepath.Join(dir, "qm")
	for file, text := range map[string]string{
		"sudo": "#!/bin/sh\n[ \"$1\" = \"-V\" ] && { echo \"Sudo version 1.9.16p2\"; exit 0; }\n[ \"$#\" -eq 2 ] && exit 0\nshift 2\n[ \"$*\" = \"" + qm + " unlock 100\" ]\n",
		"qm":   "#!/bin/sh\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	good, bad, any := "unlock 100", "unlock 101", "osd set noout"
	rules := []SudoRule{
		{ID: "a", Profile: "node-ops", Path: qm, UsedBy: "Unlock", Example: &good},
		{ID: "a2", Profile: "node-ops", Path: qm, UsedBy: "Unlock", Example: &bad, Refused: &good},
		{ID: "b", Profile: "node-ops", Path: filepath.Join(dir, "absent"), Example: &any},
	}
	cmd := exec.Command("/bin/sh", "-c", SudoCheckCommand(rules))
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	check := ParseSudoCheck(string(out), rules)
	same(t, "status", check.Status, "ok")
	same(t, "profile", check.Profiles["node-ops"], &ProfileCheck{2, []RuleRef{{"a2", "Unlock"}}})
	same(t, "too open", check.TooOpen, []RuleRef{{"a2", "Unlock"}})
}

func TestAddressesMatchNode(t *testing.T) {
	v := load[vectors](t, "vectors.json")
	for _, c := range v.Address {
		same(t, "address "+c.In, ValidAddress(c.In), c.Out)
	}
	for _, c := range v.PrivateIP {
		same(t, "private "+c.In, isPrivate(c.In), c.Out)
	}
	for _, c := range v.Hostname {
		same(t, "host of "+c.In, hostOf(c.In), c.Out)
	}
	for _, c := range v.Networks {
		same(t, "management address", managementIP(c.In), c.Out)
	}
	for _, c := range v.Endpoint {
		same(t, "endpoint", keyEndpoint(c.Host, c.Port), c.Out)
		same(t, "target", Target{c.Host, c.Port}.String(), c.Text)
	}
	for _, c := range v.TargetErrors {
		same(t, "target error", TargetError("pve1", Target{c.Host, 22}, c.Reason), c.Out)
	}
}

func TestKeysMatchNode(t *testing.T) {
	v := load[vectors](t, "vectors.json")
	for _, c := range v.Keys {
		key, err := base64.StdEncoding.DecodeString(c.In)
		if err != nil {
			t.Fatal(err)
		}
		same(t, "key type", keyType(key), c.Type)
		same(t, "fingerprint", fingerprint(key), c.Fingerprint)
	}
	for _, c := range v.HostKeyMessages {
		same(t, "message", (&Refusal{"pve1:22", "ssh-ed25519", "SHA256:x", c.State}).Error(), c.Out)
	}
	for _, c := range v.PPK {
		signer, err := parseKey(c.Text, c.Passphrase)
		if err != nil {
			t.Fatal(err)
		}
		same(t, "PuTTY key", base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal()), c.Public)
	}
	for _, c := range v.PPKErrors {
		if _, err := parseKey(c.Text, c.Passphrase); err == nil || err.Error() != c.Out {
			t.Errorf("PuTTY key: %v, want %s", err, c.Out)
		}
	}
}

func FuzzParsers(f *testing.F) {
	f.Add("PXC_SUDO_VERSION:Sudo version 1.9.16p2\nPXC_RULE:a:no")
	f.Add("PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nComment: x\nPublic-Lines: 1\nAAAA\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00")
	f.Add("[")
	f.Fuzz(func(_ *testing.T, s string) {
		rules, _ := SudoRules(s)
		ParseSudoCheck(s, rules)
		_, _ = parseKey(s, s)
		_, _ = VMID(s)
		_ = keyType([]byte(s)) + keyEndpoint(s, 1) + withoutPort(s) + hostOf(s)
		ValidAddress(s)
		isPrivate(s)
		judge(OpSudoCheck, s)
	})
}
