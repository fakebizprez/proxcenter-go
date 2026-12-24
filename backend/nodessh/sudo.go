package nodessh

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// SudoRule allows one program to run as root with arguments that match Args,
// a pattern sudo and Go read alike.
type SudoRule struct {
	ID      string `json:"id"`
	Profile string `json:"profile"`
	Path    string `json:"path"`
	Args    string `json:"args"`
	UsedBy  string `json:"usedBy"`
	// Example is a call the rule allows, and Refused one it must not. The
	// check of a node asks about both.
	Example *string `json:"example,omitempty"`
	Refused *string `json:"refused,omitempty"`
	// Sensitive rules do not amount to root, but Why tells how a stolen key
	// could misuse them.
	Sensitive *bool  `json:"sensitive,omitempty"`
	Why       string `json:"why,omitempty"`
}

// sudo-rules.json holds FRONTEND_SUDO_RULES of legacy/frontend/src/lib/ssh/sudo.ts,
// written by testdata/vectors.ts.
//
//go:embed sudo-rules.json
var sudoRulesJSON []byte

var collectorPattern = regexp.MustCompile(`^[A-Za-z0-9._:[\]-]{1,255}$`)

// SudoRules returns the rules a restricted account needs. With the saved sFlow
// collector ("host:port"), the sFlow rule allows only that address and pinned
// is true. Otherwise it allows any address.
func SudoRules(collector string) (rules []SudoRule, pinned bool) {
	if err := json.Unmarshal(sudoRulesJSON, &rules); err != nil {
		panic("nodessh: sudo-rules.json: " + err.Error()) // embedded, so the tests would fail first
	}
	if !collectorPattern.MatchString(collector) {
		return rules, false
	}
	example := func(target string) *string {
		s := `-- --id=@s create sflow target="` + target + `" header=128 sampling=512 polling=30 -- set Bridge vmbr0 sflow=@s`
		return &s
	}
	literal := strings.NewReplacer(".", `\.`, "[", `\[`, "]", `\]`).Replace(collector)
	for i := range rules {
		r := &rules[i]
		if r.ID != "ui-sflow-configure" {
			continue
		}
		r.Args = strings.Replace(r.Args, `target="[A-Za-z0-9.:-]+:[0-9]+"`, `target="`+literal+`"`, 1)
		r.Example, r.Refused = example(collector), example("203.0.113.1:6343") // an address kept for documentation
		r.Sensitive, r.Why = new(bool), ""
	}
	return rules, true
}

// Sudo profiles group the rules by what they are for.
const (
	profileMigrations = "migrations"
	migrationsRule    = "pxc-migrations"
	envKeepRule       = "pxc-env-keep"
)

// SudoProfiles returns the profiles the SSH test checks for a connection type.
func SudoProfiles(connectionType string) []string {
	if connectionType == "pbs" {
		return []string{"pbs-ops"}
	}
	return []string{"node-ops", "site-recovery", profileMigrations}
}

// SudoCheckCommand asks a node which rules its sudoers file allows. It lists
// rights with "sudo -l" and runs nothing.
func SudoCheckCommand(rules []SudoRule) string {
	lines := []string{
		"command -v sudo >/dev/null 2>&1 || { echo PXC_SUDO_VERSION:none; exit 0; }",
		`echo "PXC_SUDO_VERSION:$(sudo -V 2>/dev/null | head -n1)"`,
		"sudo -n -l >/dev/null 2>&1 || { echo PXC_SUDO_NORIGHTS; exit 0; }",
		"sudo -n -l 2>/dev/null | grep -q 'env_keep.*DEBIAN_FRONTEND' && echo PXC_OPEN:" + envKeepRule,
		`pxc_r() { pxc_id=$1; shift; if [ ! -x "$1" ]; then echo "PXC_RULE:$pxc_id:na"; elif sudo -n -l "$@" >/dev/null 2>&1; then echo "PXC_RULE:$pxc_id:yes"; else echo "PXC_RULE:$pxc_id:no"; fi; }`,
		`pxc_n() { pxc_id=$1; shift; if [ -x "$1" ] && sudo -n -l "$@" >/dev/null 2>&1; then echo "PXC_OPEN:$pxc_id"; fi; }`,
	}
	ask := func(function string, r SudoRule, args *string) {
		if args == nil {
			return
		}
		line := function + " " + Quote(r.ID) + " " + Quote(r.Path)
		for word := range strings.SplitSeq(*args, " ") {
			if word != "" {
				line += " " + Quote(word)
			}
		}
		lines = append(lines, line)
	}
	for _, r := range rules {
		ask("pxc_r", r, r.Example)
	}
	for _, r := range rules {
		ask("pxc_n", r, r.Refused)
	}
	return strings.Join(append(lines, "pxc_r "+migrationsRule+" '/bin/sh' '-c' 'true'"), "\n")
}

// RuleRef names a rule and what needs it.
type RuleRef struct {
	ID     string `json:"id"`
	UsedBy string `json:"usedBy"`
}

// ProfileCheck counts the rules of a profile that a node was asked about.
// Programs the node does not have are left out.
type ProfileCheck struct {
	Checked int       `json:"checked"`
	Missing []RuleRef `json:"missing"`
}

// SudoCheck is what a node allows. Status is "ok", "missing" (no sudo),
// "no-rights" or "too-old".
type SudoCheck struct {
	Status   string                   `json:"status"`
	Version  *string                  `json:"version"`
	Profiles map[string]*ProfileCheck `json:"profiles"`
	TooOpen  []RuleRef                `json:"tooOpen,omitempty"`
}

var (
	sudoVersionLine = regexp.MustCompile(`PXC_SUDO_VERSION:([^\n\r\x{2028}\x{2029}]*)`)
	sudoAnswer      = regexp.MustCompile(`PXC_RULE:([a-z0-9-]+):(yes|no|na)`)
	sudoOpen        = regexp.MustCompile(`PXC_OPEN:([a-z0-9-]+)`)
	versionNumber   = regexp.MustCompile(`(?:^|[^0-9])([0-9]+)\.([0-9]+)\.([0-9]+)`)
)

// ParseSudoCheck reads the output of SudoCheckCommand for the same rules.
func ParseSudoCheck(output string, rules []SudoRule) SudoCheck {
	check := SudoCheck{Status: "ok", Profiles: map[string]*ProfileCheck{}}
	if m := sudoVersionLine.FindStringSubmatch(output); m != nil {
		if v := trim(m[1]); v != "" {
			check.Version = &v
		}
	}
	if check.Version != nil && *check.Version == "none" {
		return SudoCheck{Status: "missing", Profiles: check.Profiles}
	}
	if strings.Contains(output, "PXC_SUDO_NORIGHTS") {
		check.Status = "no-rights"
		return check
	}
	answers := map[string]string{}
	for _, m := range sudoAnswer.FindAllStringSubmatch(output, -1) {
		answers[m[1]] = m[2]
	}
	for _, r := range append(rules[:len(rules):len(rules)], SudoRule{ID: migrationsRule, Profile: profileMigrations, UsedBy: "Migrations"}) {
		answer := answers[r.ID]
		if answer != "yes" && answer != "no" {
			continue
		}
		p := check.Profiles[r.Profile]
		if p == nil {
			p = &ProfileCheck{Missing: []RuleRef{}}
			check.Profiles[r.Profile] = p
		}
		p.Checked++
		if answer == "no" {
			p.Missing = append(p.Missing, RuleRef{r.ID, r.UsedBy})
		}
	}
	// The migrations profile grants everything, so what it allows does not
	// show how old the other rules are.
	if answers[migrationsRule] != "yes" {
		open := map[string]bool{}
		for _, m := range sudoOpen.FindAllStringSubmatch(output, -1) {
			open[m[1]] = true
		}
		for _, r := range append(rules[:len(rules):len(rules)], SudoRule{ID: envKeepRule, UsedBy: "env_keep DEBIAN_FRONTEND"}) {
			if open[r.ID] {
				check.TooOpen = append(check.TooOpen, RuleRef{r.ID, r.UsedBy})
			}
		}
	}
	if check.Version != nil && sudoTooOld(*check.Version) {
		check.Status = "too-old"
	}
	return check
}

// sudoTooOld reports a sudo older than 1.9.10, the first to read the patterns.
func sudoTooOld(version string) bool {
	m := versionNumber.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	for i, want := range []int{1, 9, 10} {
		got, err := strconv.Atoi(m[i+1])
		if err != nil {
			return false // too many digits
		}
		if got != want {
			return got < want
		}
	}
	return false
}
