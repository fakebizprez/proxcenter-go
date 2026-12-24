package backupjobs

import (
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

// invocation is what vzdump was asked to do. Proxmox never says which job a
// task belongs to, but the first line of its log has the whole command, so the
// job with the same options must have started it.
type invocation struct {
	VMIDs   []int             `json:"vmids"`
	All     bool              `json:"all"`
	Pool    string            `json:"pool"`
	Exclude []int             `json:"exclude"`
	Node    string            `json:"node"`
	Quiet   bool              `json:"quiet"` // of the scheduler
	Options map[string]string `json:"options"`
}

const startMarker = "starting new backup job: "

// notReplayed are the fields of a job that are no option of vzdump, the
// selection, which is compared by itself, and the options that only
// root@pam may use or that Proxmox VE 9 refuses.
var notReplayed = map[string]bool{
	"id": true, "type": true, "enabled": true, "schedule": true, "comment": true, "repeat-missed": true, "next-run": true, "job-id": true, "starttime": true, "dow": true, "stdout": true,
	"all": true, "vmid": true, "pool": true, "exclude": true, "node": true, "quiet": true,
	"tmpdir": true, "dumpdir": true, "script": true, "mailnotification": true,
}

// shellSplit splits a line as a shell does, for the quotes Proxmox writes.
func shellSplit(line string) []string {
	var (
		out     []string
		word    strings.Builder
		in      bool
		quote   rune
		escaped bool
	)
	runes := []rune(line)
	for i, r := range runes {
		last := i == len(runes)-1
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case quote != 0 && r == quote:
			quote = 0
		case r == '\\' && quote != '\'' && !last:
			escaped, in = true, true
		case quote != 0:
			word.WriteRune(r)
		case r == '\'' || r == '"':
			quote, in = r, true
		case unicode.IsSpace(r):
			if in {
				out = append(out, word.String())
			}
			word.Reset()
			in = false
		default:
			word.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, word.String())
	}
	return out
}

func scalar(v any) string {
	switch v := v.(type) {
	case bool:
		return pveform.Flag(v)
	case []any:
		parts := make([]string, len(v))
		for i := range v {
			parts[i] = scalar(v[i])
		}
		return strings.Join(parts, "\n")
	}
	return strings.TrimSpace(pveform.Text(v))
}

// option writes the value of an option so that the one of a job and the one in
// a log compare equal.
func option(name string, v any) string {
	switch name {
	case "prune-backups", "fleecing", "performance":
		parts := row{}
		if o, isObject := v.(row); isObject {
			for k, e := range o {
				if e != nil && e != "" {
					parts[k] = scalar(e)
				}
			}
		} else {
			for _, part := range split(pveform.Text(v)) {
				if part != "" {
					k, e, _ := strings.Cut(part, "=")
					parts[k] = e
				}
			}
		}
		var out []string
		for _, k := range sortedKeys(parts) {
			if parts[k] != "" {
				out = append(out, k+"="+parts[k].(string))
			} else {
				out = append(out, k)
			}
		}
		return strings.Join(out, ",")
	case "mailto":
		return strings.Join(words(pveform.Text(v)), ",")
	}
	return scalar(v)
}

func numbers(v any) []int {
	out := []int{}
	for _, s := range words(v) {
		if n, ok := loose.Whole(s); ok && n > 0 {
			out = append(out, n)
		}
	}
	return out
}

func invoked(vmids []int, raw row) *invocation {
	in := &invocation{VMIDs: vmids, All: scalar(raw["all"]) == "1", Exclude: []int{}, Quiet: scalar(raw["quiet"]) == "1", Options: map[string]string{}}
	if loose.Truthy(raw["pool"]) {
		in.Pool = pveform.Text(raw["pool"])
	}
	if loose.Truthy(raw["node"]) {
		in.Node = pveform.Text(raw["node"])
	}
	if loose.Truthy(raw["exclude"]) {
		in.Exclude = numbers(raw["exclude"])
	}
	slices.Sort(in.VMIDs)
	slices.Sort(in.Exclude)
	for name, v := range raw {
		if v != nil && v != "" && !notReplayed[name] {
			in.Options[name] = option(name, v)
		}
	}
	return in
}

// parseCommand reads the first line of a log, and returns nil for another line.
func parseCommand(line string) *invocation {
	_, command, ok := strings.Cut(line, startMarker)
	if !ok {
		return nil
	}
	parts := shellSplit(command)
	if len(parts) == 0 || parts[0] != "vzdump" {
		return nil
	}
	isOption := func(s string) bool { return strings.HasPrefix(s, "--") }
	vmids, i := []int{}, 1
	for ; i < len(parts) && !isOption(parts[i]); i++ {
		vmids = append(vmids, numbers(parts[i])...)
	}
	raw := row{}
	for ; i < len(parts); i++ {
		if !isOption(parts[i]) {
			continue
		}
		name, value := parts[i][2:], "1"
		if i+1 < len(parts) && !isOption(parts[i+1]) {
			i++
			value = parts[i]
		}
		if before, again := raw[name]; again { // such as exclude-path
			value = before.(string) + "\n" + value
		}
		raw[name] = value
	}
	return invoked(vmids, raw)
}

func ofJob(j row) *invocation { return invoked(numbers(j["vmid"]), j) }

// started reports whether a job started a task.
func (j *invocation) started(task *invocation) bool {
	switch {
	case j.Node != "" && task.Node != j.Node, !maps.Equal(j.Options, task.Options):
		return false
	case j.All:
		return task.All && slices.Equal(j.Exclude, task.Exclude)
	case task.All:
		return false
	case j.Pool != "":
		// A pool job that is run by hand names the guests of each node.
		return task.Pool == j.Pool || task.Pool == "" && len(task.VMIDs) > 0
	}
	return len(j.VMIDs) > 0 && task.Pool == "" && len(task.VMIDs) > 0 &&
		!slices.ContainsFunc(task.VMIDs, func(id int) bool { return !slices.Contains(j.VMIDs, id) })
}
