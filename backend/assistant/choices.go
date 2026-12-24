package assistant

import (
	"regexp"
	"slices"
	"strings"
)

const (
	mostChoices   = 8
	longestChoice = 200
)

// choice is one thing an ambiguous name may mean. The user clicks it, which
// sends Reply as their next message.
type choice struct {
	Label     string `json:"label"`
	Reply     string `json:"reply"`
	Kind      string `json:"kind"`
	GuestKind string `json:"guestKind,omitempty"`
}

var vmidInReply = regexp.MustCompile(`\(vmid (\d+)`)

func (c choice) vmid() string {
	if m := vmidInReply.FindStringSubmatch(c.Reply); c.Kind == "guest" && m != nil {
		return m[1]
	}
	return ""
}

func plainText(s string) bool {
	return strings.TrimSpace(s) != "" && units(s) <= longestChoice && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' })
}

// openChoices returns the choices of the last ambiguous name, unless a later
// call settled what was meant.
func openChoices(trace []step) []choice {
	last := -1
	for i, s := range trace {
		if len(s.choices) > 0 {
			last = i
		}
	}
	if last < 0 {
		return nil
	}
	asked := trace[last]
	for _, later := range trace[last+1:] {
		guest := later.args.text("guest")
		if later.name == asked.name && later.ok ||
			len(later.choices) == 0 && guest != "" && slices.ContainsFunc(asked.choices, func(c choice) bool { return c.vmid() == guest }) {
			return nil
		}
	}
	var out []choice
	for _, c := range asked.choices {
		if plainText(c.Label) && plainText(c.Reply) && len(out) < mostChoices && !slices.ContainsFunc(out, func(o choice) bool { return o.Reply == c.Reply }) {
			out = append(out, c)
		}
	}
	return out
}
