package portal

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
)

// config is the configuration of a machine. It has what the machine uses after
// its next start, and under "pending" the part of it that it does not use yet.
type config map[string]any

func (c config) text(key string) string { return loose.Text(c[key]) }

// number returns a value that has to be there for a figure.
func (c config) number(key string) (float64, bool) { return loose.Numeric(c[key]) }

// waits reports whether a value holds only after the next start.
func (c config) waits(keys ...string) bool {
	pending, _ := c["pending"].(map[string]any)
	return slices.ContainsFunc(keys, func(key string) bool { _, there := pending[key]; return there })
}

// identity tells the machine from another one that got its number. One without any
// is the same only as long as nothing about it changes.
func (c config) identity() string { return cmp.Or(marked.Identity(c), "digest "+c.text("digest")) }

// options reads a line such as "disks:vm-100-disk-0,size=20G". What stands first
// without a name is under "".
func (c config) options(key string) map[string]string {
	out := map[string]string{}
	for i, part := range strings.Split(c.text(key), ",") {
		name, value, named := strings.Cut(strings.TrimSpace(part), "=")
		if !named && i == 0 {
			name, value = "", name
		}
		out[name] = value
	}
	return out
}

var ends = regexp.MustCompile(`[0-9]+$`)

// keys returns the settings that fit, web2 before web10.
func (c config) keys(form *regexp.Regexp) (out []string) {
	for key := range c {
		if form.MatchString(key) {
			out = append(out, key)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		n, _ := strconv.Atoi(ends.FindString(a))
		m, _ := strconv.Atoi(ends.FindString(b))
		return cmp.Or(cmp.Compare(ends.ReplaceAllString(a, ""), ends.ReplaceAllString(b, "")), cmp.Compare(n, m))
	})
	return out
}

// free returns the first name of a kind that is not in use, such as net1.
func (c config) free(kind string, most int) string {
	for n := range most {
		if key := kind + strconv.Itoa(n); c[key] == nil {
			return key
		}
	}
	return ""
}
