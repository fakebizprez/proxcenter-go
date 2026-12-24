package k8sobjects

import (
	"cmp"
	"context"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// mostColumns is how many of the columns of a custom kind are shown.
const mostColumns = 6

// Defined is a custom kind of a cluster.
type Defined struct {
	Name    string   `json:"name"` // "<plural>.<group>"
	Group   string   `json:"group"`
	Version string   `json:"version"` // the stored one, else the first that is served
	Kind    string   `json:"kind"`
	Plural  string   `json:"plural"`
	Scope   string   `json:"scope"` // "namespaced" or "cluster"
	Columns []Column `json:"columns"`
}

// Column is a column a custom kind asks for.
type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Path string `json:"jsonPath"`
}

// Definitions are the custom kinds of a cluster, sorted by group and kind.
type Definitions struct {
	Kinds     []Defined `json:"crds"`
	Truncated bool      `json:"truncated"`
}

type definitions struct{ k8s.Memo[Definitions] }

// Custom returns the custom kinds of a cluster. They are kept for a minute,
// because a definition has its whole schema.
func Custom(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (Definitions, error) {
	return api.Shared(k, func() *definitions { return &definitions{} }).Get(cl, time.Minute, func() (Definitions, error) {
		client, err := cl.Client()
		if err != nil {
			return Definitions{}, err
		}
		l, err := client.List(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", url.Values{"limit": {strconv.Itoa(mostRows)}})
		if err != nil {
			return Definitions{}, err
		}
		out := Definitions{Kinds: []Defined{}, Truncated: l.More}
		for _, o := range l.Items {
			if d, ok := defined(o); ok {
				out.Kinds = append(out.Kinds, d)
			}
		}
		slices.SortStableFunc(out.Kinds, func(a, b Defined) int { return cmp.Or(loose.Compare(a.Group, b.Group), loose.Compare(a.Kind, b.Kind)) })
		return out, nil
	})
}

func defined(o any) (Defined, bool) {
	var version any
	for _, v := range k8s.Items(o, "spec", "versions") {
		if k8s.At(v, "served") == false || version != nil && !k8s.True(v, "storage") {
			continue
		}
		version = v
		if k8s.True(v, "storage") {
			break
		}
	}
	d := Defined{Name: k8s.Name(o), Group: k8s.Text(o, "spec", "group"), Version: k8s.Text(version, "name"), Kind: k8s.String(o, "spec", "names", "kind"), Plural: k8s.Text(o, "spec", "names", "plural"), Scope: "namespaced", Columns: []Column{}}
	if d.Group == "" || d.Plural == "" || d.Version == "" {
		return d, false
	}
	if d.Name == "" {
		d.Name = d.Plural + "." + d.Group
	}
	if k8s.Text(o, "spec", "scope") == "Cluster" {
		d.Scope = "cluster"
	}
	for _, c := range k8s.Items(version, "additionalPrinterColumns") {
		name, path := k8s.String(c, "name"), k8s.String(c, "jsonPath")
		if name != "" && path != "" && name != "Age" && k8s.Int(c, "priority") <= 0 && len(d.Columns) < mostColumns {
			d.Columns = append(d.Columns, Column{name, orElse("string", c, "type"), path})
		}
	}
	return d, true
}

var (
	dnsLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	versionForm = regexp.MustCompile(`^[a-z0-9]{1,63}$`)
)

// custom names a custom kind in a request: "cr:<group>/<version>/<plural>". All
// three go into the path of a call, so each must be what it claims to be. The
// core API has no group and is not read this way.
type custom struct{ group, version, plural string }

func customKind(s string) (c custom, ok bool) {
	s, ok = strings.CutPrefix(s, "cr:")
	parts := strings.Split(s, "/")
	if !ok || len(parts) != 3 {
		return c, false
	}
	labels := strings.Split(parts[0], ".")
	if len(labels) < 2 || slices.ContainsFunc(labels, func(l string) bool { return !dnsLabel.MatchString(l) }) || !versionForm.MatchString(parts[1]) || !dnsLabel.MatchString(parts[2]) {
		return c, false
	}
	return custom{parts[0], parts[1], parts[2]}, true
}

func (c custom) at(namespace, name string) string {
	parts := []string{"/apis", c.group, c.version}
	if namespace != "" {
		parts = append(parts, "namespaces", namespace)
	}
	parts = append(parts, c.plural)
	if name != "" {
		parts = append(parts, name)
	}
	return k8s.Path(parts...)
}

// definition finds a kind among those of the cluster. Nothing else is read.
func (c custom) definition(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (Defined, error) {
	all, err := Custom(ctx, k, cl)
	if err != nil {
		return Defined{}, err
	}
	for _, d := range all.Kinds {
		if d.Group == c.group && d.Plural == c.plural {
			return d, nil
		}
	}
	return Defined{}, notFound
}

var notFound = &k8s.Error{Status: 404, Reason: "NotFound"}

func (d Defined) summary(o any) summary {
	s := summary{}
	for i, c := range d.Columns {
		s["col"+strconv.Itoa(i)] = Evaluate(o, c.Path)
	}
	return s
}

func listCustom(ctx context.Context, k *api.Kit, cl *k8s.Cluster, kind string, c custom, namespace string) (rows, error) {
	d, err := c.definition(ctx, k, cl)
	if err != nil {
		return rows{}, err
	}
	client, err := cl.Client()
	if err != nil {
		return rows{}, err
	}
	if d.Scope == "cluster" {
		namespace = ""
	}
	l, err := client.List(ctx, c.at(namespace, ""), url.Values{"limit": {strconv.Itoa(mostRows)}})
	if err != nil {
		return rows{}, err
	}
	out := rows{Items: []Row{}, Truncated: l.More}
	for _, o := range l.Items {
		out.Items = append(out.Items, rowOf(kind, o, d.summary(o)))
	}
	slices.SortStableFunc(out.Items, byName)
	return out, nil
}

func readCustom(ctx context.Context, k *api.Kit, cl *k8s.Cluster, kind string, c custom, namespace, name string) (*detail, error) {
	d, err := c.definition(ctx, k, cl)
	if err != nil {
		return nil, err
	}
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	o, err := client.Get(ctx, c.at(namespace, name))
	if err != nil {
		return nil, err
	}
	s := d.summary(o)
	about := info("Kind", orElse(d.Kind, o, "kind"), "API version", orElse(c.group+"/"+c.version, o, "apiVersion"))
	for i, column := range d.Columns {
		about.Lines = append(about.Lines, line{column.Name, s["col"+strconv.Itoa(i)]})
	}
	sections := tabled([]section{about}, "conditions", columns(k8s.Items(o, "status", "conditions"), "type", "status", "reason", "message"), "type", "status", "reason", "message")
	out := describe(kind, o, s, sections)
	out.YAML = k8s.YAML(k8s.Sanitize(k8s.RedactCustom(o)), 80)
	return &out, nil
}

var filterForm = regexp.MustCompile(`^\?\(@\.([\w.-]+)\s*==\s*["']([^"']*)["']\)$`)

// Evaluate returns what is at the JSONPath of a column: fields, [n], [*] and
// filters such as [?(@.type=="Ready")]. Several values are put together with a
// comma.
func Evaluate(o any, path string) string {
	path = strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(path), "{"), "}"), "$")
	at := []any{o}
	for len(path) > 0 && len(at) > 0 {
		var step string
		switch path[0] {
		case '.':
			end := strings.IndexAny(path[1:], ".[]") + 1
			if end == 0 {
				end = len(path)
			}
			step, path = path[1:end], path[end:]
			if step == "" {
				continue
			}
			var next []any
			for _, v := range at {
				if m, ok := v.(k8s.Object); ok {
					if inner, has := m[step]; has {
						next = append(next, inner)
					}
				}
			}
			at = next
		case '[':
			end := strings.IndexByte(path, ']')
			if end < 0 {
				path = path[1:]
				continue
			}
			step, path = strings.TrimSpace(path[1:end]), path[end+1:]
			var next []any
			for _, v := range at {
				if l, ok := v.([]any); ok {
					next = append(next, pick(l, step)...)
				}
			}
			at = next
		default:
			path = path[1:]
		}
	}
	var out []string
	for _, v := range at {
		if v != nil {
			out = append(out, shown(v))
		}
	}
	return strings.Join(out, ",")
}

func pick(l []any, step string) []any {
	if step == "*" {
		return l
	}
	if i, err := strconv.Atoi(step); err == nil {
		if i < 0 {
			i += len(l)
		}
		if i < 0 || i >= len(l) {
			return nil
		}
		return l[i : i+1]
	}
	var out []any
	if f := filterForm.FindStringSubmatch(step); f != nil {
		for _, item := range l {
			if m, ok := item.(k8s.Object); ok && m[f[1]] != nil && k8s.String(m, f[1]) == f[2] {
				out = append(out, item)
			}
		}
	}
	return out
}

// shown writes a list of plain values as "a, b", and what is deeper as JSON.
func shown(v any) string {
	switch v := v.(type) {
	case []any:
		if slices.ContainsFunc(v, func(x any) bool { _, o := x.(k8s.Object); _, l := x.([]any); return o || l }) {
			return js(v)
		}
		return strings.Join(k8s.Strings(k8s.Object{"v": v}, "v"), ", ")
	case k8s.Object:
		return js(v)
	}
	return k8s.String(v)
}
