package k8shelm

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// The values of a release, its notes and its manifest can all hold passwords.
// Whoever may look at the cluster sees them with a mask in their place. The same
// secret has the same mask, so that one sees whether it changed.

// config returns the values people gave a release.
func config(o any) k8s.Object {
	if c := k8s.Map(o, "config"); c != nil {
		return c
	}
	return k8s.Object{}
}

// coalesce puts the values people gave over the defaults of a chart, as Helm does:
// maps are merged, and a null takes a default away.
func coalesce(defaults, given k8s.Object) k8s.Object {
	out := k8s.Object{}
	for key, value := range defaults {
		if _, ok := given[key]; !ok && value != nil {
			out[key] = value
		}
	}
	for key, value := range given {
		under, isMap := defaults[key].(k8s.Object)
		over, both := value.(k8s.Object)
		switch {
		case value == nil:
		case isMap && both:
			out[key] = coalesce(under, over)
		default:
			out[key] = value
		}
	}
	return out
}

// inOrder gives merged values the order Node shows them in: first the keys of the
// defaults, and then those people added.
func inOrder(merged any, defaults any) any {
	o, ok := merged.(k8s.Object)
	if !ok {
		return merged
	}
	first := k8s.Map(defaults)
	var out k8s.Pairs
	for _, own := range []bool{false, true} {
		for _, key := range slices.Sorted(maps.Keys(o)) {
			if _, known := first[key]; known != own {
				out = append(out, k8s.Pair{Key: key, Value: inOrder(o[key], first[key])})
			}
		}
	}
	return out
}

// secretsOf returns the secrets in the values of a release.
func secretsOf(o any) map[string]bool {
	found := map[string]bool{}
	k8s.RedactValues(coalesce(k8s.Map(o, "chart", "values"), config(o)), found)
	k8s.RedactValues(config(o), found)
	return found
}

// What follows a word for a secret in the notes of a release.
var noteSecret = regexp.MustCompile(`(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|(?:[a-z]+[ -])?key|credentials?)\b(\s*[:=]\s*)(?:"([^\s"']{4,})"|'([^\s"']{4,})'|([^\s"']{4,}))`)

func redactNotes(notes string, secrets map[string]bool) string {
	notes = k8s.MaskAll(notes, secrets)
	var b strings.Builder
	last := 0
	for _, m := range noteSecret.FindAllStringSubmatchIndex(notes, -1) {
		for at := 6; at < len(m); at += 2 { // the value stands in one of three groups
			if m[at] >= 0 && !strings.HasPrefix(notes[m[at]:], "[redacted:") {
				b.WriteString(notes[last:m[at]] + k8s.Mask(notes[m[at]:m[at+1]]))
				last = m[at+1]
			}
		}
	}
	return b.String() + notes[last:]
}

// redactManifest masks what a manifest holds in Secrets, ConfigMaps and the
// environment of containers, what custom objects hold under the key of a secret,
// and the given secrets everywhere. What cannot be read cannot be masked, so then
// ok is false and nothing of it may be shown.
func redactManifest(manifest string, secrets map[string]bool) (text string, ok bool) {
	d := yaml.NewDecoder(strings.NewReader(manifest))
	var parts []string
	for {
		var doc yaml.Node
		err := d.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || !plainMaps(&doc, map[*yaml.Node]bool{}) {
			return "", false
		}
		if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
			continue // a template that made nothing
		}
		maskDocument(&doc)
		var b strings.Builder
		e := yaml.NewEncoder(&b)
		e.SetIndent(2)
		if e.Encode(&doc) != nil || e.Close() != nil {
			return "", false
		}
		parts = append(parts, "---\n"+strings.TrimSpace(strings.TrimPrefix(b.String(), "---\n")))
	}
	return k8s.MaskAll(strings.Join(parts, "\n"), secrets), true
}

// plainMaps reports whether no map has a key twice, which readers of YAML
// understand differently, and nothing repeats without end.
func plainMaps(n *yaml.Node, above map[*yaml.Node]bool) bool {
	if above[n] {
		return false
	}
	above[n] = true
	defer delete(above, n)
	if n.Kind == yaml.AliasNode {
		return plainMaps(n.Alias, above)
	}
	keys := map[string]bool{}
	for i, inner := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			if keys[inner.Value] {
				return false
			}
			keys[inner.Value] = true
		}
		if !plainMaps(inner, above) {
			return false
		}
	}
	return true
}

// follow goes after an alias.
func follow(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// child returns what a map has under a key, also through a merge (<<).
func child(n *yaml.Node, key string) *yaml.Node {
	if n = follow(n); n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	var merged *yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		switch n.Content[i].Value {
		case key:
			return follow(n.Content[i+1])
		case "<<":
			merged = n.Content[i+1]
		}
	}
	if merged == nil {
		return nil
	}
	if from := follow(merged); from.Kind == yaml.SequenceNode {
		for _, one := range from.Content {
			if found := child(one, key); found != nil {
				return found
			}
		}
		return nil
	}
	return child(merged, key)
}

func maskDocument(doc *yaml.Node) {
	walk(doc, func(n *yaml.Node) {
		switch kind := child(n, "kind"); {
		case kind == nil:
		case kind.Value == "Secret":
			maskAll(child(n, "data"))
			maskAll(child(n, "stringData"))
		case kind.Value == "ConfigMap":
			maskAll(child(n, "data"))
			maskAll(child(n, "binaryData"))
		case isCustom(child(n, "apiVersion")):
			maskCustom(n)
		}
		if env := child(n, "env"); env != nil && env.Kind == yaml.SequenceNode {
			for _, one := range env.Content {
				maskOne(child(one, "value"))
			}
		}
	}, map[*yaml.Node]bool{})
}

// walk calls do for every map of a document once.
func walk(n *yaml.Node, do func(*yaml.Node), seen map[*yaml.Node]bool) {
	if n = follow(n); seen[n] {
		return
	}
	seen[n] = true
	if n.Kind == yaml.MappingNode {
		do(n)
	}
	for _, inner := range n.Content {
		walk(inner, do, seen)
	}
}

// maskAll masks every value of a map, however deep it is.
func maskAll(n *yaml.Node) {
	switch n = follow(n); {
	case n == nil:
	case n.Kind == yaml.ScalarNode:
		maskOne(n)
	case n.Kind == yaml.MappingNode:
		for i := 1; i < len(n.Content); i += 2 {
			maskAll(n.Content[i])
		}
	default:
		for _, inner := range n.Content {
			maskAll(inner)
		}
	}
}

func maskOne(n *yaml.Node) {
	if n != nil && n.Kind == yaml.ScalarNode && n.Tag != "!!null" && n.Value != "" {
		put(n, k8s.Mask(n.Value))
	}
}

func put(n *yaml.Node, text string) {
	n.Value, n.Tag = text, "!!str"
	if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
		n.Style = yaml.DoubleQuotedStyle
	}
}

// isCustom reports whether an object is of a kind Kubernetes does not have itself.
func isCustom(version *yaml.Node) bool {
	if version == nil {
		return false
	}
	group, _, ok := strings.Cut(version.Value, "/")
	return ok && strings.Contains(group, ".") && !strings.HasSuffix(group, ".k8s.io")
}

// maskCustom masks a custom object as the view of that object does.
func maskCustom(n *yaml.Node) {
	o, _ := valueOf(n).(k8s.Object)
	masked := k8s.RedactCustom(o)
	for _, part := range []string{"spec", "status", "data"} {
		if n := child(n, part); n != nil {
			copyMasks(n, o[part], masked[part])
		}
	}
}

func valueOf(n *yaml.Node) any {
	switch n = follow(n); n.Kind {
	case yaml.MappingNode:
		out := k8s.Object{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			out[n.Content[i].Value] = valueOf(n.Content[i+1])
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, len(n.Content))
		for i, inner := range n.Content {
			out[i] = valueOf(inner)
		}
		return out
	}
	if n.Tag == "!!int" || n.Tag == "!!float" {
		return json.Number(n.Value)
	}
	if n.Tag != "!!str" {
		return nil
	}
	return n.Value
}

// copyMasks puts the masks of a value into the document it was read from.
func copyMasks(n *yaml.Node, before, after any) {
	n = follow(n)
	switch after := after.(type) {
	case k8s.Object:
		was, _ := before.(k8s.Object)
		for i := 0; i+1 < len(n.Content); i += 2 {
			copyMasks(n.Content[i+1], was[n.Content[i].Value], after[n.Content[i].Value])
		}
	case []any:
		was, _ := before.([]any)
		for i, inner := range n.Content {
			copyMasks(inner, was[i], after[i])
		}
	case string:
		if before != after {
			put(n, after)
		}
	}
}
