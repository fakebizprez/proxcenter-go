package ceph

import (
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// crush reads the map that says where Ceph places data.
func crush(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	status, err := r.get("/cluster/status")
	if err != nil {
		return err
	}
	nodes := r.orderIn(status)
	if len(nodes) == 0 {
		return api.Refuse(http.StatusNotFound, "No online node found")
	}
	_, raw, _, err := firstAble(nodes, func(node string) (any, error) { return r.get(at(node, "/ceph/crush")) })
	if err != nil {
		return err
	}
	return r.data(parseCrush(text(raw)))
}

type bucket struct {
	ID          any    `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Children    []any  `json:"children"`
	DeviceClass string `json:"deviceClass,omitempty"`
	items       []string
}

type crushStep struct {
	Op          string `json:"op"`
	Num         any    `json:"num,omitempty"`
	Type        string `json:"type,omitempty"`
	Item        string `json:"item,omitempty"`
	DeviceClass string `json:"deviceClass,omitempty"`
}

type crushRule struct {
	ID    any         `json:"id"`
	Name  string      `json:"name"`
	Type  string      `json:"type"`
	Steps []crushStep `json:"steps"`
}

type crushMap struct {
	Buckets []*bucket    `json:"buckets"`
	Rules   []*crushRule `json:"rules"`
	Types   []string     `json:"types"`
}

// parseCrush reads the text form of a CRUSH map. What it does not know is left
// out.
func parseCrush(source string) crushMap {
	out := crushMap{Buckets: []*bucket{}, Rules: []*crushRule{}, Types: []string{}}
	var (
		groups []*bucket // everything but the OSDs
		group  *bucket
		rule   *crushRule
	)
	for line := range strings.SplitSeq(source, "\n") {
		line, _, _ = strings.Cut(line, "#")
		t := strings.Fields(line)
		if len(t) == 0 {
			continue
		}
		closed := len(t) == 1 && t[0] == "}"
		switch {
		case group != nil && closed:
			groups, group = append(groups, group), nil
		case group != nil && t[0] == "id" && len(t) == 2:
			group.ID = numeral(t[1])
		case group != nil && t[0] == "item" && len(t) > 1:
			group.items = append(group.items, t[1])
		case group != nil:
		case rule != nil && closed:
			out.Rules, rule = append(out.Rules, rule), nil
		case rule != nil:
			rule.read(t)
		case t[0] == "type" && len(t) == 3:
			out.Types = append(out.Types, t[2])
		case t[0] == "device" && len(t) >= 3:
			out.Buckets = append(out.Buckets, &bucket{ID: numeral(t[1]), Name: t[2], Type: "osd", Children: []any{}, DeviceClass: after(t, "class")})
		case t[0] == "rule" && len(t) > 1 && t[len(t)-1] == "{":
			rule = &crushRule{ID: 0, Name: t[1], Type: "replicated", Steps: []crushStep{}}
		case len(t) == 3 && t[2] == "{" && slices.Contains(out.Types, t[0]):
			group = &bucket{ID: 0, Name: t[1], Type: t[0], Children: []any{}}
		}
	}
	out.Buckets = append(out.Buckets, groups...)
	ids := map[string]any{}
	for _, b := range out.Buckets {
		ids[b.Name] = b.ID
	}
	for _, g := range groups {
		for _, item := range g.items {
			if id, ok := ids[item]; ok {
				g.Children = append(g.Children, id)
			}
		}
	}
	return out
}

func (rule *crushRule) read(t []string) {
	if len(t) < 2 {
		return
	}
	switch t[0] {
	case "id":
		rule.ID = numeral(t[1])
	case "type":
		rule.Type = "replicated"
		if t[1] == "erasure" {
			rule.Type = "erasure"
		}
	case "step":
		rule.Steps = append(rule.Steps, stepOf(t[1], t[2:]))
	}
}

func stepOf(verb string, rest []string) crushStep {
	first := func(i int) string {
		if i < len(rest) {
			return rest[i]
		}
		return ""
	}
	switch verb {
	case "take":
		return crushStep{Op: "take", Item: first(0), DeviceClass: after(rest, "class")}
	case "choose", "chooseleaf":
		return crushStep{Op: verb + "_" + first(0), Num: numeral(first(1)), Type: after(rest, "type")}
	case "emit":
		return crushStep{Op: "emit"}
	}
	step := crushStep{Op: verb}
	if n, ok := loose.Numeric(first(0)); ok && first(0) != "" {
		step.Num = n
	}
	return step
}

// after returns the word that follows another one.
func after(words []string, word string) string {
	if i := slices.Index(words, word); i >= 0 && i+1 < len(words) {
		return words[i+1]
	}
	return ""
}

// numeral reads a number, or gives null, as JSON shows JavaScript's NaN.
func numeral(word string) any {
	if n, ok := loose.Numeric(word); ok {
		return n
	}
	return nil
}
