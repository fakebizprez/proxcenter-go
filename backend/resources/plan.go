package resources

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type plan struct {
	Provider   string         `json:"provider"`
	Model      string         `json:"model,omitempty"`
	Made       web.Time       `json:"generatedAt"`
	Summary    string         `json:"summary"`
	SummaryKey string         `json:"summaryKey,omitempty"` // of a translated text
	Values     map[string]any `json:"summaryParams,omitempty"`
	Items      []lever        `json:"items"`
	Failed     *bool          `json:"aiFailed,omitempty"`
}

// lever is something that would free resources or spread them better.
type lever struct {
	Ref     string  `json:"ref"`
	Kind    string  `json:"kind"`
	Cluster *string `json:"cluster"`
	Gain    struct {
		VCPU float64 `json:"vcpu"`
		RAM  float64 `json:"ramBytes"`
	} `json:"gain"`
	Facts          map[string]any `json:"facts"`
	Details        []any          `json:"details"` // of planGuest or planNode
	RulePriority   string         `json:"rulePriority"`
	Priority       string         `json:"priority"`
	Explanation    string         `json:"explanation"`
	Action         string         `json:"action"`
	ExplanationKey string         `json:"explanationKey,omitempty"` // of a translated text
	ActionKey      string         `json:"actionKey,omitempty"`
}

type planGuest struct {
	Type    string  `json:"type"`
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Node    string  `json:"node"`
	Cluster string  `json:"cluster"`
	Status  string  `json:"status"`
	VCPU    float64 `json:"vcpu"`
	RAM     float64 `json:"ramBytes"`
	*resize
}

// resize is what a guest that is too large uses, and what would do.
type resize struct {
	CPU     float64 `json:"cpuPct"`
	Memory  float64 `json:"ramPct"`
	ToVCPU  float64 `json:"targetVcpu"`
	ToBytes float64 `json:"targetRamBytes"`
}

type planNode struct {
	Type    string  `json:"type"`
	Key     string  `json:"key"`
	Name    string  `json:"name"`
	Cluster string  `json:"cluster"`
	Online  bool    `json:"online"`
	CPU     float64 `json:"cpuPct"`
	RAM     float64 `json:"ramPct"`
	Ratio   float64 `json:"vcpuRatio"`
}

func detailsOf(nodes []Node) (out []any) {
	for _, n := range nodes {
		out = append(out, planNode{"node", n.Key, n.Name, n.ConnectionName, n.Online, n.CPU, n.RAM, n.ratio()})
	}
	return out
}

const mostVCPU = 4 // per core

func leversOf(o *Overview) []lever {
	var out []lever
	priority := func(high bool, otherwise string) string {
		if high {
			return "high"
		}
		return otherwise
	}
	if top := o.Provisioning.Top; len(top) > 0 {
		l := lever{Kind: "rightsize", Facts: map[string]any{"count": len(top), "cpuEfficiency": o.Provisioning.CPU.Efficiency, "ramEfficiency": o.Provisioning.RAM.Efficiency}}
		ram := 0.0
		for _, g := range top {
			l.Gain.VCPU += g.Savings.CPU
			ram += g.Savings.RAMGB
			bytes := round(g.RAMGB * gib)
			l.Details = append(l.Details, planGuest{"guest", g.ID, g.Name, g.Node, g.ConnectionName, "running", g.Cores, bytes,
				&resize{g.CPU, g.RAM, min(g.Cores, g.EnoughCores), min(bytes, g.EnoughRAMGB*gib)}})
		}
		l.Gain.RAM = round(ram * gib)
		l.RulePriority = priority(l.Gain.VCPU >= 16 || l.Gain.RAM >= 64*gib, "medium")
		out = append(out, l)
	}
	if s := o.Stopped; s.Count > 0 {
		l := lever{Kind: "dormant", Facts: map[string]any{"count": s.Count}, Details: []any{}, RulePriority: "low"}
		l.Gain.VCPU, l.Gain.RAM = s.VCPU, s.RAM
		for _, g := range o.LargestStopped {
			l.Details = append(l.Details, planGuest{"guest", g.ID, g.Name, g.Node, g.ConnectionName, "stopped", g.VCPU, g.RAM, nil})
		}
		if s.RAM >= 64*gib {
			l.RulePriority = "medium"
		}
		out = append(out, l)
	}
	for i := range o.Clusters {
		c := &o.Clusters[i]
		nodes := slices.DeleteFunc(slices.Clone(o.Nodes), func(n Node) bool { return n.Connection != c.ID || !n.Online })
		if c.Imbalance.RAM >= 15 && len(nodes) >= 2 {
			slices.SortStableFunc(nodes, func(a, b Node) int { return cmp.Compare(b.RAM, a.RAM) })
			most, least := nodes[0], nodes[len(nodes)-1]
			out = append(out, lever{Kind: "rebalance", Cluster: &c.Name, Details: detailsOf(nodes), RulePriority: priority(most.RAM >= o.Thresholds.RAM.Warning, "medium"),
				Facts: map[string]any{"points": c.Imbalance.RAM, "top": most.Name, "topPct": round(most.RAM), "bottom": least.Name, "bottomPct": round(least.RAM)}})
			nodes = slices.DeleteFunc(slices.Clone(o.Nodes), func(n Node) bool { return n.Connection != c.ID || !n.Online })
		}
		nodes = slices.DeleteFunc(nodes, func(n Node) bool { return n.ratio() <= mostVCPU })
		if len(nodes) > 0 {
			slices.SortStableFunc(nodes, func(a, b Node) int { return cmp.Compare(b.ratio(), a.ratio()) })
			busy := slices.ContainsFunc(nodes, func(n Node) bool { return n.CPU >= o.Thresholds.CPU.Warning })
			out = append(out, lever{Kind: "overcommit", Cluster: &c.Name, Details: detailsOf(nodes), RulePriority: priority(busy, "low"),
				Facts: map[string]any{"count": len(nodes), "max": mostVCPU, "worst": nodes[0].Name, "worstRatio": nodes[0].ratio()}})
		}
	}
	slices.SortStableFunc(out, func(a, b lever) int { return cmp.Compare(riskOrder[a.RulePriority], riskOrder[b.RulePriority]) })
	for i := range out {
		out[i].Ref = fmt.Sprintf("l%d", i+1)
	}
	return out
}

func (l lever) prompt(b *strings.Builder) {
	add := func(format string, values ...any) { fmt.Fprintf(b, format+"\n", values...) }
	f := func(name string) string {
		if n, ok := l.Facts[name].(int); ok {
			return fmt.Sprint(n)
		}
		return loose.Text(l.Facts[name])
	}
	gigabytes := func(bytes float64) string { return number(round(bytes / gib)) }
	switch l.Kind {
	case "rightsize":
		add("[%s] Rightsize running VMs that use far less than allocated (fleet CPU efficiency %s%%, RAM efficiency %s%%). Would free %s vCPU and %s GiB RAM.", l.Ref, f("cpuEfficiency"), f("ramEfficiency"), number(l.Gain.VCPU), gigabytes(l.Gain.RAM))
	case "dormant":
		add("[%s] %s stopped guests still hold %s vCPU and %s GiB RAM of allocation. Largest:", l.Ref, f("count"), number(l.Gain.VCPU), gigabytes(l.Gain.RAM))
	case "rebalance":
		add("[%s] Cluster %s: RAM unevenly spread, %s points standard deviation; busiest %s at %s%%, least busy %s at %s%%.", l.Ref, `"`+*l.Cluster+`"`, f("points"), f("top"), f("topPct"), f("bottom"), f("bottomPct"))
	case "overcommit":
		add("[%s] Cluster %s: %s nodes allocate more than %s vCPU per core.", l.Ref, `"`+*l.Cluster+`"`, f("count"), f("max"))
	}
	for _, detail := range l.Details {
		switch d := detail.(type) {
		case planGuest:
			if d.resize != nil {
				add("  - VM %s on %s: %s vCPU at %s%% CPU -> %s vCPU; %s GiB at %s%% RAM -> %s GiB", `"`+d.Name+`"`, d.Node, number(d.VCPU), number(d.CPU), number(d.ToVCPU), gigabytes(d.RAM), number(d.Memory), gigabytes(d.ToBytes))
			} else {
				add("  - %s on %s (%s): %s vCPU, %s GiB RAM", `"`+d.Name+`"`, d.Node, d.Cluster, number(d.VCPU), gigabytes(d.RAM))
			}
		case planNode:
			if l.Kind == "rebalance" {
				add("  - node %s: RAM %s%%, CPU %s%%", d.Name, number(d.RAM), number(d.CPU))
			} else {
				add("  - node %s: %s:1 vCPU per core, CPU at %s%%", d.Name, number(d.Ratio), number(d.CPU))
			}
		}
	}
}

func planPrompt(scope string, levers []lever, locale string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Scope: %s.\n\nOptimisation levers:\n", scope)
	for _, l := range levers {
		l.prompt(&b)
	}
	return b.String() + "\n" + planAnswer + "\n" + languageLine(locale)
}

// byRule words a lever without a model.
func (l lever) byRule() lever {
	l.Priority, l.ExplanationKey, l.ActionKey = l.RulePriority, "explain."+l.Kind, "action."+l.Kind
	return l
}

// check keeps what the model wrote about a lever. A lever it left out stays,
// after the others. It returns false when nothing is left.
func (p *plan) check(reply any, levers []lever) bool {
	from, ok := reply.(Row)
	if !ok {
		return false
	}
	entries, _ := from["plan"].([]any)
	items := []lever{}
	has := func(ref string) bool { return slices.ContainsFunc(items, func(l lever) bool { return l.Ref == ref }) }
	for _, entry := range entries {
		e, _ := entry.(Row)
		ref, explanation, action := reference(e["ref"], 8), text(e["explanation"], 600), text(e["action"], 400)
		i := slices.IndexFunc(levers, func(l lever) bool { return l.Ref == ref })
		if i < 0 || has(ref) || explanation == "" && action == "" {
			continue
		}
		l := levers[i]
		l.Priority, l.Explanation, l.Action = l.RulePriority, explanation, action
		if level := loose.Text(e["priority"]); level == "high" || level == "medium" || level == "low" {
			l.Priority = level
		}
		if l.Kind == "rebalance" {
			// Small models were seen to send guests to the busiest node.
			l.Action, l.ActionKey = "", "action.rebalance"
		}
		items = append(items, l)
	}
	summary := text(from["summary"], 1000)
	if summary == "" && len(items) == 0 {
		return false
	}
	for _, l := range levers {
		if !has(l.Ref) {
			items = append(items, l.byRule())
		}
	}
	p.Summary, p.Items = summary, items
	return true
}

func (a *area) plan(c *api.Call) error {
	return a.reading(c, a.plans, func(ctx context.Context, o *Overview, scope, locale string, m *model) (any, bool) {
		p := plan{Provider: "basic", Made: web.Time{Time: time.Now().UTC()}, Items: []lever{}, SummaryKey: "summaryNone"}
		var levers []lever
		if o.figured != nil {
			levers = leversOf(o)
		}
		failed := m != nil && len(levers) > 0
		if failed {
			reply, err := m.ask(ctx, planRole, planPrompt(scope, levers, locale))
			if err == nil && p.check(reply, levers) {
				p.Provider, p.Model, p.SummaryKey = m.provider, m.model, ""
				return p, false
			}
			c.Log.Warn("the model did not explain the plan", "error", err)
		}
		p.Failed = &failed
		if len(levers) > 0 {
			vcpu, ram := 0.0, 0.0
			for _, l := range levers {
				vcpu, ram = vcpu+l.Gain.VCPU, ram+l.Gain.RAM
				p.Items = append(p.Items, l.byRule())
			}
			p.SummaryKey, p.Values = "summary", map[string]any{"count": len(levers), "vcpu": vcpu, "ram": round(ram / gib)}
		}
		return p, failed
	})
}
