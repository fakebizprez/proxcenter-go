package resources

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// A model only explains the forecast. Every figure shown beside its text comes
// from here, found by the ref the model has to repeat.

type insights struct {
	Provider   string         `json:"provider"`
	Model      string         `json:"model,omitempty"`
	Made       web.Time       `json:"generatedAt"`
	Summary    string         `json:"summary"`
	SummaryKey string         `json:"summaryKey,omitempty"` // of a translated text
	Values     map[string]any `json:"summaryParams,omitempty"`
	Outlook    []risk         `json:"outlook"`
	Confidence string         `json:"dataConfidence"`
	Days       int            `json:"historyDays"`
	Failed     *bool          `json:"aiFailed,omitempty"`
}

type risk struct {
	Ref            string         `json:"ref"`
	Kind           string         `json:"kind"`
	Name           string         `json:"name"`
	Cluster        *string        `json:"cluster"`
	Node           *string        `json:"node"`
	Resource       string         `json:"resource"`
	Risk           string         `json:"risk"`
	Percent        float64        `json:"pct"`
	Days           *int           `json:"days"`
	Explanation    string         `json:"explanation"`
	Action         string         `json:"action"`
	ExplanationKey string         `json:"explanationKey,omitempty"` // of a translated text
	ActionKey      string         `json:"actionKey,omitempty"`
	Values         map[string]any `json:"params,omitempty"`
}

func (r risk) aboutNode() bool { return strings.HasPrefix(r.ExplanationKey, "explainNPlusOne") }

// line is what is known about one resource of a subject.
type line struct {
	percent float64
	slope   *float64 // points a day, nil under a week of history
	limit   float64
	warning
}

// subject is something a risk can be about.
type subject struct {
	ref, kind, name string
	cluster, node   *string
	lines           map[string]line
	of              *Cluster
	growth          *float64 // of a pool
}

type digest struct {
	scope    string
	days     int
	limits   Thresholds
	health   int
	change   *int // of the health in 30 days
	subjects []subject
	stopped  Stopped
}

func round(n float64) float64 { return loose.Round(n, 0) }

func linesOf(now map[string]float64, trends []Trend, warnings []warning, limits Thresholds) map[string]line {
	out := map[string]line{}
	for _, w := range warnings {
		l := line{percent: round1(now[w.resource]), limit: limits.of(w.resource).Critical, warning: w}
		var values []float64
		for _, t := range last(trends, 30) {
			switch {
			case w.resource == "cpu":
				values = append(values, t.CPU)
			case w.resource == "ram":
				values = append(values, t.RAM)
			case t.Storage != nil:
				values = append(values, *t.Storage)
			}
		}
		if len(values) >= 7 {
			slope := round2(slopeOf(values))
			l.slope = &slope
		}
		if l.off != nil {
			off := round1(*l.off)
			l.off = &off
		}
		out[w.resource] = l
	}
	return out
}

func farther(a, b *int) int {
	far := func(d *int) float64 {
		if d == nil {
			return math.Inf(1)
		}
		return float64(*d)
	}
	return cmp.Compare(far(a), far(b))
}

func digestOf(o *Overview, scope string) digest {
	f := o.KPIs.figures()
	warnings := forecast(f, o.Trends, o.Thresholds)
	d := digest{scope: scope, days: len(o.Trends), limits: o.Thresholds, health: health(f, warnings, o.Thresholds), stopped: o.Stopped}
	if scores := last(o.Scores, 30); len(scores) >= 2 {
		change := scores[len(scores)-1].Score - scores[0].Score
		d.change = &change
	}
	d.subjects = append(d.subjects, subject{ref: "estate", kind: "estate", name: scope,
		lines: linesOf(map[string]float64{"cpu": f.cpu, "ram": f.ram, "storage": share(f.storageUsed, f.storageTotal)}, last(o.Trends, windowDays), warnings, o.Thresholds)})
	for i := range o.Clusters {
		c := &o.Clusters[i]
		d.subjects = append(d.subjects, subject{ref: fmt.Sprintf("c%d", i+1), kind: "cluster", name: c.Name, cluster: &c.Name, of: c,
			lines: linesOf(map[string]float64{"cpu": c.CPU.Used, "ram": c.RAM.Percent, "storage": c.Storage.Percent}, c.Trends, forecast(c.figures(), c.Trends, o.Thresholds), o.Thresholds)})
	}
	pools := slices.DeleteFunc(slices.Clone(o.Pools), func(p Pool) bool {
		return p.Percent < o.Thresholds.Storage.Warning && (p.Days == nil || *p.Days > 180)
	})
	slices.SortStableFunc(pools, func(a, b Pool) int { return cmp.Or(farther(a.Days, b.Days), cmp.Compare(b.Percent, a.Percent)) })
	for i, p := range pools[:min(8, len(pools))] {
		s := subject{ref: fmt.Sprintf("p%d", i+1), kind: "pool", name: p.Name, cluster: &p.ConnectionName, node: p.Node}
		s.lines = map[string]line{"storage": {percent: p.Percent, limit: o.Thresholds.Storage.Critical, warning: warning{days: p.Days}}}
		if p.Growth != nil {
			growth := round2(*p.Growth)
			s.growth = &growth
		}
		d.subjects = append(d.subjects, s)
	}
	return d
}

func number(n float64) string { return loose.Text(n) }

func signed(n float64) string {
	if n >= 0 {
		return "+" + number(n)
	}
	return number(n)
}

func crossing(days *int) string {
	switch {
	case days == nil:
		return "not reached within 365 days"
	case *days <= 0:
		return "already crossed"
	}
	return fmt.Sprintf("reached in %d days", *days)
}

func (l line) prompt(resource string) string {
	slope := "n/a"
	if l.slope != nil {
		slope = signed(*l.slope) + " pts/day"
	}
	more := "trend " + l.kind
	if l.off != nil {
		more += ", measured 14-day forecast error ±" + number(*l.off) + " pts"
	}
	return fmt.Sprintf("  %s %s%% (critical at %s%%), 30-day slope %s, critical threshold %s (%s)", strings.ToUpper(resource), number(l.percent), number(l.limit), slope, crossing(l.days), more)
}

func (d digest) prompt(locale string) string {
	var b strings.Builder
	add := func(format string, values ...any) { fmt.Fprintf(&b, format+"\n", values...) }
	add("Scope: %s. History available: %d days of daily averages; forecast window: last %d days.", d.scope, d.days, windowDays)
	pools := false
	for _, s := range d.subjects {
		switch s.kind {
		case "estate":
			change := ""
			if d.change != nil {
				change = ", " + signed(float64(*d.change)) + " over 30 days"
			}
			add("\n[estate] health score %d/100%s", d.health, change)
			for _, r := range resourceNames {
				add("%s", s.lines[r].prompt(r))
			}
		case "cluster":
			c := s.of
			allocated := round(share(c.RAM.Allocated, c.RAM.Total))
			add("\n[%s] cluster %s: %d/%d nodes online, vCPU:pCPU %s:1, RAM allocated %s%% of physical, RAM spread across nodes %s pts std dev",
				s.ref, `"`+s.name+`"`, c.NodesOnline, c.NodesTotal, number(round1(c.CPU.Ratio)), number(allocated), number(c.Imbalance.RAM))
			if w := c.WithoutOne; w.Applicable {
				after, holds := "no capacity left on the remaining nodes", "FAILS"
				if w.RAM != nil && w.CPU != nil {
					after = "remaining nodes at " + number(*w.RAM) + "% RAM, " + number(*w.CPU) + "% CPU"
				}
				if *w.OK {
					holds = "holds"
				}
				add("  N+1: %s if %s is lost (%s)", holds, *w.Largest, after)
			} else {
				add("  N+1: not applicable (single node)")
			}
			// The storage of a whole cluster would hide the pool that fills up.
			add("%s\n%s", s.lines["cpu"].prompt("cpu"), s.lines["ram"].prompt("ram"))
		case "pool":
			if !pools {
				add("\nStorage pools at risk:")
				pools = true
			}
			growth, where := "growth unknown", "shared storage of "
			if s.growth != nil {
				growth = signed(*s.growth) + " pts/day"
			}
			if s.node != nil {
				where = "node " + *s.node + " of "
			}
			l := s.lines["storage"]
			add("[%s] pool %s on %s%s: %s%% used, %s, critical threshold %s%% %s", s.ref, `"`+s.name+`"`, where, *s.cluster, number(l.percent), growth, number(l.limit), crossing(l.days))
		}
	}
	add("\nStopped guests still holding allocation: %d guests, %s vCPU, %s GiB RAM.", d.stopped.Count, number(d.stopped.VCPU), number(round(d.stopped.RAM/gib)))
	add("\n%s", forecastAnswer)
	return b.String() + languageLine(locale)
}

var riskOrder = map[string]int{"high": 0, "medium": 1, "low": 2}

func riskWithin(days int) string {
	switch {
	case days <= 30:
		return "high"
	case days <= 90:
		return "medium"
	}
	return "low"
}

// byUrgency puts a cluster that cannot lose a node first among equals: that is
// a risk of today and no forecast.
func byUrgency(a, b risk) int {
	urgency := func(r risk) *int {
		if r.aboutNode() {
			now := -1
			return &now
		}
		return r.Days
	}
	return cmp.Or(cmp.Compare(riskOrder[a.Risk], riskOrder[b.Risk]), farther(urgency(a), urgency(b)))
}

const mostRisks = 8

func (s subject) risk(resource, level string) risk {
	l := s.lines[resource]
	return risk{Ref: s.ref, Kind: s.kind, Name: s.name, Cluster: s.cluster, Node: s.node, Resource: resource, Risk: level, Percent: l.percent, Days: l.days}
}

// byRules finds the risks without a model.
func (d digest) byRules() []risk {
	out := []risk{}
	actions := map[string]string{"cpu": "actionCpu", "ram": "actionRam", "storage": "actionStorage"}
	or := func(n *float64) float64 {
		if n == nil {
			return 0
		}
		return *n
	}
	for _, s := range d.subjects {
		switch s.kind {
		case "cluster":
			fails := s.of.WithoutOne.Applicable && !*s.of.WithoutOne.OK
			if fails {
				w, r := s.of.WithoutOne, s.risk("ram", "high")
				r.ExplanationKey, r.ActionKey = "explainNPlusOne", "actionNPlusOne"
				if w.RAM == nil {
					r.ExplanationKey = "explainNPlusOneEmpty"
				}
				r.Values = map[string]any{"node": *w.Largest, "ram": or(w.RAM)}
				out = append(out, r)
			}
			for _, name := range resourceNames {
				l := s.lines[name]
				if l.days == nil || fails && name == "ram" {
					continue
				}
				r := s.risk(name, riskWithin(*l.days))
				r.ExplanationKey, r.ActionKey, r.Values = "explainRunway", actions[name], map[string]any{"threshold": l.limit, "slope": or(l.slope)}
				if *l.days <= 0 {
					r.ExplanationKey = "explainCrossed"
				}
				out = append(out, r)
			}
		case "pool":
			l := s.lines["storage"]
			full := l.percent >= l.limit
			if !full && (l.days == nil || *l.days > 90) {
				continue
			}
			r := s.risk("storage", "high")
			r.ExplanationKey, r.ActionKey, r.Values = "explainPoolFull", "actionPool", map[string]any{"threshold": l.limit, "growth": or(s.growth)}
			if !full {
				r.Risk, r.ExplanationKey = riskWithin(*l.days), "explainPoolRunway"
			}
			out = append(out, r)
		}
	}
	slices.SortStableFunc(out, byUrgency)
	return out[:min(mostRisks, len(out))]
}

func (in *insights) basic(d digest) {
	in.Outlook = d.byRules()
	if len(in.Outlook) == 0 {
		in.SummaryKey, in.Values = "summaryClear", map[string]any{"days": d.days}
		return
	}
	high := 0
	for _, r := range in.Outlook {
		if r.Risk == "high" {
			high++
		}
	}
	in.SummaryKey = "summaryWatch"
	if high > 0 {
		in.SummaryKey = "summaryUrgent"
	}
	in.Values = map[string]any{"total": len(in.Outlook), "high": high, "first": in.Outlook[0].Name}
}

// text returns the start of a text the model wrote, or "" for anything else.
func text(v any, most int) string {
	s, _ := v.(string)
	units := utf16.Encode([]rune(schema.Trim(s)))
	return string(utf16.Decode(units[:min(most, len(units))]))
}

func reference(v any, most int) string {
	return strings.TrimSuffix(strings.TrimPrefix(text(v, most), "["), "]")
}

var lostNode = regexp.MustCompile(`(?i)N\s*\+\s*1`)

// check keeps what the model wrote where it is about something in the digest.
// The model may raise a risk but not lower it. It returns false when nothing
// is left.
func (in *insights) check(reply any, d digest) bool {
	from, ok := reply.(Row)
	if !ok {
		return false
	}
	rules := d.byRules()
	entries, _ := from["outlook"].([]any)
	seen := map[string]bool{}
	out := []risk{}
	for _, entry := range entries {
		e, _ := entry.(Row)
		ref, resource, level := reference(e["ref"], 16), loose.Text(e["resource"]), loose.Text(e["risk"])
		at := slices.IndexFunc(d.subjects, func(s subject) bool { return s.ref == ref })
		if _, known := riskOrder[level]; !known || at < 0 || !slices.Contains(resourceNames, resource) {
			continue
		}
		s := d.subjects[at]
		// A pool is only storage, and that of a cluster is seen in its pools.
		if s.kind != "estate" && (s.kind == "pool") != (resource == "storage") || seen[ref+":"+resource] {
			continue
		}
		seen[ref+":"+resource] = true
		explanation, action := text(e["explanation"], 600), text(e["action"], 400)
		if explanation == "" && action == "" {
			continue
		}
		l, least, final := s.lines[resource], "", level
		if l.percent >= d.limits.of(resource).Critical {
			least = "high"
		} else if l.days != nil {
			least = riskWithin(*l.days)
		}
		if least != "" && riskOrder[least] < riskOrder[level] {
			final = least
		}
		if final == "low" || least == "" && final != "high" {
			continue // the summary covers it
		}
		r := s.risk(resource, final)
		r.Explanation, r.Action = explanation, action
		// A model that thought too little of a risk explains it wrongly.
		if i := slices.IndexFunc(rules, func(o risk) bool { return o.Ref == ref && o.Resource == resource && !o.aboutNode() }); final != level && i >= 0 {
			r.Explanation, r.Action, r.ExplanationKey, r.ActionKey, r.Values = "", "", rules[i].ExplanationKey, rules[i].ActionKey, rules[i].Values
		}
		if out = append(out, r); len(out) >= mostRisks {
			break
		}
	}
	summary := text(from["summary"], 1200)
	if summary == "" && len(out) == 0 {
		return false
	}
	// A small model can leave out the worst of all.
	for _, r := range rules {
		if r.Risk != "high" || len(out) >= mostRisks+4 {
			continue
		}
		if !slices.ContainsFunc(out, func(o risk) bool {
			if r.aboutNode() {
				return o.Ref == r.Ref && lostNode.MatchString(o.Explanation+" "+o.Action)
			}
			return o.Ref == r.Ref && o.Resource == r.Resource
		}) {
			out = append(out, r)
		}
	}
	slices.SortStableFunc(out, byUrgency)
	in.Summary, in.Outlook = summary, out
	return true
}

// reading serves what is made of an overview, by a model or by rules.
func (a *area) reading(c *api.Call, kept *copies, write func(ctx context.Context, o *Overview, scope, locale string, m *model) (any, bool)) error {
	v, err := newView(c)
	if err != nil {
		return err
	}
	m, err := chooseModel(c)
	if err != nil {
		return err
	}
	again, key := c.R.URL.Query().Get("refresh") == "1", v.key()
	// What a tag or pool grant shows can change at any time, so a copy counts
	// only for the same guests.
	if value := kept.kept(key, m.name()); value != nil && !again && !v.scope.ByGuest() {
		return c.JSON(http.StatusOK, data{value})
	}
	o, found, err := a.look(c)
	if err != nil {
		return err
	}
	if !found {
		return errUnknown
	}
	if v.scope.ByGuest() {
		key += strings.Join(o.guests, " ")
	}
	value, err := kept.get(c.Context(), key, m.name(), again, func(ctx context.Context) (any, bool) {
		return write(ctx, o, o.scopeName(v, "all clusters"), v.locale, m)
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{value})
}

var errUnknown = api.Refuse(http.StatusNotFound, "connection not found")

func (o *Overview) scopeName(v view, all string) string {
	for _, c := range o.Connections {
		if c.ID == v.filter {
			return c.Name
		}
	}
	return all
}

func (a *area) forecast(c *api.Call) error {
	return a.reading(c, a.forecasts, func(ctx context.Context, o *Overview, scope, locale string, m *model) (any, bool) {
		d := digestOf(o, scope)
		in := insights{Provider: "basic", Made: web.Time{Time: time.Now().UTC()}, Confidence: "low", Days: d.days}
		switch {
		case d.days >= 90:
			in.Confidence = "high"
		case d.days >= 30:
			in.Confidence = "medium"
		}
		if m != nil {
			reply, err := m.ask(ctx, forecastRole, d.prompt(locale))
			if err == nil && in.check(reply, d) {
				in.Provider, in.Model = m.provider, m.model
				return in, false
			}
			c.Log.Warn("the model did not explain the forecast", "error", err)
		}
		failed := m != nil
		in.Failed = &failed
		in.basic(d)
		return in, failed
	})
}
