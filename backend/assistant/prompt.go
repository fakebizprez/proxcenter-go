package assistant

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	mostRunning = 20
	mostStopped = 40
)

//go:embed prompt.json
var promptText []byte

// phrases are the parts of the first message to the model, by language. %0, %1
// and %2 stand for figures and names.
var phrases = func() map[string]map[string]string {
	var out map[string]map[string]string
	if err := json.Unmarshal(promptText, &out); err != nil {
		panic(err)
	}
	return out
}()

func say(phrase string, values ...any) string {
	for i, v := range values {
		phrase = strings.ReplaceAll(phrase, "%"+strconv.Itoa(i), fmt.Sprint(v))
	}
	return phrase
}

// notOnlyReading takes back that the tools only read. A small model that is told
// so does not offer to change anything.
var notOnlyReading = strings.NewReplacer(
	"read-only tools", "tools", "outils en lecture seule", "outils",
	"the snapshot below", "the inventory below", "already in the snapshot", "already in the inventory",
	"de l'instantané ci-dessous", "de l'inventaire ci-dessous", "dans l'instantané", "dans l'inventaire")

type promptOptions struct {
	terse   bool // for the answer that streams
	actions bool // the model may propose changes
}

func pct(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }

func lines[T any](from []T, f func(int, T) string) string {
	out := make([]string, len(from))
	for i, v := range from {
		out[i] = f(i, v)
	}
	return strings.Join(out, "\n")
}

// most returns the ten guests with the highest value.
func most(from []guest, value func(guest) float64) []guest {
	from = slices.Clone(from)
	slices.SortStableFunc(from, func(a, b guest) int { return cmp.Compare(value(b), value(a)) })
	return cut(from, 10)
}

// prompt is what the model reads before the conversation: how to behave, and
// what the caller sees of the infrastructure.
func prompt(s snapshot, alerts []alert, locale string, with promptOptions) string {
	language := "en"
	if locale == "fr" {
		language = "fr"
	}
	p := phrases[language]
	running := keep(s.guests, func(g guest) bool { return g.status == "running" })
	stopped := keep(s.guests, func(g guest) bool { return g.status != "running" })

	var b strings.Builder
	add := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	intro, limits, change := p["toolsIntro"], p["toolsNoWrite"], p["explainChangesOnly"]
	if with.actions {
		intro, limits, change = notOnlyReading.Replace(intro), p["actionsPropose"], p["explainChangesOnlyActions"]
	}
	add("%s\n\n%s\n\n%s\n\n%s\n\n%s\n\n%s\n\n%s\n", p["intro"], intro, p["toolsNeverDefer"], p["toolsAnswerNotDump"], p["toolsSilent"], limits, p["stateHeader"])
	none := map[string]string{"en": "none", "fr": "aucun"}[language]
	add("\n📊 %s:\n- %s\n- %s\n- %s\n", p["summary"], say(p["totalVMs"], len(s.guests), len(running), len(stopped)), say(p["hosts"], len(s.hosts), s.online()),
		say(p["clusters"], len(s.clusters), cmp.Or(names(s.clusters, clusterName, none), none)))
	if len(s.hosts) > 0 {
		add("\n🖥️ %s:\n%s\n", p["hostsHeader"], lines(s.hosts, func(_ int, h host) string {
			if with.terse {
				return fmt.Sprintf("- %s: %s | CPU: %s%% | RAM: %s%%", h.name, h.status, pct(h.cpu), pct(h.mem))
			}
			state := "❌ " + p["offline"]
			if h.status == "online" {
				state = "✅ " + p["online"]
			}
			return fmt.Sprintf("- %s (%s): %s | CPU: %s%% | RAM: %s%% (%s/%s GB)", h.name, h.cluster, state, pct(h.cpu), pct(h.mem), pct(h.memUsed), pct(h.memTotal))
		}))
	}
	if ceph := keep(s.clusters, func(c cluster) bool { return c.ceph != "" }); len(ceph) > 0 {
		add("\n🪣 %s:\n%s\n", p["cephHeader"], lines(ceph, func(_ int, c cluster) string { return "- " + c.name + ": " + c.ceph }))
	}
	id := func(g guest) string { return fmt.Sprintf("%s (%s %s) %s %s", g.name, g.label, g.vmid, p["on"], g.node) }
	if len(running) > 0 {
		add("\n🔥 %s:\n%s\n", p["topCpu"], lines(most(running, func(g guest) float64 { return g.cpu }), func(i int, g guest) string {
			if with.terse {
				return fmt.Sprintf("%d. %s (%s) - %s%%", i+1, g.name, g.vmid, pct(g.cpu))
			}
			return fmt.Sprintf("%d. %s - CPU: %s%% | RAM: %s%%", i+1, id(g), pct(g.cpu), pct(g.mem))
		}))
		add("\n💾 %s:\n%s\n", p["topRam"], lines(most(running, func(g guest) float64 { return g.mem }), func(i int, g guest) string {
			if with.terse {
				return fmt.Sprintf("%d. %s (%s) - %s%%", i+1, g.name, g.vmid, pct(g.mem))
			}
			return fmt.Sprintf("%d. %s - RAM: %s%% (%s/%s GB)", i+1, id(g), pct(g.mem), pct(g.memUsed), pct(g.memTotal))
		}))
		add("\n%s\n", p["topListsCaveat"])
	}
	if len(alerts) > 0 {
		add("\n⚠️ %s:\n%s\n", say(p["alertsActive"], len(alerts)), lines(alerts, func(_ int, a alert) string {
			return fmt.Sprintf("- [%s] %s (%s)", strings.ToUpper(a.severity), a.message, cmp.Or(a.entityName, a.entityType, "null"))
		}))
	} else {
		add("\n✅ %s\n", p["noAlerts"])
	}
	if len(running) > 0 {
		header, more := p["runningHeader"], ""
		if len(running) > mostRunning {
			header, more = p["runningHeaderCut"], "\n"+say(p["andMore"], len(running)-mostRunning)
		}
		add("\n📋 %s:\n%s\n%s\n", say(header, len(running)), lines(cut(running, mostRunning), func(_ int, g guest) string {
			return fmt.Sprintf("- %s - CPU: %s%% | RAM: %s%%", id(g), pct(g.cpu), pct(g.mem))
		}), more)
	}
	if len(stopped) > 0 {
		var order []string
		in := map[string][]guest{}
		for _, g := range cut(stopped, mostStopped) {
			if in[g.cluster] == nil {
				order = append(order, g.cluster)
			}
			in[g.cluster] = append(in[g.cluster], g)
		}
		more := ""
		if len(stopped) > mostStopped {
			more = "\n" + say(p["stoppedTruncated"], len(stopped)-mostStopped)
		}
		add("\n⏹️ %s:\n%s\n%s\n", say(p["stoppedHeader"], len(stopped)), lines(order, func(_ int, name string) string {
			return "\n" + say(p["stoppedCluster"], name, len(in[name])) + ":\n" + lines(in[name], func(_ int, g guest) string { return "  - " + id(g) })
		}), more)
	}
	add("\n%s\n- %s\n- %s\n- %s\n- %s\n- %s\n\n%s\n", p["instructions"], say(p["respondLang"], languages[locale]), p["useDataOrTools"], p["citeNames"], change, p["tailNoDump"], answerIn(locale))
	return b.String()
}
