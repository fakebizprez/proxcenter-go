package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var (
	talkKinds  = map[string]string{"allowed": "a rule allows it", "unprotected": "no rule filters it", "blocked": "blocked", "unknown": "not known"}
	outsiders  = map[string]string{"host": "the node itself", "remote-node": "another node", "kube-apiserver": "the API server", "health": "a check of Cilium", "ingress": "the ingress", "init": "a pod that starts", "unmanaged": "a pod without Cilium", "unmeshed": "not in the mesh"}
	eyes       = map[string]string{"hubble": "Hubble", "istio": "Istio"}
	windows    = []string{"15m", "1h", "24h"}
	unnamables = map[string]string{"identity": "a node or the API server. Cilium lets the node reach its pods anyway", "noSelector": "its pods cannot be named in a rule", "unmeshed": "it has no proxy of Istio, so nobody knows who it is", "names": "it was seen by name only, without an address", "icmp": "only ping, which rules do not filter"}
)

// talk is a line of the list: who talks to whom.
type talkRow struct {
	client.Talk
	from, to client.Talker
}

func talker(t client.Talker) string {
	switch t.Kind {
	case "world":
		return "outside the cluster"
	case "identity":
		return named(outsiders, t.Name)
	}
	return t.Name
}

func placeOf(t client.Talker) string { return cmp.Or(t.Namespace, "–") }

func (r talkRow) ports() string {
	var out []string
	for _, p := range r.Ports {
		text := p.Protocol
		if p.Port != 0 {
			text += " " + itoa(p.Port)
		}
		out = append(out, text)
	}
	return cmp.Or(strings.Join(out, ", "), "–")
}

func (r talkRow) much() string {
	if r.Flows > 0 {
		return plural(r.Flows, "flow")
	}
	if r.Mesh != nil {
		if r.Mesh.Requests > 0 {
			return plural(int(r.Mesh.Requests), "request")
		}
		return plural(int(r.Mesh.Connections), "connection")
	}
	return "–"
}

// traffic shows who talks to whom, and whether a network rule filters it.
func (k *kubeView) traffic() {
	a := k.a
	window, show, system := ui.NewSignal(0), ui.NewSignal(0), ui.NewSignal(false)
	type asked struct {
		namespace string
		window    int
	}
	ui.DynamicOn(func() asked { return asked{k.namespace.Get(), window.Get()} }, func(at asked) {
		l := just(a, 0, func(ctx context.Context, c *client.Client) (client.Traffic, error) {
			return c.Traffic(ctx, k.id, at.namespace, windows[at.window])
		})
		chosen, protecting := ui.NewSignal(""), ui.NewSignal(client.Talker{})
		id := func(r talkRow) string { return r.ID }
		rows := ui.NewMemoFunc(func() (out []talkRow) {
			v := l.now()
			who := map[string]client.Talker{}
			for _, t := range v.Talkers {
				who[t.ID] = t
			}
			for _, t := range v.Talks {
				r := talkRow{t, who[t.Source], who[t.Target]}
				if !system.Get() && (r.from.System || r.to.System) || show.Get() == 1 && r.Dropped == 0 || show.Get() == 2 && r.Kind != "unprotected" {
					continue
				}
				out = append(out, r)
			}
			return out
		}, nil)
		current := ui.NewMemoFunc(func() *talkRow { return pick(rows.Get(), id, chosen.Get()) }, nil)
		ui.Row().Style(bar, s.Wrap(true)).Children(func() {
			ui.Segmented(show, "All", "Blocked", "Unprotected")
			ui.Checkbox(system, "Also the cluster itself")
			ui.Box().Style(push)
			ui.Show(func() bool { return slices.Contains(l.now().Sources, "istio") }, func() { ui.Segmented(window, "15 minutes", "1 hour", "24 hours") })
			ui.Button("Suggest a rule").Disabled(func() bool { r := current.Get(); return r == nil || r.to.Kind != "workload" || r.to.System }).OnClick(func() { protecting.Set(current.Peek().to) })
			ui.Button("Refresh").OnClick(l.again)
		})
		l.failed()
		ui.Dynamic(func() {
			v := l.now()
			if len(l.list.Get()) == 0 {
				return
			}
			var said []string
			for _, from := range v.Sources {
				if from == "hubble" && v.Since > 0 {
					said = append(said, "Hubble saw this from "+flowTime(v.Since)+" to "+flowTime(v.Until)+".")
				} else if from == "istio" {
					said = append(said, "Istio counted the last "+[]string{"15 minutes", "hour", "24 hours"}[at.window]+".")
				}
			}
			if v.Cut {
				said = append(said, "Only the 300 busiest pairs are shown.")
			}
			ui.Text(strings.Join(said, " ")).Style(muted, s.Padding(0, 12, 4))
			for _, f := range v.Failed {
				ui.Text(named(eyes, f)+" could not be read, so its part is missing.").Style(warning, s.Padding(0, 12, 4))
			}
			if !v.Coverage {
				ui.Text("The network rules could not be read, so it is not known which of this they filter.").Style(warning, s.Padding(0, 12, 4))
			}
			if len(rows.Get()) == 0 {
				ui.Text("No such traffic was seen.").Style(muted, s.Padding(8, 12))
			}
		})
		ui.Table(rows, id, []ui.TableColumn{{Title: "From", MinWidth: 130}, {Title: "Namespace", MinWidth: 100}, {Title: "To", MinWidth: 130}, {Title: "Namespace", MinWidth: 100}, {Title: "Ports", MinWidth: 90}, {Title: "How much", Width: 110, Align: s.End}, {Title: "Blocked", Width: 75, Align: s.End}, {Title: "Rules", Width: 130}}, func(r talkRow, col int) {
			t := ui.Text([...]string{talker(r.from), placeOf(r.from), talker(r.to), placeOf(r.to), r.ports(), r.much(), itoa(r.Dropped), named(talkKinds, r.Kind)}[col]).Style(single)
			if r.Dropped > 0 && col == 6 {
				t.Style(warning)
			}
		}).Select(chosen).RowLabel(func(r talkRow) string { return talker(r.from) + " to " + talker(r.to) }).Label("Traffic").Style(s.Grow(1))
		ui.DynamicOn(chosen.Get, func(string) {
			if r := current.Peek(); r != nil {
				talked(*r)
			}
		})
		ui.DialogFor(protecting, func(t client.Talker, panel ui.Element) {
			k.protecting(t, panel, func() { protecting.Set(client.Talker{}) }, l.again)
		})
	})
}

func flowTime(ms int64) string { return clock(time.UnixMilli(ms)) }

// talked shows more about one pair.
func talked(r talkRow) {
	ui.Column().Style(s.Padding(8, 12, 12), s.Gap(4), wide).Children(func() {
		ui.Text(talker(r.from) + " to " + talker(r.to)).Style(section)
		var why []string
		for _, d := range r.Reasons {
			why = append(why, strings.ToLower(strings.ReplaceAll(d.Reason, "_", " "))+" ("+itoa(d.Count)+")")
		}
		fact("Blocked because of", strings.Join(why, ", "))
		fact("Blocked by the rules", strings.Join(r.DeniedBy, ", "))
		fact("Addresses outside", strings.Join(r.Remotes, ", "))
		fact("Services", strings.Join(r.Services, ", "))
		if m := r.Mesh; m != nil {
			if m.Requests > 0 {
				fact("Requests", fmt.Sprintf("%.0f, of which %.0f failed", m.Requests, m.Errors))
			}
			if m.Connections > 0 {
				fact("Connections", strconv.FormatFloat(m.Connections, 'f', 0, 64))
			}
			if m.P95 != nil {
				fact("Slowest twentieth", fmt.Sprintf("from %g ms", *m.P95))
			}
			if all := m.Requests + m.Connections; all > 0 {
				fact("Encrypted by Istio", fmt.Sprintf("%.0f%%", min(100, 100*m.TLS/all)))
			}
		}
	})
}

// protecting suggests a rule for a workload, and writes it when the user wants.
func (k *kubeView) protecting(t client.Talker, panel ui.Element, shut, done func()) {
	a := k.a
	panel.Label("Suggest a rule").Style(s.Width(560), s.MaxWidth(560))
	ui.Text("A rule for “" + t.Name + "” in “" + t.Namespace + "”").Style(title)
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.Suggestion, error) {
		return c.Suggest(ctx, k.id, t.Namespace, t.Name)
	})
	settled(l, func(v client.Suggestion) {
		var ids []string
		for _, f := range v.Allowed {
			ids = append(ids, f.ID)
		}
		in, sure := ui.NewSignalFunc(ids, slices.Equal[[]string]), ui.NewSignal(false)
		if len(v.Allowed) == 0 {
			ui.Text("Nobody got through to it, so the rule would refuse everyone.").Style(warning)
		} else {
			ui.Text("These reached it, and may go on:")
		}
		ui.ScrollView().Style(s.MaxHeight(260), wide).Children(func() {
			for _, f := range v.Allowed {
				name := f.Name
				if f.Name == "world" {
					name = "Addresses outside the cluster"
				} else if f.Namespace != "" && f.Namespace != t.Namespace {
					name += " in " + f.Namespace
				}
				ticked(in, f.ID, name+", "+cmp.Or(strings.ReplaceAll(strings.Join(f.Ports, ", "), "/", " "), "all ports"))
			}
			for _, f := range v.Skipped {
				ui.Text("Cannot be let in: " + named(outsiders, f.Name) + ", " + named(unnamables, f.Reason) + ".").Style(muted)
			}
		})
		ui.Text("Everyone else is refused then, also those who come rarely, such as a backup at night, and were not seen in this time.").Style(warning)
		ui.Checkbox(sure, "I have checked who must reach it")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(shut)
			ui.PrimaryButton("Write the rule").Disabled(func() bool { return !sure.Get() }).OnClick(func() {
				without := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return slices.Contains(in.Peek(), id) })
				k.do("The rule “"+v.Name+"” is written", func(ctx context.Context, c *client.Client) error {
					_, err := c.Protect(ctx, k.id, t.Namespace, t.Name, without)
					return err
				}, func() { shut(); done() })
			})
		})
	})
}
