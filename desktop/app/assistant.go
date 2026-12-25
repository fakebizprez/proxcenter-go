package app

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/markdown"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// talk is the conversation with the assistant. It lasts as long as the user
// stays signed in, and only on this computer.
type talk struct {
	id      string
	turns   *ui.Signal[[]*turn]
	draft   *ui.Signal[string]
	waiting *ui.Signal[bool]
	looking *ui.Signal[string] // what it looks at now
	problem *ui.Signal[string]
	runs    *ui.Signal[map[string]ran] // by the id of a card
	stop    context.CancelFunc
}

// turn is a question and its answer.
type turn struct {
	question string
	answer   *client.Answer // nil until it is there
	done     []string       // what was carried out of it, for the model to know
}

// ran is what became of an action.
type ran struct {
	going, done, bad bool
	said             string
	task             taskRef
}

func newTalk() *talk {
	return &talk{id: rand.Text(), turns: ui.NewSignalFunc([]*turn(nil), nil), draft: ui.NewSignal(""), waiting: ui.NewSignal(false), looking: ui.NewSignal(""), problem: ui.NewSignal(""),
		runs: ui.NewSignalFunc(map[string]ran{}, nil), stop: func() {}}
}

// said is the conversation as the model gets it. What came of an action goes
// with the answer that proposed it, because some services refuse two messages
// of one side in a row.
func (t *talk) said() (out []client.Spoken) {
	for _, v := range t.turns.Peek() {
		out = append(out, client.Spoken{Role: "user", Text: v.question})
		if v.answer != nil {
			out = append(out, client.Spoken{Role: "assistant", Text: strings.Join(append([]string{v.answer.Text}, v.done...), "\n\n")})
		}
	}
	return out
}

func (t *talk) run(id string, r ran) {
	next := maps.Clone(t.runs.Peek())
	next[id] = r
	t.runs.Set(next)
}

// question sends one. One that gets no answer goes back to the field.
func (a *App) question(by client.Assistant, question string) {
	t := a.talk
	if question = strings.TrimSpace(question); question == "" || t.waiting.Peek() {
		return
	}
	now := &turn{question: question}
	t.turns.Set(append(slices.Clone(t.turns.Peek()), now))
	t.draft.Set("")
	t.problem.Set("")
	t.looking.Set("")
	t.waiting.Set(true)
	ctx, stop := context.WithCancel(a.live)
	t.stop = stop
	c, said, id := a.client, t.said(), t.id
	var answer client.Answer
	a.work(func(context.Context) (err error) {
		answer, err = c.Ask(ctx, by, id, said, func(names []string) { a.post(func() { t.looking.Set(lookups(names)) }) })
		return err
	}, func(err error) {
		stopped := ctx.Err() != nil
		stop()
		t.waiting.Set(false)
		if client.SignedOut(err) {
			a.leave(sessionOver)
			return
		}
		if err != nil {
			if !stopped {
				t.problem.Set(err.Error())
			}
			t.turns.Set(slices.DeleteFunc(slices.Clone(t.turns.Peek()), func(v *turn) bool { return v == now }))
			if t.draft.Peek() == "" {
				t.draft.Set(question)
			}
			return
		}
		next := slices.Clone(t.turns.Peek())
		if i := slices.Index(next, now); i >= 0 {
			next[i] = &turn{question: question, answer: &answer}
		}
		t.turns.Set(next)
	})
}

// lookups names the tools of the assistant as people do.
func lookups(names []string) string {
	var out []string
	for _, n := range names {
		for _, verb := range []string{"list_", "get_", "rank_"} {
			n = strings.TrimPrefix(n, verb)
		}
		if n = strings.ReplaceAll(n, "_", " "); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return strings.Join(out, ", ")
}

// approve carries out a card, and follows its task to the end.
func (a *App) approve(v *turn, card client.Proposal, confirmed bool) {
	t, c, live := a.talk, a.client, a.live
	id := t.id
	name := deedName(card) + " " + aimedAt(card)
	t.run(card.ID, ran{going: true, said: "Running…"})
	finish := func(r ran, line string) {
		t.run(card.ID, r)
		v.done = append(v.done, "Action "+strings.ToLower(name[:1])+name[1:]+": "+line)
	}
	var got client.Started
	a.work(func(context.Context) (err error) { got, err = c.Approve(live, card, id, confirmed); return err }, func(err error) {
		var refused *client.Error
		switch {
		case client.SignedOut(err):
			a.leave(sessionOver)
		case errors.As(err, &refused):
			finish(ran{bad: true, done: refused.Code == "already-executed", said: err.Error()}, "failed ("+err.Error()+")")
		case err != nil: // it may have happened. The server does not do it twice
			t.run(card.ID, ran{bad: true, said: "It is not known whether this happened: " + err.Error()})
		case got.Task == "":
			finish(ran{done: true, said: "Done."}, "done")
		default:
			task := taskRef{got.Cluster, got.Node, got.Task, name}
			t.run(card.ID, ran{going: true, said: "Running…", task: task})
			var d *client.TaskDetail
			a.work(func(context.Context) (err error) { d, err = watchTask(live, c, task); return err }, func(err error) {
				switch {
				case err != nil:
					t.run(card.ID, ran{done: true, bad: true, said: "It started, but how it ended is not known: " + err.Error(), task: task})
				case d.Exit == "OK":
					finish(ran{done: true, said: "Done.", task: task}, "done")
				case strings.HasPrefix(d.Exit, "WARNINGS"):
					finish(ran{done: true, said: "Done, with warnings.", task: task}, "done with warnings")
				default:
					why := cmp.Or(d.Reason, d.Exit, "without a reason")
					finish(ran{done: true, bad: true, said: "It failed: " + why, task: task}, "failed ("+why+")")
				}
			})
		}
	})
}

// watchTask waits for the end of a task.
func watchTask(ctx context.Context, c *client.Client, t taskRef) (*client.TaskDetail, error) {
	ctx, stop := context.WithTimeout(ctx, time.Hour)
	defer stop()
	for missed := 0; ; {
		d, err := c.Task(ctx, t.cluster, t.node, t.id)
		if err == nil && d != nil && d.Status == "stopped" {
			return d, nil
		}
		if err != nil {
			if missed++; missed > 5 || ctx.Err() != nil {
				return nil, err
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// deedName is what an action does.
func deedName(v client.Proposal) string {
	switch v.Kind {
	case "snapshot":
		return "Make the snapshot “" + v.Param("name") + "” of"
	case "start":
		return "Start"
	case "shutdown":
		return "Shut down"
	case "reboot":
		return "Restart"
	case "migrate":
		return "Move to " + v.Param("target") + ":"
	case "backup_add":
		return "Add to the backup job " + v.Param("jobId") + ":"
	case "maintenance":
		if v.Param("mode") == "exit" {
			return "End the maintenance of"
		}
		return "Start the maintenance of"
	}
	return upper(v.Kind)
}

func aimedAt(v client.Proposal) string {
	if v.Target.VMID == 0 {
		return v.Target.Name
	}
	return v.Target.Name + " (" + itoa(v.Target.VMID) + ")"
}

// interrupts says what an action interrupts.
func interrupts(v client.Proposal) string {
	switch {
	case v.Kind == "shutdown":
		return "Its services stay away until it is started again."
	case v.Kind == "reboot":
		return "Its services are away while it starts again."
	case v.Kind == "migrate":
		return "The container stops, moves and starts again there. Its services are away meanwhile."
	case v.Kind == "maintenance" && v.Param("mode") == "exit":
		return "High availability may put guests on it again, and moves back those it moved away."
	case v.Kind == "maintenance":
		return "High availability moves the guests it looks after to other nodes, and puts nothing new here."
	}
	return "It interrupts something."
}

var ideas = []string{"Summarize the state of my clusters", "Which guest uses the most processor?", "Did a backup fail last night?", "Which guests have no backup?", "When will my storage be full?", "What changed yesterday?"}

// assistant is the page to ask a language model about the clusters.
func (a *App) assistant() {
	setting := ui.NewSignal(false)
	ui.DynamicOn(setting.Get, func(on bool) {
		if on {
			a.modelSettings(func() { setting.Set(false) })
			return
		}
		a.conversation(func() { setting.Set(true) })
	})
}

func (a *App) conversation(settings func()) {
	type state struct {
		client.Assistant
		held client.Held
	}
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
		by, err := c.Assistant(ctx)
		if err != nil {
			return nil, err
		}
		h, err := c.Held(ctx)
		return []state{{by, h}}, err
	})
	settled(l, func(v state) {
		t, q, opened := a.talk, questions(), ui.NewSignal(taskRef{})
		a.taskDialog(opened)
		prose := &markdown.Options{PreserveLineBreaks: true, OnLink: func(url string) bool {
			a.copies(url, "The address is copied: "+url) // the model may have made it up
			return true
		}}
		ui.Row().Style(bar).Children(func() {
			ui.Text("Assistant").Style(title)
			about := "It only reads."
			if len(v.Actions) > 0 {
				about = "It reads, and proposes changes. None happens without you."
			}
			ui.Text(cmp.Or(v.Model, "No model")+". "+about).Style(muted, push, single)
			ui.Button("Start over").Disabled(func() bool { return len(t.turns.Get()) == 0 || t.waiting.Get() }).OnClick(func() {
				t.id = rand.Text()
				t.turns.Set(nil)
			})
			if v.held.Has("admin.settings") {
				ui.Button("Settings").OnClick(settings)
			}
		})
		if !v.On {
			why := "The assistant is off. Ask an administrator to set it up."
			if v.held.Has("admin.settings") {
				why = "The assistant is off. Its settings say which language model answers."
			}
			ui.Text(why).Style(muted, s.Padding(8, 12))
			return
		}
		ui.ScrollView().FollowEnd().Style(s.Grow(1), wide).Children(func() {
			ui.Column().Style(s.Padding(12), s.Gap(16), s.MaxWidth(860), wide).Children(func() {
				ui.Show(func() bool { return len(t.turns.Get()) == 0 }, func() {
					ui.Text("Ask about your clusters, guests, storages, backups and alerts.").Style(muted)
					ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
						for _, idea := range ideas {
							ui.Button(idea).OnClick(func() { a.question(v.Assistant, idea) })
						}
					})
				})
				ui.For(t.turns, func(v *turn) *turn { return v }, func(now *turn) {
					ui.Row().Style(wide, s.Justify(s.End)).Children(func() {
						ui.Text(now.question).Style(s.Padding(8, 12), s.Radius(10), s.Background(s.Palette.Surface), s.MaxWidth(600)).Selectable()
					})
					if now.answer != nil {
						a.answered(now, v.Assistant, prose, q, opened)
					}
				})
				ui.Show(t.waiting.Get, func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Spinner().Label("It thinks")
						ui.Text(func() string {
							if at := t.looking.Get(); at != "" {
								return "Looks at " + at
							}
							return "Thinks"
						}).Style(muted, push)
						ui.Button("Stop").OnClick(func() { t.stop() })
					})
				})
				ui.Show(func() bool { return t.problem.Get() != "" }, func() { ui.Text(t.problem).Style(warning) })
			})
		})
		ui.Column().Style(s.Padding(8, 12), s.Gap(4), wide).Children(func() {
			ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
				send := func() { a.question(v.Assistant, t.draft.Peek()) }
				ui.TextInput(t.draft).Placeholder("Ask something").OnSubmit(send).Label("Question").Style(s.Grow(1))
				ui.PrimaryButton("Ask").Disabled(func() bool { return t.waiting.Get() || strings.TrimSpace(t.draft.Get()) == "" }).OnClick(send)
			})
			ui.Text("Answers may be wrong. Check what matters.").Style(muted, s.FontSize(11))
		})
	})
}

// answered shows an answer with all that belongs to it.
func (a *App) answered(now *turn, by client.Assistant, prose *markdown.Options, q *question, opened *ui.Signal[taskRef]) {
	v, t := now.answer, a.talk
	ui.Column().Style(s.Gap(10), wide).Children(func() {
		markdown.View(v.Text, prose)
		for _, f := range v.Figures {
			drawn(f)
		}
		for _, card := range v.Cards {
			a.card(now, card, q, opened, 0, nil)
		}
		for _, p := range v.Plans {
			ui.Text(p.Title).Style(section)
			ids := map[int]string{}
			for _, step := range p.Steps {
				if step.Do != nil {
					ids[step.Step] = step.Do.ID
					before := ids[step.Do.After]
					a.card(now, *step.Do, q, opened, step.Step, func() bool {
						r := t.runs.Get()[before]
						return before == "" || r.done && !r.bad
					})
				} else if step.Manual != nil {
					ui.Text(itoa(step.Step) + ". You do this yourself: " + step.Manual.Text).Style(wide)
				}
			}
		}
		if len(v.Meant) > 0 {
			ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
				for _, m := range v.Meant {
					ui.Button(m.Label).Disabled(t.waiting.Get).OnClick(func() { a.question(by, m.Reply) })
				}
			})
		}
		var good, bad []string
		for _, l := range v.Looked {
			if l.Name == "propose_action" || l.Name == "propose_fix" {
				continue
			}
			if l.OK {
				good = append(good, l.Name)
			} else {
				bad = append(bad, l.Name)
			}
		}
		var from []string
		if len(good) > 0 {
			from = append(from, "It looked at "+lookups(good)+".")
		}
		if len(bad) > 0 {
			from = append(from, "It could not read "+lookups(bad)+".")
		}
		ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
			ui.Text(strings.Join(from, " ")).Style(muted, s.FontSize(11), push)
			ui.Button("Copy").OnClick(func() { a.copies(v.Text, "The answer is copied") })
		})
	})
}

// card shows an action that waits for the user. ready says whether the steps
// before it are done.
func (a *App) card(now *turn, card client.Proposal, q *question, opened *ui.Signal[taskRef], step int, ready func() bool) {
	t := a.talk
	run := func() ran { return t.runs.Get()[card.ID] }
	name := deedName(card) + " " + aimedAt(card)
	ui.Column().Style(s.Padding(12), s.Gap(6), s.Radius(10), s.Background(s.Palette.Surface), wide).Children(func() {
		text := name
		if step > 0 {
			text = itoa(step) + ". " + name
		}
		ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
			ui.Text(text).Style(section, push)
			ui.Show(func() bool { return run().task != taskRef{} }, func() {
				ui.Button("Its task").OnClick(func() { opened.Set(t.runs.Peek()[card.ID].task) })
			})
			label := "Do it"
			if card.Tier == "disruptive" {
				label = "Do it…"
			}
			ui.PrimaryButton(label).Label(label + " " + name).Disabled(func() bool {
				r := run()
				return r.going || r.done || ready != nil && !ready()
			}).OnClick(func() {
				if card.Tier != "disruptive" {
					a.approve(now, card, false)
					return
				}
				q.ask(name+"?", interrupts(card), func() { a.approve(now, card, true) })
			})
		})
		ui.Text("On " + card.Target.Node + " of " + card.Target.Named).Style(muted)
		for _, c := range card.Preflight.Checks {
			if c.Level == "ok" {
				ui.Text("✓ " + c.Text).Style(muted)
			} else {
				ui.Text("! " + c.Text).Style(warning)
			}
		}
		ui.Show(func() bool { return run().said != "" }, func() {
			ui.Dynamic(func() {
				if r := run(); r.bad {
					ui.Text(r.said).Style(warning)
				} else {
					ui.Text(r.said)
				}
			})
		})
	})
}

var figureNames = map[string]string{"host-usage": "Use of the nodes", "storage-usage": "Use of the storages", "vcpus": "Processors of guests", "memory": "Memory of guests", "disk": "Disks of guests", "cpu_usage": "Processor use of guests", "memory_usage": "Memory use of guests"}
var overTime = map[string]string{"cpu": "Processor of ", "memory": "Memory of ", "network": "Network of ", "disk_io": "Disks of ", "storage": "Use of "}
var figureUnits = map[string]string{"%": "%", "gb": " GB", "vcpu": "", "mbps": " Mbit/s", "mbs": " MB/s"}
var lineNames = map[string]string{"cpu": "Processor", "memory": "Memory", "used": "Used", "in": "In", "out": "Out", "read": "Read", "write": "Written"}

// drawn draws the figures the server sent with an answer.
func drawn(f client.Figures) {
	unit, known := figureUnits[strings.ToLower(f.Unit)]
	if !known {
		unit = " " + f.Unit
	}
	if f.Kind == "history" {
		lines := make([]client.Line, len(f.Series))
		for i, name := range f.Series {
			lines[i].Name = cmp.Or(lineNames[name], name)
			for _, r := range f.Rows {
				p := [2]*float64{r.Time, nil}
				if i < len(r.Values) {
					p[1] = &r.Values[i]
				}
				lines[i].Points = append(lines[i].Points, p)
			}
		}
		plot(cmp.Or(overTime[f.Metric], upper(f.Metric)+" of ")+f.Target, lines, 1, unit)
		return
	}
	top := 100.0
	if f.Unit != "%" {
		top = 0
		for _, r := range f.Rows {
			for _, v := range r.Values {
				top = max(top, v)
			}
		}
	}
	name := cmp.Or(figureNames[f.Metric], figureNames[f.Kind], upper(f.Kind))
	ui.Text(name).Style(section)
	ui.Column().Style(s.Gap(4), wide).Children(func() {
		for _, r := range f.Rows {
			for i, v := range r.Values {
				label := r.Label
				if len(r.Values) > 1 && i < len(f.Series) {
					label += ", " + strings.ToLower(cmp.Or(lineNames[f.Series[i]], f.Series[i]))
				}
				ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
					ui.Text(label).Style(s.Width(200), single).Tooltip(r.Detail)
					ui.ProgressBar(v / max(top, 1)).Label(label).Style(s.Grow(1))
					ui.Text(plainNumber(v)+unit).Style(s.Width(90), s.TextAlign(s.End))
				})
			}
		}
	})
}

var makers = []client.Named{{ID: "ollama", Name: "Ollama, on a server of yours"}, {ID: "openai", Name: "OpenAI, or a server that speaks like it"}, {ID: "anthropic", Name: "Anthropic"}}

var proposable = []struct{ kind, name, what string }{
	{"snapshot", "Make a snapshot", "The guest keeps running."},
	{"start", "Start a guest", ""},
	{"migrate", "Move a guest to another node", "Only with shared storage. A container restarts there."},
	{"backup_add", "Add a guest to a backup job", "No backup starts by that."},
	{"shutdown", "Shut down a guest", "Its services stop. The user is asked twice."},
	{"reboot", "Restart a guest", "Its services are away for a moment. The user is asked twice."},
	{"maintenance", "Start or end the maintenance of a node", "High availability moves its guests. The user is asked twice."},
}

// modelSettings is the page about which model answers, and what it may propose.
func (a *App) modelSettings(back func()) {
	type state struct {
		model client.Model
		may   client.Proposals
	}
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
		m, err := c.Model(ctx)
		if err != nil {
			return nil, err
		}
		p, err := c.Proposals(ctx)
		return []state{{m, p}}, err
	})
	settled(l, func(v state) {
		m := v.model
		on, maker := ui.NewSignal(m.On), ui.NewSignal(cmp.Or(m.Provider, "ollama"))
		server, model1 := ui.NewSignal(m.Ollama), ui.NewSignal(m.OllamaModel)
		base, key2, model2, forget2 := ui.NewSignal(m.OpenAI), ui.NewSignal(""), ui.NewSignal(m.OpenAIModel), ui.NewSignal(false)
		key3, model3, forget3 := ui.NewSignal(""), ui.NewSignal(m.Claude), ui.NewSignal(false)
		may, most := ui.NewSignal(v.may.On), ui.NewSignal(itoa(v.may.Most))
		var kinds []string
		for _, p := range proposable {
			if v.may.Kind[p.kind] {
				kinds = append(kinds, p.kind)
			}
		}
		chosen := ui.NewSignalFunc(kinds, slices.Equal[[]string])
		models, said, trying := ui.NewSignalFunc([]string(nil), nil), ui.NewSignal(""), ui.NewSignal(false)
		kept := func(typed string, there, forget bool) string {
			if typed = strings.TrimSpace(typed); typed == "" && there && !forget {
				return client.SameKey
			}
			return typed
		}
		filled := func() client.Model {
			return client.Model{On: on.Peek(), Provider: maker.Peek(), Ollama: strings.TrimSpace(server.Peek()), OllamaModel: strings.TrimSpace(model1.Peek()),
				OpenAI: strings.TrimSpace(base.Peek()), OpenAIKey: kept(key2.Peek(), m.HasOpenAI, forget2.Peek()), OpenAIModel: strings.TrimSpace(model2.Peek()),
				Anthropic: kept(key3.Peek(), m.HasAnthropic, forget3.Peek()), Claude: strings.TrimSpace(model3.Peek())}
		}
		// try asks the service with what the form holds.
		try := func(f func(context.Context, *client.Client, client.Model) (string, error)) {
			c, m := a.client, filled()
			said.Set("Asking…")
			trying.Set(true)
			var text string
			a.work(func(ctx context.Context) (err error) { text, err = f(ctx, c, m); return err }, func(err error) {
				trying.Set(false)
				if client.SignedOut(err) {
					a.leave(sessionOver)
					return
				}
				if err != nil {
					text = "It does not work: " + err.Error()
				}
				said.Set(text)
			})
		}
		sheet("The assistant", back, func() {
			n, ok := whole(most.Peek())
			if !ok || n == nil || *n < 1 || *n > 20 {
				a.notify("Allow 1 to 20 actions in a conversation.")
				return
			}
			next, p := filled(), client.Proposals{On: may.Peek(), Kind: maps.Clone(v.may.Kind), Most: *n}
			if p.Kind == nil {
				p.Kind = map[string]bool{}
			}
			for _, k := range proposable {
				p.Kind[k.kind] = slices.Contains(chosen.Peek(), k.kind)
			}
			a.change("The settings of the assistant are saved", func(ctx context.Context, c *client.Client) error {
				if err := c.SetModel(ctx, next); err != nil {
					return err
				}
				return c.SetProposals(ctx, p)
			}, back)
		}, func() {
			ui.Checkbox(on, "Users can ask the assistant")
			choice("Who answers", maker, func() []client.Named { return makers })()
			ui.DynamicOn(maker.Get, func(which string) {
				models.Set(nil)
				said.Set("")
				secret := func(key *ui.Signal[string], there bool, forget *ui.Signal[bool]) {
					hint := "Nobody can read it here again."
					if there {
						hint = "The server has one. Leave this empty to keep it."
					}
					ui.Field("Key", func() { ui.TextInput(key).Password(true) }).Description(hint)
					if there {
						ui.Checkbox(forget, "Forget the key it has")
					}
				}
				name := model1
				ui.Column().Style(s.Gap(12), wide).Children(func() {
					switch which {
					case "ollama":
						entry("Address of Ollama", server)()
						ui.Text("Everything stays on your own servers.").Style(muted)
					case "openai":
						name = model2
						ui.Field("Address, for another server than OpenAI's", func() { ui.TextInput(base).Placeholder("https://api.openai.com/v1") })
						secret(key2, m.HasOpenAI, forget2)
					case "anthropic":
						name = model3
						secret(key3, m.HasAnthropic, forget3)
					}
					if which != "ollama" {
						ui.Text("Each question sends the names of your nodes and guests, their use, the alerts and what the user wrote to this service.").Style(warning)
					}
					entry("Model", name)()
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Button("Show its models").Disabled(trying.Get).OnClick(func() {
							try(func(ctx context.Context, c *client.Client, m client.Model) (string, error) {
								all, err := c.Models(ctx, m)
								a.post(func() { models.Set(all) })
								if err == nil && len(all) == 0 {
									return "It has no models.", nil
								}
								return "", err
							})
						})
						ui.Button("Try it").Disabled(trying.Get).OnClick(func() {
							try(func(ctx context.Context, c *client.Client, m client.Model) (string, error) {
								text, err := c.TryModel(ctx, m)
								return "It says: " + text, err
							})
						})
					})
					ui.Show(func() bool { return len(models.Get()) > 0 }, func() {
						ui.Dynamic(func() {
							ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
								for _, m := range models.Get() {
									ui.Button(m).OnClick(func() { name.Set(m) })
								}
							})
						})
					})
					ui.Show(func() bool { return said.Get() != "" }, func() { ui.Text(said).Selectable() })
				})
			})
			heading("What it may propose")
			ui.Text("It never changes anything itself. It proposes, and the user approves each action, with the rights they have. The audit log names the conversation.").Style(muted)
			ui.Checkbox(may, "It may propose actions")
			ui.Show(may.Get, func() {
				ui.Column().Style(s.Gap(6), s.Padding(0, 0, 0, 24)).Children(func() {
					for _, p := range proposable {
						ticked(chosen, p.kind, strings.TrimSpace(p.name+". "+p.what))
					}
					ui.Field("Actions in one conversation, at most", func() { ui.TextInput(most) })
				})
			})
		})
	})
}
