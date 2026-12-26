package app

import (
	"context"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// agents is the page that says what AI agents may do with a token. docs/mcp.md has
// the design.
func (a *App) agents(token client.Token, back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Agents, error) {
		v, err := c.Agents(ctx, token.ID)
		return []client.Agents{v}, err
	})
	q, address := questions(), a.client.AgentAddress()
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text("AI agents with “"+token.Name+"”").Style(title, push, single)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Column().Style(s.Gap(6), s.Padding(4, 12)).Children(func() {
		ui.Text("An agent, such as a coding assistant, can use this server with the token. Enter this address in it, and the header “Authorization: Bearer” with the token.").Style(muted)
		ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
			ui.Text(address).Style(mono).Selectable().Label("Address for agents")
			ui.Button("Copy the address").OnClick(a.copies(address, "The address is copied"))
		})
	})
	settled(l, func(v client.Agents) {
		on, every := ui.NewSignal(v.Changes), ui.NewSignal(0)
		if v.Ask == client.AskEvery {
			every.Set(1)
		}
		ask := func() string { return []string{client.AskDangerous, client.AskEvery}[every.Get()] }
		ui.Column().Style(s.Gap(8), s.Padding(8, 12)).Children(func() {
			ui.Checkbox(on, "May make changes")
			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				ui.Text("It must confirm")
				ui.Segmented(every, "Dangerous changes", "Every change")
				ui.PrimaryButton("Save").Disabled(func() bool { return on.Get() == v.Changes && ask() == v.Ask }).OnClick(func() {
					changes, which := on.Peek(), ui.Untrack(ask)
					save := func() {
						done := "Agents can only read with “" + token.Name + "”"
						if changes {
							done = "Agents may make changes with “" + token.Name + "”"
						}
						a.change(done, func(ctx context.Context, c *client.Client) error { return c.SetAgents(ctx, token.ID, changes, which) }, l.again)
					}
					if !changes || v.Changes {
						save()
						return
					}
					q.ask("Let agents make changes?", "An agent with this token can then do everything below. A text inside a guest or in a name can lead it to do something nobody asked for. It confirms its own changes, and nobody can prove that a person saw the question.", save)
				})
			})
		})
		ui.Text("What the token opens").Style(s.FontWeight(s.Bold), s.Padding(8, 12, 0))
		if len(v.Tools) == 0 {
			ui.Text("Nothing. No tool for agents uses what this token allows.").Style(muted, s.Padding(4, 12))
		}
		ui.Table(ui.NewSignalFunc(v.Tools, nil), func(t client.AgentTool) string { return t.Name }, []ui.TableColumn{{Title: "Tool", Width: 210}, {Title: "It", Width: 190}, {Title: "What it does", MinWidth: 500}}, func(t client.AgentTool, col int) {
			does := "reads"
			switch {
			case t.Changes && !v.Changes:
				does = "changes, now off"
			case t.Asks:
				does = "changes, and asks first"
			case t.Changes:
				does = "changes"
			}
			ui.Text([...]string{t.Name, does, t.About}[col]).Style(single)
		}).RowLabel(func(t client.AgentTool) string { return t.Name }).Label("Tools for agents").Style(s.Grow(1))
	})
}
