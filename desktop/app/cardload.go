package app

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// busyCard is a card with what its node or a guest says of it.
type busyCard struct {
	client.CardLoad
	name, node, from string
}

func (a *App) cardLoads(mayChoose bool) {
	choosing := ui.NewSignal(false)
	l := load(a, time.Minute, func(ctx context.Context, c *client.Client) (out []busyCard, err error) {
		loads, err := c.CardLoads(ctx)
		if err != nil || len(loads) == 0 {
			return nil, err
		}
		cards, _, err := c.GraphicsCards(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range loads {
			one := busyCard{CardLoad: v, name: v.Card, from: "its node"}
			if d := pick(cards, func(d client.GraphicsCard) string { return d.Key }, v.Card); d != nil {
				one.name, one.node = cmp.Or(d.Name, d.Vendor, d.Address), d.Node
				if g := pick(d.Guests, func(g client.CardGuest) string { return g.VMID }, itoa(v.VMID)); g != nil {
					one.from = guestName(*g)
				}
			}
			if v.VMID != 0 && one.from == "its node" {
				one.from = "VM " + itoa(v.VMID)
			}
			out = append(out, one)
		}
		return out, nil
	})
	id := func(v busyCard) string { return v.Card + " " + itoa(v.VMID) }
	chosen := ui.NewSignal("")
	ui.Row().Style(bar).Children(func() {
		ui.Text("Read every five minutes. Choose a card to see its past.").Style(muted, push)
		if mayChoose {
			ui.Button("What is read").OnClick(func() { choosing.Set(true) })
		}
		ui.Button("Refresh").Label("Refresh the load").OnClick(l.again)
	})
	empty := "No card is read. An administrator chooses what is read."
	if mayChoose {
		empty = "No card is read. Choose nodes and guests with “What is read”."
	}
	l.shows(empty)
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Card", MinWidth: 180}, {Title: "Node", Width: 100}, {Title: "As seen by", MinWidth: 140}, {Title: "Load", Width: 70, Align: s.End}, {Title: "Memory", Width: 160, Align: s.End}, {Title: "Temperature", Width: 115, Align: s.End}, {Title: "Power", Width: 110, Align: s.End}}, func(v busyCard, col int) {
		memory, power := measured(v.Memory, size), measured(v.Power, watts)
		if v.Memory != nil && v.MemorySize != nil {
			memory += " of " + size(*v.MemorySize)
		}
		if v.Power != nil && v.PowerLimit != nil {
			power = fmt.Sprintf("%.0f of %.0f W", *v.Power, *v.PowerLimit)
		}
		ui.Text([...]string{v.name, v.node, v.from, measured(v.Load, sharePercent), memory, measured(v.Temperature, celsius), power}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v busyCard) string { return v.name + " as seen by " + v.from }).Label("Load of graphics cards").Style(s.Grow(1), s.MinHeight(140))
	ui.DynamicOn(chosen.Get, func(key string) {
		if v := pick(ui.Untrack(l.list.Get), id, key); v != nil {
			a.cardPast(v.Card, v.VMID)
		}
	})
	ui.Dialog(choosing, func(panel ui.Element) {
		panel.Label("What is read").Style(s.Width(560))
		a.cardPlaces(func() { choosing.Set(false); l.again() })
	})
}

func watts(v float64) string        { return fmt.Sprintf("%.0f W", v) }
func celsius(v float64) string      { return fmt.Sprintf("%.0f °C", v) }
func sharePercent(v float64) string { return fmt.Sprintf("%.0f %%", v*100) }

// measured words a number that may not be known.
func measured(v *float64, word func(float64) string) string {
	if v == nil {
		return "–"
	}
	return word(*v)
}

func (a *App) cardPast(card string, vmid int) {
	back := ui.NewSignal(1)
	spans := []int{1, 24, 7 * 24, 30 * 24}
	ui.Row().Style(bar).Children(func() { ui.Segmented(back, "Last hour", "Last day", "Last week", "Last month") })
	ui.DynamicOn(back.Get, func(i int) {
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.CardMoment, error) {
			return c.CardPast(ctx, card, vmid, spans[i])
		})
		l.shows("Nothing is recorded for this time.")
		ui.DynamicOn(func() int { return len(l.list.Get()) }, func(n int) {
			if n == 0 {
				return
			}
			var times []time.Time
			var busy, memory, none []float64
			hottest := math.NaN()
			value := func(v *float64) float64 {
				if v == nil {
					return math.NaN()
				}
				return *v
			}
			for _, m := range l.list.Peek() {
				times, busy, memory, none = append(times, m.At), append(busy, value(m.Load)), append(memory, value(m.Memory)), append(none, math.NaN())
				if m.Temperature != nil && !(hottest >= *m.Temperature) {
					hottest = *m.Temperature
				}
			}
			ui.Column().Style(s.Padding(4, 16, 16, 12), s.Gap(14)).Children(func() {
				curve("Load", "", times, busy, none, spans[i], true)
				curve("Memory", "", times, memory, none, spans[i], true)
				if !math.IsNaN(hottest) {
					ui.Text("The highest temperature was " + celsius(hottest) + ".").Style(muted)
				}
			})
		})
	})
}

func (a *App) cardPlaces(done func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.CardPlace, error) { return c.CardPlaces(ctx) })
	id := func(p client.CardPlace) string { return p.ClusterID + " " + p.Kind + " " + p.Name }
	chosen, busy := ui.NewSignal(""), ui.NewSignal(false)
	current := ui.NewMemoFunc(func() *client.CardPlace { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Text("What is read").Style(title)
	ui.Text("A node knows the cards its own driver holds. A card that a guest has whole is read in the guest, where nvidia-smi runs through the guest agent every five minutes. Only cards of NVIDIA can be read.").Style(muted)
	l.shows("No node has a graphics card.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Where", MinWidth: 150}, {Title: "Cluster", Width: 90}, {Title: "Read", Width: 65}, {Title: "Problem", MinWidth: 200}}, func(p client.CardPlace, col int) {
		text := ui.Text([...]string{map[string]string{"node": "Node ", "guest": ""}[p.Kind] + p.Title, p.Cluster, map[bool]string{true: "yes", false: "no"}[p.On], p.Problem}[col]).Style(single)
		if col == 3 && p.Problem != "" {
			text.Tooltip(p.Problem)
		}
	}).Select(chosen).RowLabel(func(p client.CardPlace) string { return p.Title }).Label("Places with cards").Style(s.Height(240))
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Done").OnClick(done)
		ui.PrimaryButton(func() string {
			if p := current.Get(); p != nil && p.On {
				return "Stop reading"
			}
			return "Read its cards"
		}).Disabled(func() bool { return current.Get() == nil || busy.Get() }).OnClick(func() {
			p := *current.Peek()
			busy.Set(true)
			on := a.client
			var problem string
			a.work(func(ctx context.Context) (err error) { problem, err = on.ReadCards(ctx, p, !p.On); return err }, func(err error) {
				busy.Set(false)
				switch {
				case err != nil:
					a.notify(err.Error())
				case problem != "":
					a.notify(problem)
				}
				l.again()
			})
		})
	})
}
