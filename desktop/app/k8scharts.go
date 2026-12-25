package app

import (
	"cmp"
	"context"
	"regexp"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var releaseName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$`)

// charts is the dialog that finds a chart and installs it.
func (k *kubeView) charts(opened *ui.Signal[bool]) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Install an application").Style(s.Width(860), s.MaxWidth(860))
		picked := ui.NewSignal[*client.Chart](nil)
		ui.DynamicOn(picked.Get, func(c *client.Chart) {
			if c != nil {
				use := &client.ChartUse{Repo: c.Repo, Chart: c.Name, Namespace: k.namespace.Peek(), Release: c.Name}
				k.using(use, true, func() { picked.Set(nil) }, func() { opened.Set(false) })
				return
			}
			k.finding(picked, func() { opened.Set(false) })
		})
	})
}

func (k *kubeView) finding(picked *ui.Signal[*client.Chart], shut func()) {
	search, asked, verified := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
	chosen := ui.NewSignal("")
	key := func(c client.Chart) string { return c.Repo + "/" + c.Name }
	ui.Text("Install an application").Style(title)
	ui.Row().Style(s.Gap(8), s.Width(s.Fill), s.Align(s.Center)).Children(func() {
		find := func() { asked.Set(strings.TrimSpace(search.Peek())) }
		ui.TextInput(search).Placeholder("Such as nginx or postgresql").OnSubmit(find).Label("Name of the application").Style(push)
		ui.Checkbox(verified, "Verified publishers only")
		ui.Button("Find it").Disabled(func() bool { return len(strings.TrimSpace(search.Get())) < 2 }).OnClick(find)
	})
	type question struct {
		text string
		only bool
	}
	rows := ui.NewSignalFunc([]client.Chart(nil), nil)
	ui.DynamicOn(func() question { return question{asked.Get(), verified.Get()} }, func(q question) {
		if len(q.text) < 2 {
			ui.Text("ProxCenter's server asks Artifact Hub, where projects publish charts for Helm.").Style(muted)
			return
		}
		l := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.Chart, error) {
			all, _, err := c.SearchCharts(ctx, k.id, q.text, q.only)
			return all, err
		})
		ui.Watch(func() int { return len(l.list.Get()) }, func(int, int) { rows.Set(l.list.Peek()) })
		rows.Set(nil)
		l.shows("Nothing was found.")
	})
	ui.Table(rows, key, []ui.TableColumn{{Title: "Chart", MinWidth: 150}, {Title: "From", MinWidth: 150}, {Title: "Application", Width: 95}, {Title: "Stars", Width: 55, Align: s.End}, {Title: "About", MinWidth: 280}}, func(c client.Chart, col int) {
		from := cmp.Or(c.Publisher, c.Repo)
		switch {
		case c.Official:
			from += ", official"
		case c.Verified:
			from += ", verified"
		}
		about := c.Description
		if c.Deprecated {
			about = "No longer kept up. " + about
		}
		ui.Text([...]string{c.Name, from, c.AppVersion, itoa(c.Stars), about}[col]).Style(single)
	}).Select(chosen).OnActivate(func(c client.Chart) { picked.Set(&c) }).RowLabel(key).Label("Charts").Style(s.Height(330), s.Width(s.Fill))
	ui.Row().Style(buttons).Children(func() {
		ui.Text("Anyone can publish a chart. It runs with the rights that it asks for.").Style(muted, push)
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Look at it").Disabled(func() bool { return pick(rows.Get(), key, chosen.Get()) == nil }).OnClick(func() {
			if c := pick(rows.Peek(), key, chosen.Peek()); c != nil {
				one := *c
				picked.Set(&one)
			}
		})
	})
}

// using shows a chart with its values, and installs it or upgrades the release.
func (k *kubeView) using(use *client.ChartUse, isNew bool, back, shut func()) {
	about := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.ChartInfo, error) {
		return c.Chart(ctx, k.id, use.Repo, use.Chart)
	})
	version, release, namespace, creating := ui.NewSignal(""), ui.NewSignal(use.Release), ui.NewSignal(cmp.Or(use.Namespace, use.Chart)), ui.NewSignal(true)
	part := ui.NewSignal(0)
	values := source(use.Values, "Values", false)
	looked := ui.NewSignal[*client.ChartDetail](nil)
	ui.Watch(func() string { return about.now().Version }, func(v, _ string) { version.Set(v) })
	heading := "Install " + use.Chart
	if !isNew {
		heading = "Upgrade “" + use.Release + "”"
	}
	ui.Text(heading).Style(title)
	about.failed()
	beside(picking("Version", version, func() (out []string) {
		for _, v := range about.now().Versions {
			if !v.Prerelease {
				out = append(out, v.Version)
			}
		}
		if now := version.Get(); now != "" && pick(out, itself, now) == nil {
			out = append([]string{now}, out...)
		}
		return out
	}), func() {
		if isNew {
			ui.Field("Name", func() { ui.TextInput(release) })
		}
	}, func() {
		if isNew {
			ui.Field("Namespace", func() { ui.TextInput(namespace) })
		}
	})
	if isNew {
		ui.Checkbox(creating, "Make the namespace if it is missing")
	}
	ui.Segmented(part, "Your values", "Values of the chart", "About")
	ui.DynamicOn(version.Get, func(v string) {
		looked.Set(nil)
		if v == "" {
			return
		}
		l := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.ChartDetail, error) {
			return c.LookAtChart(ctx, k.id, use.Repo, use.Chart, v)
		})
		l.failed()
		ui.Watch(func() string { return l.now().Digest }, func(string, string) {
			if d := ui.Untrack(l.now); d.Digest != "" {
				looked.Set(&d)
			}
		})
	})
	ui.DynamicOn(func() pair[int] {
		d := looked.Get()
		if d == nil {
			return pair[int]{part.Get(), ""}
		}
		return pair[int]{part.Get(), d.Digest}
	}, func(at pair[int]) {
		st := values
		switch d := looked.Peek(); {
		case at.v == 1 && d != nil:
			st = source(cmp.Or(d.Values, "# The chart has no values."), "Values of the chart", true)
		case at.v == 2:
			st = source(cmp.Or(ui.Untrack(about.now).Readme, "Nothing is written about it."), "About the chart", true)
			st.Buffer.SetLanguage(nil)
		case at.v == 1:
			ui.Text("Reading the chart…").Style(muted, s.Height(300))
			return
		}
		editor.View(st).Style(s.Width(s.Fill), s.Height(300))
	})
	ui.Text(func() string {
		d := looked.Get()
		if d == nil {
			return " "
		}
		text := "Write only what differs from the values of the chart."
		if !isNew {
			text = "Hidden secrets stay as they are. Leave their marks where they are."
		}
		if len(d.Needs) > 0 {
			text += " It brings " + strings.Join(d.Needs, ", ") + "."
		}
		if d.Kinds > 0 {
			text += " It adds " + many(d.Kinds, "kind") + " of objects to the cluster."
		}
		return text
	}).Style(muted)
	ui.Watch(k.run.Get, func(run, _ string) {
		if run != "" {
			shut()
		}
	})
	ui.Row().Style(buttons).Children(func() {
		if back != nil {
			ui.Button("Back").OnClick(back)
		}
		ui.Box().Style(push)
		ui.Button("Cancel").OnClick(shut)
		button := map[bool]string{true: "Install it", false: "Upgrade it"}[isNew]
		ui.PrimaryButton(button).Disabled(func() bool {
			return looked.Get() == nil || isNew && (!releaseName.MatchString(release.Get()) || !releaseName.MatchString(namespace.Get()))
		}).OnClick(func() {
			u := *use
			d := looked.Peek()
			u.Version, u.Digest, u.Values = d.Version, d.Digest, values.Buffer.String()
			if isNew {
				u.Release, u.Namespace, u.Make = release.Peek(), namespace.Peek(), creating.Peek()
			}
			k.starts(func(ctx context.Context, c *client.Client) (string, error) {
				if isNew {
					return c.InstallChart(ctx, k.id, u)
				}
				return c.UpgradeRelease(ctx, k.id, u)
			})
		})
	})
}

// upgrading is the dialog that upgrades a release. ProxCenter knows the chart of what
// it installed. For another one, the person finds it.
func (k *kubeView) upgrading(opened *ui.Signal[*client.Release]) {
	ui.DialogFor(opened, func(r *client.Release, panel ui.Element) {
		panel.Label("Upgrade").Style(s.Width(860), s.MaxWidth(860))
		shut := func() { opened.Set(nil) }
		type from struct{ repo, chart, values string }
		l := just(k.a, 0, func(ctx context.Context, c *client.Client) (f from, err error) {
			f.repo, f.chart, f.values, err = c.ReleaseSource(ctx, k.id, r.Namespace, r.Name)
			return f, err
		})
		picked := ui.NewSignal[*client.Chart](nil)
		l.failed()
		ui.DynamicOn(func() pair[*client.Chart] { return pair[*client.Chart]{picked.Get(), itoa(len(l.list.Get()))} }, func(at pair[*client.Chart]) {
			if at.text == "0" {
				ui.Text("Reading…").Style(muted)
				return
			}
			f := ui.Untrack(l.now)
			if at.v != nil {
				f.repo, f.chart = at.v.Repo, at.v.Name
			}
			if f.repo == "" {
				ui.Text("ProxCenter did not install “" + r.Name + "”, so say which chart it came from: " + r.Chart + ".")
				k.finding(picked, shut)
				return
			}
			k.using(&client.ChartUse{Repo: f.repo, Chart: f.chart, Namespace: r.Namespace, Release: r.Name, Values: f.values}, false, nil, shut)
		})
	})
}

// rolling is the dialog that brings back an earlier revision of a release.
func (k *kubeView) rolling(opened *ui.Signal[*client.Release]) {
	ui.DialogFor(opened, func(r *client.Release, panel ui.Element) {
		panel.Label("Go back").Style(s.Width(480))
		l := load(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.Release, error) {
			return c.ReleaseHistory(ctx, k.id, r.Namespace, r.Name)
		})
		to := ui.NewSignal("")
		earlier := func() (out []string) {
			for _, v := range l.list.Get() {
				if v.Revision != r.Revision {
					out = append(out, itoa(v.Revision))
				}
			}
			return out
		}
		ui.Watch(func() string { return first(earlier()) }, func(v, _ string) { to.Set(v) })
		ui.Text("Go back to an earlier “" + r.Name + "”").Style(title)
		ui.Text("The chart and the values of then come back. Data that the application wrote since stays, and an older version may not understand it.")
		l.failed()
		ui.Field("Version", func() {
			ui.SelectNamed(to, earlier, func(n string) string {
				for _, v := range l.list.Peek() {
					if itoa(v.Revision) == n {
						return n + ", " + v.Chart + " " + v.Version + " on " + clock(v.Updated.Time) + ", " + strings.ToLower(named(releaseWords, v.Status))
					}
				}
				return n
			}).Style(s.Width(s.Fill))
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Go back to it").Disabled(func() bool { return to.Get() == "" }).OnClick(func() {
				n, _ := strconv.Atoi(to.Peek())
				opened.Set(nil)
				k.starts(func(ctx context.Context, c *client.Client) (string, error) {
					return c.RollBackRelease(ctx, k.id, r.Namespace, r.Name, n)
				})
			})
		})
	})
}
