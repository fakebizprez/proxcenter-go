package app

import (
	"context"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// inBackup shows the files of a backup, to save them or to put them back into
// the guest.
func (a *App) inBackup(b client.Backup, ref func() client.Ref, back func()) {
	places := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Opened, error) {
		return c.Opens(ctx, ref().Cluster, b)
	})
	through := ui.NewSignal("")
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").Label("Back to the backups").OnClick(back)
		ui.Text("Files of "+when(int64(b.Time))).Style(section, push, single)
		ui.Show(func() bool { return len(places.list.Get()) > 1 }, func() {
			ui.SelectNamed(through, func() (names []string) {
				for _, p := range places.list.Get() {
					names = append(names, p.Storage)
				}
				return names
			}, func(name string) string { return "through " + name }).Label("Storage")
		})
	})
	places.shows("No storage of this cluster leads to the Backup Server " + b.Server + ". Add one under Storage, and the files can be opened.")
	ui.Effect(func() {
		if all := places.list.Get(); len(all) > 0 && through.Peek() == "" {
			through.Set(all[0].Storage)
		}
	})
	ui.DynamicOn(through.Get, func(name string) {
		if p := pick(places.list.Peek(), func(p client.Opened) string { return p.Storage }, name); p != nil {
			a.browse(*p, ref)
		}
	})
}

var savedTypes = map[string]string{"directory": "folder", "virtual": "part of a disk", "symlink": "link", "hardlink": "file"}

// savedType tells what an entry is. The first ones of a backup are its archives.
func savedType(f client.SavedFile, top bool) string {
	switch {
	case top && strings.HasSuffix(f.Name, ".img.fidx"):
		return "disk"
	case top && strings.HasSuffix(f.Name, ".pxar.didx"):
		return "files of the container"
	}
	return savedTypes[f.Type]
}

func (a *App) browse(o client.Opened, ref func() client.Ref) {
	here, chosen, putting := ui.NewSignal("/"), ui.NewSet[string](), ui.NewSignalFunc[[]client.PutFile](nil, nil)
	var now atomic.Pointer[string]
	now.Store(new("/"))
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.SavedFile, error) {
		return c.BackupFiles(ctx, o, *now.Load())
	})
	enter := func(folder string) {
		now.Store(&folder)
		here.Set(folder)
		chosen.Clear()
		l.list.Set(nil)
		l.first.Set(true)
		l.again()
	}
	id := func(f client.SavedFile) string { return f.Name }
	picked := ui.NewMemoFunc(func() (out []client.SavedFile) {
		for _, f := range l.list.Get() {
			if chosen.Has(f.Name) {
				out = append(out, f)
			}
		}
		return out
	}, nil)
	// A link leads somewhere else, and a disk or a partition is no file.
	whole := func() bool {
		all := picked.Get()
		return len(all) > 0 && !slices.ContainsFunc(all, func(f client.SavedFile) bool {
			return f.Type == "symlink" || !client.InGuest(path.Join(here.Get(), f.Name))
		})
	}
	open := func(f client.SavedFile) {
		if f.Folder {
			enter(path.Join(here.Peek(), f.Name))
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Up").Disabled(func() bool { return here.Get() == "/" }).OnClick(func() { enter(path.Dir(here.Peek())) })
		ui.Text(here).Style(muted, single, push).Selectable()
		ui.Button("Open").Disabled(func() bool { all := picked.Get(); return len(all) != 1 || !all[0].Folder }).OnClick(func() { open(picked.Peek()[0]) })
		ui.Button("Save a copy").Disabled(func() bool { return len(picked.Get()) != 1 || !whole() }).OnClick(func() {
			f := picked.Peek()[0]
			name, from, much := f.Name, path.Join(here.Peek(), f.Name), int64(f.Size)
			if f.Folder {
				name, much = name+".zip", 0
			}
			a.bring(name, much, func(ctx context.Context, c *client.Client, to io.Writer, got func(int64)) error {
				return c.SaveFromBackup(ctx, o, from, f.Folder, to, got)
			})
		})
		ui.Button("Put back into the guest").Disabled(func() bool { return !whole() }).OnClick(func() {
			var out []client.PutFile
			for _, f := range picked.Peek() {
				v := client.PutFile{Path: path.Join(here.Peek(), f.Name), Folder: f.Folder}
				if !f.Folder {
					v.Size = new(int64(f.Size))
				}
				out = append(out, v)
			}
			putting.Set(out)
		})
	})
	l.shows("The folder is empty.")
	ui.Show(func() bool { return l.first.Get() }, func() {
		ui.Text("For a disk, the node starts a small machine to read it. That can take a minute.").Style(muted, s.Padding(0, 12))
	})
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 260}, {Title: "Size", Width: 140, Align: s.End}, {Title: "Changed", Width: 150}}, func(f client.SavedFile, col int) {
		much, changed := savedType(f, *now.Load() == "/"), "–"
		if much == "" || f.Type == "hardlink" {
			much = size(f.Size)
		}
		if f.Changed > 0 {
			changed = when(int64(f.Changed))
		}
		ui.Text([...]string{f.Name, much, changed}[col]).Style(single)
	}).SelectMany(chosen).OnActivate(open).RowLabel(id).Label("Files").Style(s.Grow(1))
	a.puttingBack(o, ref, putting)
}

var ifThere = []struct{ id, name string }{{"keep", "Keep both"}, {"skip", "Keep what is there"}, {"overwrite", "Replace it"}}

// puttingBack is the dialog that writes files of a backup into the running guest.
func (a *App) puttingBack(o client.Opened, ref func() client.Ref, files *ui.Signal[[]client.PutFile]) {
	open := ui.NewSignal(false)
	ui.Effect(func() { open.Set(len(files.Get()) > 0) })
	ui.Watch(open.Get, func(now, _ bool) {
		if !now {
			files.Set(nil)
		}
	})
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Put files back").Style(s.Width(560))
		all, to := files.Peek(), ref()
		var names []string
		for _, f := range all {
			names = append(names, path.Base(f.Path))
		}
		ui.Text("Put back " + strings.Join(names, ", ")).Style(title)
		l := just(a, 0, func(ctx context.Context, c *client.Client) (client.FileRules, error) { return c.FileRules(ctx) })
		settled(l, func(rules client.FileRules) {
			vm := to.Kind == "qemu"
			if !rules.SSH && (!vm || !rules.Agent) {
				ui.Text("The provider has switched this off.").Style(warning)
				return
			}
			over, elsewhere, folder, drive, there := ui.NewSignal(0), ui.NewSignal(0), ui.NewSignal(rules.Linux), ui.NewSignal("C"), ui.NewSignal(0)
			host, port, user, password, key, phrase := ui.NewSignal(""), ui.NewSignal("22"), ui.NewSignal("root"), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
			if !vm || !rules.Agent {
				over.Set(1)
			}
			there.Set(max(0, slices.IndexFunc(ifThere, func(v struct{ id, name string }) bool { return v.id == rules.There })))
			hostKey := ui.NewSignal("") // that the guest showed, before it got a password
			reached, busy, problem := ui.NewSignal(client.Reached{}), ui.NewSignal(false), ui.NewSignal("")
			login := func() (*client.Login, bool) {
				if over.Get() == 0 {
					return nil, true
				}
				n, ok := whole(port.Get())
				v := client.Login{Host: strings.TrimSpace(host.Get()), User: strings.TrimSpace(user.Get()), Password: password.Get(), Key: key.Get(), Passphrase: phrase.Get()}
				if n != nil {
					v.Port = *n
				}
				return &v, ok && v.Host != "" && v.User != "" && (v.Password != "" || v.Key != "")
			}
			ui.WatchFunc(func() string { return host.Get() + " " + port.Get() }, func(_, _ string) { hostKey.Set("") }, func(a, b string) bool { return a == b })
			// Another way in has to be tried again.
			ui.Effect(func() {
				login()
				ui.Untrack(func() bool { reached.Set(client.Reached{}); problem.Set(""); return true })
			})
			ui.Text(func() string {
				return "The guest has to run. " + [2]string{"Its agent writes the files, up to " + size(float64(rules.AgentMost)) + ".", "The server signs in to it over SSH and keeps no password or key."}[over.Get()]
			}).Style(muted)
			if vm && rules.Agent && rules.SSH {
				ui.Segmented(over, "Through its agent", "Over SSH").Label("Way into the guest")
			}
			ui.Show(func() bool { return over.Get() == 1 }, func() {
				beside(entry("Address of the guest", host), entry("Port", port))
				beside(entry("User", user), func() { ui.Field("Password", func() { ui.TextInput(password).Password(true) }) })
				ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
					ui.Button(func() string {
						if key.Get() == "" {
							return "Use a private key"
						}
						return "Forget the key"
					}).OnClick(func() {
						if key.Peek() != "" {
							key.Set("")
							return
						}
						var raw []byte
						a.work(func(context.Context) (err error) { _, raw, err = a.host.OpenFile(); return err }, func(err error) {
							if err != nil {
								problem.Set(err.Error())
							} else {
								key.Set(string(raw))
							}
						})
					})
					ui.Show(func() bool { return key.Get() != "" }, func() {
						ui.TextInput(phrase).Password(true).Placeholder("Passphrase of the key, if it has one").Label("Passphrase of the key").Style(push)
					})
				})
			})
			ui.Segmented(elsewhere, "Where they were", "Into a folder").Label("Place")
			ui.Show(func() bool { return elsewhere.Get() == 1 }, entry("Folder in the guest", folder))
			ui.Show(func() bool { return elsewhere.Get() == 0 && reached.Get().System == "windows" }, entry("Drive letter", drive))
			var labels []string
			for _, v := range ifThere {
				labels = append(labels, v.name)
			}
			ui.Text("When a file is there already").Style(muted)
			ui.Segmented(there, labels...).Label("When a file is there")
			ui.DynamicOn(there.Get, func(i int) {
				if ifThere[i].id == "overwrite" {
					ui.Text("What is in those files now is lost.").Style(warning)
				} else {
					ui.Text([]string{"The one from the backup gets a name that starts with “" + rules.Prefix + "”.", "The one from the backup is left out."}[i]).Style(muted)
				}
			})
			ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
			ui.Show(func() bool { return reached.Get().OK }, func() {
				ui.Text(func() string {
					v := reached.Get()
					text := "The guest answers"
					if v.Name != "" {
						text += " as " + v.Name
					}
					return text + ", with " + v.Details.System + "."
				})
			})
			ui.Show(func() bool { return over.Get() == 1 && hostKey.Get() != "" }, func() {
				ui.Text(func() string {
					return "Its host key is " + hostKey.Get() + ". Sign in only if that is the guest's: nothing secret was sent to it yet."
				}).Selectable()
			})
			try := func() {
				v, ok := login()
				if !ok || busy.Peek() {
					return
				}
				c := a.client
				busy.Set(true)
				problem.Set("")
				var got client.Reached
				known, seen := hostKey.Peek(), ""
				a.work(func(ctx context.Context) (err error) {
					if v != nil && known == "" {
						seen, err = c.HostKey(ctx, to, *v)
						return err
					}
					if v != nil {
						v.HostKey = known
					}
					got, err = c.Reach(ctx, to, v)
					return err
				}, func(err error) {
					busy.Set(false)
					switch {
					case client.SignedOut(err):
						a.leave(sessionOver)
					case err != nil:
						problem.Set(err.Error())
					case seen != "":
						hostKey.Set(seen)
					default:
						if got.System == "windows" && folder.Peek() == rules.Linux {
							folder.Set(rules.Windows)
						}
						reached.Set(got)
					}
				})
			}
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { open.Set(false) })
				ui.Button(func() string {
					if over.Get() == 1 && hostKey.Get() != "" {
						return "Sign in"
					}
					return "Try the way in"
				}).Disabled(func() bool { _, ok := login(); return !ok || busy.Get() }).OnClick(try)
				ui.PrimaryButton(func() string {
					if ifThere[there.Get()].id == "overwrite" {
						return "Replace and put back"
					}
					return "Put back"
				}).Label("Start").Disabled(func() bool {
					return !reached.Get().OK || busy.Get() || elsewhere.Get() == 1 && strings.TrimSpace(folder.Get()) == ""
				}).OnClick(func() {
					v, _ := login()
					p := client.PutBack{From: o, Files: all, To: to, Over: v, There: ifThere[there.Peek()].id}
					if v != nil {
						v.HostKey = hostKey.Peek()
					}
					if elsewhere.Peek() == 1 {
						p.Folder = strings.TrimSpace(folder.Peek())
					} else if reached.Peek().System == "windows" {
						p.Drive = strings.TrimSpace(drive.Peek())
					}
					a.change("The files are on their way back. “Restored files” shows how far they are", func(ctx context.Context, c *client.Client) error { return c.PutBack(ctx, p) }, func() { open.Set(false) })
				})
			})
		})
	})
}

var fileJobStates = map[string]string{"queued": "waiting", "running": "running", "completed": "done", "completed_with_errors": "done, with errors", "failed": "failed", "cancelled": "stopped"}

func fileJobNow(j client.FileJob) string {
	text := named(fileJobStates, j.Status)
	switch {
	case j.Status == "running" && j.Total != nil && *j.Total > 0:
		text += ", " + itoa(int(100*j.Done / *j.Total)) + "%"
	case j.Status == "running":
		text += ", " + size(float64(j.Done))
	case j.Error != "":
		text += ": " + j.Error
	}
	return text
}

// restored is the page of the files that were put back into guests.
func (a *App) restored() {
	l := load(a, 3*time.Second, func(ctx context.Context, c *client.Client) ([]client.FileJob, error) { return c.FileJobs(ctx, nil) })
	held := just(a, 0, func(ctx context.Context, c *client.Client) (client.Held, error) { return c.Held(ctx) })
	id := func(j client.FileJob) string { return j.ID }
	chosen, opened, rules, sure := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false), questions()
	current := ui.NewMemoFunc(func() *client.FileJob { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ours := ui.Untrack(a.ours)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Restored files").Style(title, push)
		ui.Button("Stop").Disabled(func() bool { j := current.Get(); return j == nil || j.Over() }).OnClick(func() {
			j := *current.Peek()
			sure.ask("Stop putting these files back?", "What is written already stays in the guest.", func() {
				a.change("It stops", func(ctx context.Context, c *client.Client) error { return c.StopFileJob(ctx, j.ID) }, l.again)
			})
		})
		ui.Button("Details").Disabled(func() bool { return current.Get() == nil }).OnClick(func() { opened.Set(chosen.Peek()) })
		ui.Show(func() bool { return ours && held.now().Super }, func() { ui.Button("Rules").OnClick(func() { rules.Set(true) }) })
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No files were put back lately. Open the backups of a guest, then the files of one.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Started", Width: 150}, {Title: "Guest", Width: 170}, {Title: "What", MinWidth: 160}, {Title: "Result", MinWidth: 200}, {Title: "By", Width: 170}}, func(j client.FileJob, col int) {
		var names []string
		for _, f := range j.Files {
			names = append(names, path.Base(f.Path))
		}
		ui.Text([...]string{clock(j.Created.Time), fileJobGuest(j), strings.Join(names, ", "), fileJobNow(j), j.By}[col]).Style(single)
	}).Select(chosen).OnActivate(func(j client.FileJob) { opened.Set(j.ID) }).RowLabel(func(j client.FileJob) string { return clock(j.Created.Time) }).Label("Restored files").Style(s.Grow(1))
	ui.DialogFor(opened, func(which string, panel ui.Element) {
		panel.Label("Details").Style(s.Width(640))
		ui.Dynamic(func() {
			j := pick(l.list.Get(), id, which)
			if j == nil {
				return
			}
			ui.Text("Files for " + fileJobGuest(*j)).Style(title)
			fact("State", fileJobNow(*j))
			place := j.To.Path
			if place == "" {
				place = "where they were"
			}
			fact("Written to", place)
			fact("Written", plural(j.Written, "file")+", "+size(float64(j.Done)))
			if j.Skipped > 0 {
				fact("Left out", plural(j.Skipped, "file"))
			}
			if j.Failed > 0 {
				fact("Failed", plural(j.Failed, "file"))
			}
			fact("Now", j.Now)
			var lines []string
			for _, v := range j.Log {
				lines = append(lines, clock(v.At.Time)+"  "+v.Text)
			}
			ui.ScrollView().Style(s.Height(240), wide).Children(func() { ui.Text(strings.Join(lines, "\n")).Style(code).Selectable() })
		})
		ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set("") }) })
	})
	a.fileRules(rules)
}

func fileJobGuest(j client.FileJob) string {
	if j.Guest != "" {
		return j.Guest + " (" + itoa(j.VMID) + ")"
	}
	return kinds[j.Kind] + " " + itoa(j.VMID)
}

// fileRules is the dialog with the settings of the server for putting files back.
func (a *App) fileRules(open *ui.Signal[bool]) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Rules for restored files").Style(s.Width(620))
		ui.Text("Rules for restored files").Style(title)
		l := just(a, 0, func(ctx context.Context, c *client.Client) (client.FileRules, error) { return c.FileRules(ctx) })
		settled(l, func(v client.FileRules) {
			agent, ssh, there := ui.NewSignal(v.Agent), ui.NewSignal(v.SSH), ui.NewSignal(0)
			there.Set(max(0, slices.IndexFunc(ifThere, func(o struct{ id, name string }) bool { return o.id == v.There })))
			text := func(v string) *ui.Signal[string] { return ui.NewSignal(v) }
			num := func(n int64, unit float64) *ui.Signal[string] { return text(plainNumber(float64(n) / unit)) }
			prefix, linux, windows, spool := text(v.Prefix), text(v.Linux), text(v.Windows), text(v.Spool)
			most, free := num(v.AgentMost, 1<<20), num(v.SpoolFree, 1<<30)
			parallel, connect, jobs, days, stall := num(int64(v.AgentParallel), 1), num(int64(v.Connect), 1), num(int64(v.Jobs), 1), num(int64(v.Days), 1), num(int64(v.Stall), 1)
			ui.ScrollView().Style(s.Height(480), wide).Children(func() {
				ui.Column().Style(s.Gap(10), wide, s.Padding(0, 8, 0, 0)).Children(func() {
					ui.Checkbox(agent, "Files may go through the agent of a VM")
					beside(entry("Most of one restore, in MB", most), entry("Parts written at once", parallel))
					ui.Checkbox(ssh, "Files may go over SSH")
					entry("Seconds to wait for SSH", connect)()
					heading("When a file is there already")
					ui.Segmented(there, ifThere[0].name, ifThere[1].name, ifThere[2].name).Label("Usual choice")
					entry("Start of the new name", prefix)()
					heading("The usual folder")
					beside(entry("On Linux", linux), entry("On Windows", windows))
					heading("On the server")
					beside(entry("Restores at once", jobs), entry("Days to keep finished ones", days))
					beside(entry("Temporary folder", spool), entry("Space to leave there, in GB", free))
					ui.Text("Without a folder it takes the usual one of its system.").Style(muted)
					entry("Seconds a backup may give nothing", stall)()
				})
			})
			next := func() (client.FileRules, bool) {
				out, good := v, true
				read := func(of *ui.Signal[string]) int {
					n, ok := whole(of.Get())
					if !ok || n == nil {
						good = false
						return 0
					}
					return *n
				}
				much := func(of *ui.Signal[string], unit float64) int64 {
					n, err := strconv.ParseFloat(strings.TrimSpace(of.Get()), 64)
					good = good && err == nil && n >= 0
					return int64(n * unit)
				}
				out.Agent, out.SSH, out.There = agent.Get(), ssh.Get(), ifThere[there.Get()].id
				out.Prefix, out.Linux, out.Windows, out.Spool = prefix.Get(), strings.TrimSpace(linux.Get()), strings.TrimSpace(windows.Get()), strings.TrimSpace(spool.Get())
				out.AgentMost, out.SpoolFree = much(most, 1<<20), much(free, 1<<30)
				out.AgentParallel, out.Connect, out.Jobs, out.Days, out.Stall = read(parallel), read(connect), read(jobs), read(days), read(stall)
				return out, good
			}
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { open.Set(false) })
				ui.PrimaryButton("Save").Disabled(func() bool { _, ok := next(); return !ok }).OnClick(func() {
					v, _ := next()
					a.change("The rules are saved", func(ctx context.Context, c *client.Client) error { return c.SetFileRules(ctx, v) }, func() { open.Set(false) })
				})
			})
		})
	})
}
