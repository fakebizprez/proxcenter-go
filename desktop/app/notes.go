package app

import (
	"context"
	"errors"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/markdown"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/client/sealed"
)

// notes shows what people wrote down about a guest, with the secret part.
func (a *App) notes(ref func() client.Ref) {
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.Notes, error) { return c.Notes(ctx, ref()) })
	settled(l, func(v client.Notes) {
		ui.ScrollView().Style(s.Grow(1), wide).Children(func() {
			ui.Column().Style(s.Padding(12), s.Gap(16), s.MaxWidth(860), wide).Children(func() {
				a.writing("Notes", "Nobody wrote anything yet.", v.Text, nil, func(text string, saved func()) {
					a.change("The notes are saved", func(ctx context.Context, c *client.Client) error { return c.SetNotes(ctx, ref(), text) }, func() { saved(); l.again() })
				})
				if v.May {
					a.secret(v, ref, l.again)
				} else if v.HasSecret {
					ui.Text("This guest has secret notes too. Your roles do not let you open them.").Style(muted)
				}
			})
		})
	})
}

// writing shows a text and lets the user change it. more adds buttons.
func (a *App) writing(name, empty, text string, more func(), save func(text string, saved func())) {
	editing, draft := ui.NewSignal(false), ui.NewSignal(text)
	ui.DynamicOn(editing.Get, func(on bool) {
		ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
			ui.Text(name).Style(section, push)
			if on {
				ui.Button("Cancel").Label("Cancel " + strings.ToLower(name)).OnClick(func() { draft.Set(text); editing.Set(false) })
				ui.PrimaryButton("Save").Label("Save " + strings.ToLower(name)).OnClick(func() { save(draft.Peek(), func() { editing.Set(false) }) })
				return
			}
			if more != nil {
				more()
			}
			if save != nil {
				ui.Button("Write").Label("Write " + strings.ToLower(name)).OnClick(func() { editing.Set(true) })
			}
		})
		switch {
		case on:
			ui.TextArea(draft).Label("Text of the "+strings.ToLower(name)).Style(wide, s.Height(240))
		case strings.TrimSpace(text) == "":
			ui.Text(empty).Style(muted)
		default:
			// It shows no pictures: they could tell their server who reads the note.
			markdown.View(text, &markdown.Options{PreserveLineBreaks: true})
		}
	})
}

var errNoLock = errors.New("Nobody set a passphrase for the secret notes yet.") //nolint:staticcheck // a sentence for the user

func keyName(k *sealed.Key) string { return k.Name() }

// secret shows the secret part. The passphrase and the text stay in this app: the
// server gets only what is encrypted.
func (a *App) secret(v client.Notes, ref func() client.Ref, again func()) {
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.SecretLock, error) { return c.SecretLock(ctx) })
	first, changing, sure, keys := ui.NewSignal(false), ui.NewSignal(false), questions(), a.keys
	a.newPassphrase(first, l.again)
	a.otherPassphrase(changing, l.again)
	held := func(name string) *sealed.Key {
		if k := pick(keys.Get(), keyName, name); k != nil {
			return *k
		}
		return nil
	}
	settled(l, func(lock client.SecretLock) {
		note, err := sealed.Read(v.Secret)
		there := v.Secret != ""
		if there && err != nil {
			ui.Text("The secret notes of this guest are damaged.").Style(warning)
			return
		}
		const name, empty = "Secret notes", "This guest has no secret notes yet."
		ours := !there || lock.Set && (note.Key == lock.Name() || slices.ContainsFunc(lock.Earlier, func(e sealed.Earlier) bool { return e.Name == note.Key }))
		manage := func() {
			if !lock.Set {
				ui.Button("Set a passphrase").OnClick(func() { first.Set(true) })
				return
			}
			if len(lock.Earlier) > 0 {
				ui.Button("Save the recovery file").OnClick(func() {
					a.saveAs("secret-notes-recovery.json", func(ctx context.Context, c *client.Client) ([]byte, error) {
						now, err := c.SecretLock(ctx)
						if err != nil {
							return nil, err
						}
						return now.RecoveryFile()
					})
				})
			}
			if lock.Reset {
				ui.Button("Change the passphrase").OnClick(func() { changing.Set(true) })
				ui.Button("Forget the passphrase").OnClick(func() {
					sure.ask("Forget the passphrase of the secret notes?", "Do this only when nobody knows it any more. All secret notes stay on their guests, but they open only with the passphrase they were written with, one by one. Notes from before an earlier change of the passphrase are lost, unless you have the recovery file.", func() {
						a.change("The passphrase is forgotten", func(ctx context.Context, c *client.Client) error { return c.DropSecretLock(ctx) }, func() { a.lockNotes(); l.again() })
					})
				})
			}
		}
		ui.Dynamic(func() {
			writer := held(lock.Name())
			if !lock.Set {
				writer = nil
			}
			var save func(string, func())
			if writer != nil {
				save = func(text string, saved func()) {
					a.change("The secret notes are saved", func(ctx context.Context, c *client.Client) error {
						block := ""
						if strings.TrimSpace(text) != "" {
							var err error
							if block, err = writer.Seal(text); err != nil {
								return err
							}
						}
						return c.SetSecret(ctx, ref(), block)
					}, func() { saved(); again() })
				}
			}
			reader := writer
			if there {
				reader = held(note.Key)
			}
			if reader != nil {
				text := ""
				if there {
					if text, err = reader.Open(note); err != nil {
						ui.Text(name).Style(section)
						ui.Text("These secret notes were damaged, or changed by someone without the passphrase.").Style(warning)
						return
					}
				}
				a.writing(name, empty, text, func() {
					manage()
					ui.Button("Lock").OnClick(a.lockNotes)
				}, save)
				if there && lock.Set && writer != nil && note.Key != lock.Name() {
					ui.Text("They were written with an earlier passphrase. Once saved again, they need the present one.").Style(muted)
				}
				if writer == nil && lock.Set {
					a.passphrase("To change them, give the passphrase of the tenant.", keys, unlockTenant)
				}
				return
			}
			ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
				ui.Text(name).Style(section, push)
				manage()
			})
			switch {
			case !there && !lock.Set:
				ui.Text("Secret notes are encrypted on your computer. Set a passphrase to use them. Everyone who may read them needs it.").Style(muted)
			case ours:
				why := "This guest has secret notes. Give the passphrase to read them."
				if !there {
					why = "This guest has none. Give the passphrase to write some."
				}
				a.passphrase(why, keys, unlockTenant)
			default:
				a.passphrase("They were written with another passphrase, such as in another tenant. Give that one.", keys, func(_ context.Context, _ *client.Client, typed string) ([]*sealed.Key, error) {
					k, err := note.Unlock(typed)
					return []*sealed.Key{k}, err
				})
			}
		})
	})
}

// unlockTenant makes the keys of the tenant. It reads the lock again, because
// the passphrase may have changed since the page opened.
func unlockTenant(ctx context.Context, c *client.Client, typed string) ([]*sealed.Key, error) {
	lock, err := c.SecretLock(ctx)
	if err != nil {
		return nil, err
	}
	if !lock.Set {
		return nil, errNoLock
	}
	return lock.Open(typed)
}

// lockNotes drops the keys of the secret notes. It does not wipe them, because a
// note that is being saved still needs its key.
func (a *App) lockNotes() { a.keys.Set(nil) }

func holdKeys(in *ui.Signal[[]*sealed.Key], more []*sealed.Key) {
	next := slices.Clone(in.Peek())
	for _, k := range more {
		if i := slices.IndexFunc(next, func(o *sealed.Key) bool { return o.Name() == k.Name() }); i >= 0 {
			next[i] = k // one made from its passphrase can also write
		} else {
			next = append(next, k)
		}
	}
	in.Set(next)
}

// passphrase asks for one.
func (a *App) passphrase(why string, keys *ui.Signal[[]*sealed.Key], open func(context.Context, *client.Client, string) ([]*sealed.Key, error)) {
	typed, busy, problem := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal("")
	try := func() {
		if typed.Peek() == "" || busy.Peek() {
			return
		}
		c, text := a.client, typed.Peek()
		busy.Set(true)
		problem.Set("")
		var got []*sealed.Key
		a.work(func(ctx context.Context) (err error) { got, err = open(ctx, c, text); return err }, func(err error) {
			busy.Set(false)
			switch {
			case client.SignedOut(err):
				a.leave(sessionOver)
			case errors.Is(err, sealed.ErrPassphrase):
				problem.Set("This is not the passphrase.")
			case err != nil:
				problem.Set(err.Error())
			default:
				typed.Set("")
				holdKeys(keys, got)
			}
		})
	}
	ui.Text(why).Style(muted)
	ui.Row().Style(s.Gap(8), wide, s.Align(s.Center)).Children(func() {
		ui.TextInput(typed).Password(true).Placeholder("Passphrase").OnSubmit(try).Label("Passphrase").Style(s.Width(300))
		ui.Button("Open").Label("Open the secret notes").Disabled(func() bool { return typed.Get() == "" || busy.Get() }).OnClick(try)
	})
	ui.Show(func() bool { return problem.Get() != "" }, func() { ui.Text(problem).Style(warning) })
}

// newPassphrase is the dialog for the first passphrase of a tenant.
func (a *App) newPassphrase(open *ui.Signal[bool], done func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Set a passphrase").Style(s.Width(460))
		one, two, keys := ui.NewSignal(""), ui.NewSignal(""), a.keys
		ui.Text("A passphrase for the secret notes").Style(title)
		ui.Text("It is one for all guests of the tenant. The server never gets it.")
		ui.Text("Without it nobody can open the notes, not even an administrator. Keep it in a safe place.").Style(warning)
		ui.Field("Passphrase", func() { ui.TextInput(one).Password(true) }).Description("At least 12 characters.")
		ui.Field("Once more", func() { ui.TextInput(two).Password(true) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Set it").Disabled(func() bool { return !sealed.Long(one.Get()) || one.Get() != two.Get() }).OnClick(func() {
				text := one.Peek()
				var k *sealed.Key
				a.change("The passphrase is set", func(ctx context.Context, c *client.Client) (err error) {
					if k, err = sealed.New(text); err != nil {
						return err
					}
					return c.SetSecretLock(ctx, k.Lock)
				}, func() {
					open.Set(false)
					holdKeys(keys, []*sealed.Key{k})
					done()
				})
			})
		})
	})
}

// otherPassphrase is the dialog that changes it.
func (a *App) otherPassphrase(open *ui.Signal[bool], done func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Change the passphrase").Style(s.Width(460))
		old, one, two, keys := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), a.keys
		ui.Text("Another passphrase for the secret notes").Style(title)
		ui.Text("The new one also opens all notes there are. Who knows only the old one cannot read what is written from now on.")
		ui.Field("The passphrase now", func() { ui.TextInput(old).Password(true) })
		ui.Field("The new one", func() { ui.TextInput(one).Password(true) }).Description("At least 12 characters.")
		ui.Field("Once more", func() { ui.TextInput(two).Password(true) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Change it").Disabled(func() bool { return old.Get() == "" || !sealed.Long(one.Get()) || one.Get() != two.Get() }).OnClick(func() {
				was, text := old.Peek(), one.Peek()
				var all []*sealed.Key
				a.change("The passphrase is changed", func(ctx context.Context, c *client.Client) error {
					have, err := unlockTenant(ctx, c, was)
					if errors.Is(err, sealed.ErrPassphrase) {
						return errors.New("This is not the passphrase it has now.") //nolint:staticcheck // a sentence for the user
					}
					if err != nil {
						return err
					}
					next, proof, err := have[0].Change(text)
					if err != nil {
						return err
					}
					if all, err = next.Lock.Open(text); err != nil { // before the old way in is gone
						return err
					}
					return c.ChangeSecretLock(ctx, next.Lock, proof)
				}, func() {
					open.Set(false)
					holdKeys(keys, all)
					done()
				})
			})
		})
	})
}
