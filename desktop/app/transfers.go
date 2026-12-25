package app

import (
	"context"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// File is a file of the user that is too large to read whole.
type File struct {
	Name string
	Size int64
	Body io.ReadSeekCloser
}

// transfer is a file on its way to a storage, or from a backup to this computer.
type transfer struct {
	saving   bool
	name, to string
	size     int64
	sent     *ui.Signal[int64]
	stop     context.CancelFunc
}

// send sends a file to a storage while the user goes on. then hears the name
// the file has there, on the main thread.
func (a *App) send(f *File, to client.Shelf, kind string, then func(volume string)) {
	ctx, stop := context.WithCancel(context.Background())
	name := storedName(f)
	t := &transfer{name: name, to: to.Storage + " on " + to.Node, size: f.Size, sent: ui.NewSignal[int64](0), stop: stop}
	a.transfers.Set(append(slices.Clone(a.transfers.Peek()), t))
	c, volume := a.client, ""
	a.work(func(context.Context) (err error) {
		defer f.Body.Close()
		if _, err := f.Body.Seek(0, io.SeekStart); err != nil {
			return err
		}
		volume, err = c.Upload(ctx, to, kind, name, f.Size, f.Body, func(n int64) { a.post(func() { t.sent.Set(n) }) })
		return err
	}, func(err error) {
		stopped := ctx.Err() != nil
		stop()
		a.transfers.Set(slices.DeleteFunc(slices.Clone(a.transfers.Peek()), func(v *transfer) bool { return v == t }))
		switch {
		case stopped:
			a.notify("“" + name + "” is not sent. The storage keeps nothing of it")
		case client.SignedOut(err):
			a.leave(sessionOver)
		case err != nil:
			a.notify("“" + name + "” is not sent: " + err.Error())
		case then != nil:
			then(volume)
		}
	})
}

// bring saves a large file while the user goes on. much is its size, or 0 when
// nobody knows.
func (a *App) bring(name string, much int64, read func(ctx context.Context, c *client.Client, to io.Writer, got func(int64)) error) {
	ctx, stop := context.WithCancel(context.Background())
	t := &transfer{saving: true, name: name, size: much, sent: ui.NewSignal[int64](0), stop: stop}
	c, put, saved := a.client, a.host.SaveAs, false
	a.work(func(context.Context) (err error) {
		saved, err = put(name, func(to io.Writer) error {
			a.post(func() { a.transfers.Set(append(slices.Clone(a.transfers.Peek()), t)) })
			return read(ctx, c, to, func(n int64) { a.post(func() { t.sent.Set(n) }) })
		})
		return err
	}, func(err error) {
		stopped := ctx.Err() != nil
		stop()
		a.transfers.Set(slices.DeleteFunc(slices.Clone(a.transfers.Peek()), func(v *transfer) bool { return v == t }))
		switch {
		case stopped:
			a.notify("“" + name + "” is not saved")
		case client.SignedOut(err):
			a.leave(sessionOver)
		case err != nil:
			a.notify("“" + name + "” is not saved: " + err.Error())
		case saved:
			a.notify("“" + name + "” is saved")
		}
	})
}

// sending shows the files on their way, whichever page is open.
func (a *App) sending() {
	ui.For(a.transfers, func(t *transfer) *transfer { return t }, func(t *transfer) {
		ui.Row().Style(bar).Children(func() {
			if t.saving {
				ui.Text("Saving “"+t.name+"”").Style(single, push)
				ui.Text(func() string {
					text := size(float64(t.sent.Get()))
					if t.size > 0 {
						text += " of " + size(float64(t.size))
					}
					return text
				}).Style(muted, single)
				ui.Button("Stop saving").OnClick(t.stop)
				return
			}
			ui.Text("Sending “" + t.name + "” to " + t.to).Style(single)
			ui.Meter(func() float64 { return float64(t.sent.Get()) }, 0, float64(max(t.size, 1)), nil).Label("Sent").Style(push)
			ui.Text(func() string {
				if sent := t.sent.Get(); sent < t.size {
					return size(float64(sent)) + " of " + size(float64(t.size))
				}
				return "The storage checks it"
			}).Style(muted, single)
			ui.Button("Stop sending").OnClick(t.stop)
		})
	})
}

// stopSending gives up every file on its way.
func (a *App) stopSending() {
	for _, t := range a.transfers.Peek() {
		t.stop()
	}
}

var notInFile = regexp.MustCompile(`[^A-Za-z0-9+_.-]+`)

// storedName is the name a file gets on a storage. Proxmox takes few signs, and
// tells the kind of a disk by the end of its name.
func storedName(f *File) string {
	name := strings.TrimLeft(notInFile.ReplaceAllString(filepath.Base(f.Name), "_"), ".-")
	if end := filepath.Ext(name); strings.EqualFold(end, ".img") {
		name = strings.TrimSuffix(name, end) + "." + diskKind(f)
	}
	return name
}

// diskKind is the format of the disk in a file, as far as its start tells.
func diskKind(f *File) string {
	switch end := strings.ToLower(filepath.Ext(f.Name)); end {
	case ".iso", ".qcow2", ".raw", ".vmdk", ".ova":
		return end[1:]
	}
	var magic [4]byte
	if _, err := f.Body.Seek(0, io.SeekStart); err == nil {
		_, _ = io.ReadFull(f.Body, magic[:])
	}
	if string(magic[:]) == "QFI\xfb" {
		return "qcow2"
	}
	return "raw"
}
