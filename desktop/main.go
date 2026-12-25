// Command desktop is ProxCenter's app for macOS. It talks only to the Go
// server.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/app"
	"github.com/fakebizprez/proxcenter-go/desktop/vnc"
)

// keychain keeps the server and the session of the user.
type keychain struct{}

const secretName = "session"

func (keychain) Load() ([]byte, error) {
	raw, err := mygo.Secrets.Get(secretName)
	if errors.Is(err, mygo.ErrSecretNotFound) {
		return nil, nil
	}
	return raw, err
}

func (keychain) Save(raw []byte) error { return mygo.Secrets.Set(secretName, raw) }

func saveFile(name string, content []byte) (bool, error) {
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{DefaultPath: name, CreateDirectories: true})
	if err != nil || path == "" {
		return false, err
	}
	return true, os.WriteFile(path, content, 0o600)
}

func saveAs(name string, write func(io.Writer) error) (bool, error) {
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{DefaultPath: name, CreateDirectories: true})
	if err != nil || path == "" {
		return false, err
	}
	return true, writeWhole(path, write)
}

// writeWhole writes a file next to its place and moves it there once it is
// whole, so that what was there stays until then.
func writeWhole(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".saving-*")
	if err != nil {
		return err
	}
	if err := errors.Join(write(f), f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	return nil
}

// largest is the largest file the app reads whole. The server takes no larger
// one either.
const largest = 100 << 20

func openFile() (string, []byte, error) {
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{})
	if err != nil || len(paths) == 0 {
		return "", nil, err
	}
	f, err := os.Open(paths[0])
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, largest+1))
	if err == nil && len(content) > largest {
		err = errors.New("it is too large")
	}
	return filepath.Base(paths[0]), content, err
}

func pickFile() (*app.File, error) {
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{})
	if err != nil || len(paths) == 0 {
		return nil, err
	}
	f, err := os.Open(paths[0])
	if err != nil {
		return nil, err
	}
	about, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &app.File{Name: filepath.Base(paths[0]), Size: about.Size(), Body: f}, nil
}

// windows are the open windows besides the main one.
type windows map[*mygo.Window]bool

func (p windows) add(w *mygo.Window) {
	p[w] = true
	w.OnClosed(func() { delete(p, w) })
}

func (p windows) close() {
	for w := range p {
		w.Close()
	}
}

// screen opens the screen of a guest.
func (p windows) screen(title string, connect func(context.Context) (io.ReadWriteCloser, string, error)) error {
	p.add(mygo.NewWindow(mygo.WindowOptions{Title: title, Width: 1040, Height: 820, Content: ui.View(func() { vnc.View(connect) })}))
	return nil
}

// shell opens the shell of a node.
func (p windows) shell(title string, shell io.ReadWriteCloser) error {
	term, err := terminal.New(terminal.Options{Conn: shell})
	if err != nil {
		_ = shell.Close()
		return err
	}
	w := mygo.NewWindow(mygo.WindowOptions{Title: title, Width: 960, Height: 600, Content: ui.View(func() {
		terminal.View(term).Style(s.Width(s.Fill), s.Height(s.Fill)).Focus()
	})})
	p.add(w)
	w.OnClosed(func() { go func() { _ = term.Close() }() })
	return nil
}

// page opens a page of the web interface.
func (p windows) page(page app.Page) error {
	server, err := url.Parse(page.Address)
	if err != nil {
		return err
	}
	// Each window has cookies of its own, which are never on the disk.
	session := mygo.NewEphemeralSession()
	for _, c := range page.Cookies {
		if err := session.Cookies.Set(mygo.Cookie{Name: c.Name, Value: c.Value, Domain: server.Hostname(), Path: "/", Secure: server.Scheme == "https", HTTPOnly: true, SameSite: mygo.CookieSameSiteLax}); err != nil {
			return err
		}
	}
	shown := ui.NewSignal[*mygo.WebView](nil)
	w := mygo.NewWindow(mygo.WindowOptions{Title: page.Title, Width: 1280, Height: 820, Content: ui.View(func() {
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				if v := shown.Get(); v != nil {
					ui.WebView(v).Style(s.Grow(1))
				}
			})
		})
	})})
	v, err := w.NewWebView(mygo.WebViewOptions{Page: mygo.PageOptions{Session: session}})
	if err != nil {
		w.Close()
		return err
	}
	v.Page().SetCertificateErrorHandler(func(e mygo.CertificateError) bool {
		return trusts(server, page.Fingerprint, e.Host, e.Certificate)
	})
	v.Page().OnWillNavigate(func(e *mygo.NavigateEvent) {
		if !within(server, e.URL) {
			e.PreventDefault()
			if e.UserInitiated && web(e.URL) {
				_ = mygo.Shell.OpenExternal(e.URL)
			}
		}
	})
	if err := v.Page().LoadURL(page.Address); err != nil {
		w.Close()
		return err
	}
	shown.Set(v)
	p.add(w)
	return nil
}

// signIn opens the page of an identity provider. The window never gets the
// session: the app itself follows the way back.
func (p windows) signIn(address string, arrived func(string) bool, done func(string)) error {
	if !web(address) {
		return errors.New("the address of the identity provider is no web page")
	}
	session := mygo.NewEphemeralSession()
	w := mygo.NewWindow(mygo.WindowOptions{Title: "Sign in", Width: 520, Height: 720, Page: mygo.PageOptions{Session: session, Untrusted: true}})
	came := ""
	w.Page().OnWillNavigate(func(e *mygo.NavigateEvent) {
		if came == "" && arrived(e.URL) {
			came = e.URL
		}
		if came != "" {
			e.PreventDefault()
			go mygo.RunOnMain(w.Close) // not while the page asks
		}
	})
	w.OnClosed(func() { done(came) })
	if err := w.Page().LoadURL(address); err != nil {
		w.Close()
		return err
	}
	p.add(w)
	return nil
}

// trusts reports whether a certificate is the one the user trusts for the
// server.
func trusts(server *url.URL, fingerprint, host string, certificate []byte) bool {
	sum := sha256.Sum256(certificate)
	return fingerprint != "" && strings.EqualFold(host, server.Hostname()) && strings.EqualFold(hex.EncodeToString(sum[:]), fingerprint)
}

// within reports whether an address is on the server.
func within(server *url.URL, address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == server.Scheme && strings.EqualFold(u.Host, server.Host) || address == "about:blank")
}

func web(address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http")
}

func main() {
	mygo.App.WhenReady(func() {
		open := windows{}
		a := app.New(app.Host{Vault: keychain{}, OpenPage: open.page, OpenShell: open.shell, OpenScreen: open.screen, OpenSignIn: open.signIn, SaveFile: saveFile, SaveAs: saveAs, OpenFile: openFile, PickFile: pickFile, CloseWindows: open.close})
		mygo.NewWindow(mygo.WindowOptions{Title: "ProxCenter", Width: 1200, Height: 780, MinWidth: 760, MinHeight: 480, Content: ui.View(a.View)})
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
