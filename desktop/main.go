// Command desktop is ProxCenter's app for macOS. It talks only to the Go
// server.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"net/url"
	"strings"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/app"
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

// pages are the open windows of the web interface.
type pages map[*mygo.Window]bool

func (p pages) open(page app.Page) error {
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
	p[w] = true
	w.OnClosed(func() { delete(p, w) })
	return nil
}

func (p pages) close() {
	for w := range p {
		w.Close()
	}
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
		open := pages{}
		a := app.New(app.Host{Vault: keychain{}, OpenPage: open.open, ClosePages: open.close})
		mygo.NewWindow(mygo.WindowOptions{Title: "ProxCenter", Width: 1200, Height: 780, MinWidth: 760, MinHeight: 480, Content: ui.View(a.View)})
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
