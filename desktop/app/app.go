// Package app is the desktop app: its state and its views. It opens no window
// itself, so that tests can run it.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/client/sealed"
)

// Stage is what the window shows.
type Stage int

// The stages, in the order a new user meets them.
const (
	Connecting Stage = iota // with what was kept from the last time
	Server                  // asks for the address
	Trust                   // asks about a certificate
	Setup                   // makes the first user
	SignIn
	Enroll // must set up a second factor first
	Main
)

// Vault keeps a secret between runs, such as the keychain.
type Vault interface {
	Load() ([]byte, error) // nil when there is none
	Save([]byte) error
}

// Host is what the app needs from the program around it.
type Host struct {
	Vault Vault
	// OpenShell shows a shell in its own window, and closes it with that.
	OpenShell func(title string, shell io.ReadWriteCloser) error
	// OpenScreen shows the screen of a guest in its own window. connect opens a
	// connection that speaks VNC, with its password.
	OpenScreen func(title string, connect func(context.Context) (io.ReadWriteCloser, string, error)) error
	// OpenSignIn shows the page of an identity provider in its own window. It
	// ends with the first address that arrived accepts, which the window does not
	// open itself, or with "" when the user closes the window.
	OpenSignIn func(address string, arrived func(string) bool, done func(string)) error
	// SaveFile asks where a file goes and writes it, unless the user cancels.
	SaveFile func(name string, content []byte) (saved bool, err error)
	// SaveAs is SaveFile for a file of any size. A file that is not whole goes
	// away again.
	SaveAs func(name string, write func(io.Writer) error) (saved bool, err error)
	// OpenFile asks for a file and reads it. The name is "" when the user
	// cancels. Neither may run on the main thread.
	OpenFile func() (name string, content []byte, err error)
	// PickFile is OpenFile for a file of any size, or nil when the user cancels.
	PickFile func() (*File, error)
	// CloseWindows closes all of these, as the user signs out.
	CloseWindows func()
	// Go starts background work.
	Go func(func())
}

// App is the state of the window. Its methods run on the main thread.
type App struct {
	host   Host
	post   func(func()) // to the main thread
	notify func(string)
	warn   func(string) // stays until somebody has read it
	unwarn func()       // closes all of these
	client *client.Client
	kept   kept
	last   string // the id of who was signed in last

	stage     *ui.Signal[Stage]
	busy      *ui.Signal[bool]
	problem   *ui.Signal[string]
	address   *ui.Signal[string]
	untrusted *ui.Signal[string] // the fingerprint asked about
	changed   *ui.Signal[bool]   // another one was trusted before
	options   *ui.Signal[client.Options]
	name      *ui.Signal[string]
	email     *ui.Signal[string]
	password  *ui.Signal[string]
	token     *ui.Signal[string]
	code      *ui.Signal[string]
	needCode  *ui.Signal[bool]
	user      *ui.Signal[client.User]

	page      *ui.Signal[string]
	unfolded  map[string]*ui.Signal[bool] // the sections of the sidebar
	directory *ui.Signal[int]             // 1 to sign in with the LDAP directory
	search    *ui.Signal[string]
	opened    *ui.Signal[[2]string] // the guest whose details show, or none
	followed  string                // the migration or batch to show once its page opens
	cluster   string                // the cluster to show once a page of one cluster opens
	blocked   *ui.Signal[*client.Blocked]
	link      *ui.Signal[*client.Invited] // of an invitation that nobody mailed
	inventory *ui.Signal[*client.Inventory]
	read      *ui.Signal[time.Time] // when the inventory was read
	stale     *ui.Signal[string]    // why it is old, or ""
	reading   bool
	stop      context.CancelFunc // of the live view
	live      context.Context
	transfers *ui.Signal[[]*transfer]   // files on their way to a storage
	renotice  func()                    // reads the messages above the pages again
	talk      *talk                     // with the assistant
	keys      *ui.Signal[[]*sealed.Key] // which open secret notes
}

// kept is what a run leaves for the next one.
type kept struct {
	Server      string           `json:"server"`
	Fingerprint string           `json:"fingerprint,omitempty"`
	Email       string           `json:"email,omitempty"`
	Cookies     []*client.Cookie `json:"cookies,omitempty"`
	// Others are the addresses of the servers that may take over, as the server
	// told them.
	Others []string `json:"others,omitempty"`
	Closed []string `json:"closed,omitempty"` // messages the user has read
}

// New returns the state of a window.
func New(h Host) *App {
	if h.Go == nil {
		h.Go = func(f func()) { go f() }
	}
	return &App{
		host: h, post: func(f func()) { f() }, notify: func(string) {}, warn: func(string) {}, unwarn: func() {},
		stage: ui.NewSignal(Connecting), busy: ui.NewSignal(false), problem: ui.NewSignal(""), address: ui.NewSignal(""), untrusted: ui.NewSignal(""), changed: ui.NewSignal(false),
		options: ui.NewSignal(client.Options{Local: true}), name: ui.NewSignal(""), email: ui.NewSignal(""), password: ui.NewSignal(""), token: ui.NewSignal(""),
		code: ui.NewSignal(""), needCode: ui.NewSignal(false), user: ui.NewSignal(client.User{}),
		keys:      ui.NewSignalFunc([]*sealed.Key(nil), nil),
		transfers: ui.NewSignalFunc([]*transfer(nil), nil),
		page:      ui.NewSignal("overview"), directory: ui.NewSignal(0), unfolded: newSections(), search: ui.NewSignal(""), opened: ui.NewSignal([2]string{}), inventory: ui.NewSignal[*client.Inventory](nil), blocked: ui.NewSignal[*client.Blocked](nil), link: ui.NewSignal[*client.Invited](nil), read: ui.NewSignal(time.Time{}), stale: ui.NewSignal(""),
	}
}

// Close ends the background work.
func (a *App) Close() {
	if a.stop != nil {
		a.stop()
	}
}

// work runs f in the background and then done on the main thread.
func (a *App) work(f func(context.Context) error, done func(error)) {
	a.host.Go(func() {
		err := f(context.Background())
		a.post(func() { done(err) })
	})
}

// step is work the user waits for. Its error shows on the page.
func (a *App) step(f func(context.Context) error, done func()) {
	if a.busy.Peek() {
		return
	}
	a.busy.Set(true)
	a.problem.Set("")
	a.work(f, func(err error) {
		a.busy.Set(false)
		var no *client.Untrusted
		switch {
		case errors.As(err, &no):
			a.untrusted.Set(no.Fingerprint)
			a.changed.Set(a.kept.Fingerprint != "")
			a.stage.Set(Trust)
		case errors.Is(err, client.ErrCode):
			a.needCode.Set(true)
		case err != nil:
			a.problem.Set(err.Error())
			if a.stage.Peek() == Connecting {
				a.stage.Set(Server)
			}
		default:
			done()
		}
	})
}

// start signs in as the last time, or asks for a server.
func (a *App) start() {
	var saved kept
	a.work(func(context.Context) error {
		raw, err := a.host.Vault.Load()
		if err != nil || raw == nil {
			return err
		}
		return json.Unmarshal(raw, &saved)
	}, func(err error) {
		if err != nil || saved.Server == "" {
			a.stage.Set(Server)
			return
		}
		a.kept = saved
		a.address.Set(saved.Server)
		a.email.Set(saved.Email)
		a.connect()
	})
}

// connect finds out how to go on with the server the user named.
func (a *App) connect() {
	address := a.address.Peek()
	if a.kept.Server != address {
		a.kept = kept{Server: address}
	}
	cookies, fingerprint, others := a.kept.Cookies, a.kept.Fingerprint, a.kept.Others
	var (
		c       *client.Client
		needed  bool
		options client.Options
		user    *client.User
	)
	a.step(func(ctx context.Context) (err error) {
		if c, err = client.New(address, fingerprint); err != nil {
			return err
		}
		c.Others(others)
		if options, err = c.Options(ctx); err != nil {
			return err
		}
		if needed, err = c.NeedsSetup(ctx); err != nil || needed || len(cookies) == 0 {
			return err
		}
		c.Restore(cookies)
		user, err = c.User(ctx)
		return err
	}, func() {
		a.client = c
		a.options.Set(options)
		switch {
		case needed:
			a.stage.Set(Setup)
		case user != nil:
			a.enter(*user)
		default:
			a.stage.Set(SignIn)
		}
	})
}

// trust takes the certificate the user was asked about.
func (a *App) trust() {
	a.kept.Fingerprint = a.untrusted.Peek()
	a.stage.Set(Connecting)
	a.connect()
}

func (a *App) setup() {
	c, token, name, email, password := a.client, a.token.Peek(), a.name.Peek(), a.email.Peek(), a.password.Peek()
	a.step(func(ctx context.Context) error { return c.Setup(ctx, token, name, email, password) }, func() {
		a.token.Set("")
		a.signIn()
	})
}

// inDirectory reports whether the user signs in with the LDAP directory.
func (a *App) inDirectory() bool { return a.options.Get().LDAP && a.directory.Get() == 1 }

func (a *App) signIn() {
	c, email, password, code := a.client, a.email.Peek(), a.password.Peek(), a.code.Peek()
	how := c.SignIn
	if ui.Untrack(a.inDirectory) {
		how = c.SignInDirectory
	}
	var user *client.User
	a.step(func(ctx context.Context) (err error) {
		user, err = how(ctx, email, password, code)
		return err
	}, func() { a.enter(*user) })
}

// signInWith signs in at the identity provider of the server.
func (a *App) signInWith() {
	c, provider := a.client, a.options.Peek().SSOID
	var j client.Journey
	a.step(func(ctx context.Context) (err error) {
		j, err = c.StartSSO(ctx, provider)
		return err
	}, func() {
		a.busy.Set(true) // until the user is back
		err := a.host.OpenSignIn(j.Address, j.Arrived, func(address string) {
			a.busy.Set(false)
			if address == "" || a.client != c || a.stage.Peek() != SignIn {
				return
			}
			var user *client.User
			a.step(func(ctx context.Context) (err error) {
				user, err = c.FinishSSO(ctx, j, address)
				return err
			}, func() { a.enter(*user) })
		})
		if err != nil {
			a.busy.Set(false)
			a.problem.Set("The sign-in page did not open: " + err.Error())
		}
	})
}

// enter opens the app for someone who is signed in.
func (a *App) enter(u client.User) {
	a.password.Set("")
	a.code.Set("")
	a.needCode.Set(false)
	if a.last != u.ID { // what somebody else should read
		a.unwarn()
	}
	a.last = u.ID
	a.user.Set(u)
	a.save(a.client.Cookies())
	if u.Enroll {
		a.stage.Set(Enroll)
		return
	}
	a.stage.Set(Main)
	a.follow()
	c := a.client
	var others []string
	a.work(func(ctx context.Context) (err error) { others, err = c.ServerAddresses(ctx); return err }, func(err error) {
		if err != nil || a.client != c || slices.Equal(others, a.kept.Others) {
			return
		}
		c.Others(others)
		a.kept.Others = others
		if a.stage.Peek() == Main {
			a.save(c.Cookies())
		}
	})
}

func (a *App) save(cookies []*client.Cookie) {
	a.kept.Email, a.kept.Cookies = a.email.Peek(), cookies
	if u := a.user.Peek(); u.Email != "" {
		a.kept.Email = u.Email
	}
	raw, err := json.Marshal(a.kept)
	if err != nil {
		return
	}
	a.work(func(context.Context) error { return a.host.Vault.Save(raw) }, func(err error) {
		if err != nil {
			a.notify("The sign-in could not be kept: " + err.Error())
		}
	})
}

// clear forgets what belongs to who is signed in and to the tenant they work in.
// The next one may not see it.
func (a *App) clear() {
	a.Close()
	a.host.CloseWindows()
	a.inventory.Set(nil)
	a.search.Set("")
	a.opened.Set([2]string{})
	a.blocked.Set(nil)
	if v := a.link.Peek(); v != nil {
		a.linkGone(v.Email)
		a.link.Set(nil)
	}
	a.followed, a.cluster = "", ""
	a.page.Set("overview")
}

// leave goes back to the sign-in page. The session is over or given up.
func (a *App) leave(why string) {
	a.client.EndTurn()
	a.stopSending()
	a.lockNotes()
	a.clear()
	a.user.Set(client.User{})
	a.stale.Set("")
	a.save(nil)
	a.problem.Set(why)
	a.stage.Set(SignIn)
	// The ways to sign in may have changed since the app connected.
	c := a.client
	var options client.Options
	a.work(func(ctx context.Context) (err error) { options, err = c.Options(ctx); return err }, func(err error) {
		if err == nil && a.client == c {
			a.options.Set(options)
		}
	})
}

func (a *App) signOut() {
	c := a.client
	a.work(func(ctx context.Context) error { return c.SignOut(ctx) }, func(err error) {
		if err != nil {
			a.leave("You are signed out here, but the server could not be told: " + err.Error())
			return
		}
		a.leave("")
	})
}

// otherServer asks for another address.
func (a *App) otherServer() {
	a.problem.Set("")
	a.needCode.Set(false)
	a.stage.Set(Server)
}

const sessionOver = "Your session has ended. Sign in again."

const readEvery = 30 * time.Second

// follow reads the inventory now, and again when something changes or some time
// has passed.
func (a *App) follow() {
	a.Close()
	a.live, a.stop = context.WithCancel(context.Background())
	ctx, c := a.live, a.client
	a.refresh(false)
	a.host.Go(func() {
		for ctx.Err() == nil {
			_ = c.Events(ctx, "/api/v1/inventory/events", func(e client.Event) {
				if e.Name != "heartbeat" && e.Name != "connected" {
					a.post(func() { a.refresh(false) })
				}
			})
			select {
			case <-ctx.Done():
			case <-time.After(readEvery):
				a.post(func() { a.refresh(false) })
			}
		}
	})
}

// refresh reads the inventory. fresh asks the clusters themselves.
func (a *App) refresh(fresh bool) {
	if a.reading || a.stage.Peek() != Main {
		return
	}
	a.reading = true
	c, live := a.client, a.live
	var got *client.Inventory
	a.work(func(context.Context) (err error) { got, err = c.Inventory(live, fresh); return err }, func(err error) {
		a.reading = false
		switch {
		case live.Err() != nil: // of a sign-in that is over
			a.refresh(false)
		case client.SignedOut(err):
			a.leave(sessionOver)
		case client.Forbidden(err): // such as someone who only has a Kubernetes cluster
			a.stale.Set("")
			a.inventory.Set(&client.Inventory{})
		case err != nil:
			a.stale.Set("The server does not answer: " + err.Error())
		case got != nil:
			a.stale.Set("")
			a.inventory.Set(got)
			a.read.Set(time.Now())
		}
	})
}

// power starts or stops a guest.
func (a *App) power(r Row, action string) {
	a.change(r.Name+" "+said[action], func(ctx context.Context, c *client.Client) error {
		if err := c.Power(ctx, r.ref(), action); err != nil {
			return err
		}
		_ = c.Look(ctx) // only makes the change show sooner
		return nil
	}, func() { a.refresh(false) })
}

var said = map[string]string{
	client.Start: "is starting", client.Shutdown: "is shutting down", client.Reboot: "is restarting", client.Stop: "is being stopped", client.Reset: "is being reset",
}

// Row is a guest with its cluster.
type Row struct {
	client.Guest
	Cluster, ClusterName string
	Marked               bool // a favorite of the user, in the list of guests
}

// key names a row in the whole inventory.
func (r Row) key() [2]string { return [2]string{r.Cluster, r.Kind + "/" + itoa(r.VMID)} }

func (r Row) ref() client.Ref {
	return client.Ref{Cluster: r.Cluster, Kind: r.Kind, Node: r.Node, VMID: r.VMID}
}

func guestsOf(inv *client.Inventory) (out []Row) {
	if inv == nil {
		return nil
	}
	for _, c := range inv.Clusters {
		for _, n := range c.Nodes {
			for _, g := range n.Guests {
				if g.Node == "" {
					g.Node = n.Name
				}
				out = append(out, Row{Guest: g, Cluster: c.ID, ClusterName: c.Name})
			}
		}
	}
	return slices.Clip(out)
}
