// Package syslog sends the audit log to the collectors a super admin of the
// provider has set up.
//
// Go sends the rows Go writes, and Node those Node writes. Node never sends a
// row of Go: its relay of rows written by others takes only those marked
// "orchestrator", and Go marks its rows "app".
//
// Intended differences from Node: there is no license check, and the counters
// are of what Go has sent. A collector whose certificate names its host only
// in the old common name field is refused.
package syslog

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

const (
	settingKey      = "syslog_destinations"
	maxDestinations = 20
)

type destination struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Enabled    bool        `json:"enabled"`
	Host       string      `json:"host"`
	Port       int         `json:"port"`
	Transport  string      `json:"transport"`
	Format     string      `json:"format"`
	Framing    string      `json:"framing"`
	Facility   int         `json:"facility"`
	Hostname   string      `json:"hostname"`
	Categories []string    `json:"categories"` // none means all
	TLS        tlsSettings `json:"tls"`
}

type tlsSettings struct {
	Verify     bool   `json:"verify"`
	CA         string `json:"ca"`
	ServerName string `json:"serverName"`
}

// categories are those of the audit log that a destination can ask for.
var categories = []string{"auth", "users", "connections", "vms", "containers", "nodes", "storage", "backups", "settings", "system", "security", "templates",
	"migration", "admin", "sdn", "api_tokens", "firewall", "ha", "cluster", "automation", "replication", "alerts"}

var printable = regexp.MustCompile(`^[\x21-\x7e]*$`)

func destinationForm(id s.Type) s.Type {
	field := func(name string, t s.Type) s.Field { return s.Field{Name: name, Type: t} }
	text := func(limit int) s.Type { return s.String().Trim().Min(1).Max(limit) }
	return s.Object(
		field("id", id), field("name", text(64)), field("enabled", s.Bool().Default(true)), field("host", text(253)), field("port", s.Int(1, 65535)),
		field("transport", s.Enum("udp", "tcp", "tls")), field("format", s.Enum("rfc5424", "rfc3164", "cef").Default("rfc5424")),
		field("framing", s.Enum("newline", "octet-counting").Default("newline")), field("facility", s.Int(0, 23).Default(13.0)),
		field("hostname", s.String().Trim().Max(255).Pattern(`/^[\x21-\x7e]*$/`, printable.MatchString, "Printable characters only, no space").Default("")),
		field("categories", s.ListOf(s.Enum(categories...), len(categories)).Default([]any{})),
		field("tls", s.Object(field("verify", s.Bool().Default(true)), field("ca", s.String().Max(65536).Default("")), field("serverName", s.String().Trim().Max(253).Default(""))).
			Default(map[string]any{"verify": true, "ca": "", "serverName": ""})),
	)
}

var (
	storedForm = destinationForm(s.String().Trim().Min(1).Max(64))
	sentForm   = destinationForm(s.String().Trim().Max(64).Optional()) // a new one has no id yet
	configForm = s.Object(s.Field{Name: "version", Type: s.One().Default(1.0)}, s.Field{Name: "destinations", Type: s.ListOf(storedForm, maxDestinations).Default([]any{})})
	putForm    = s.Object(s.Field{Name: "destinations", Type: s.ListOf(sentForm, maxDestinations)})
)

type config struct {
	Version      int           `json:"version"`
	Destinations []destination `json:"destinations"`
}

// forwarder sends rows to the destinations.
type forwarder struct {
	db   settings.Querier
	log  *slog.Logger
	from source
	rows chan audit.Row
	lost atomic.Int64 // rows no destination got, since the last warning

	mu      sync.Mutex
	life    context.Context // of the connections. Nil until run starts
	config  config
	loaded  time.Time
	senders map[string]*sender
	warned  time.Time
}

// configFor is how long a change made elsewhere takes to be seen.
const configFor = 30 * time.Second

// Register adds the routes and starts sending what is written to the audit
// log.
func Register(k *api.Kit) {
	f := newForwarder(k.DB, k.Log, source{defaultHost(machine(), k.Getenv), os.Getpid(), k.Tokens.Version})
	k.Audit.Forward = f.forward
	k.Background(f.run)
	k.Path("/api/v1/settings/syslog", map[string]api.Route{
		"GET": {Do: f.get},
		"PUT": {Do: f.put, Audit: &audit.Route{Category: "settings", ResourceType: "syslog"}},
	})
	k.Path("/api/v1/settings/syslog/test", map[string]api.Route{"POST": {Do: f.test, NoAudit: "Sends a test message to a syslog destination"}})
}

func newForwarder(db settings.Querier, log *slog.Logger, from source) *forwarder {
	return &forwarder{db: db, log: log, from: from, rows: make(chan audit.Row, maxQueue), senders: map[string]*sender{}}
}

func machine() string {
	name, _ := os.Hostname()
	return name
}

var containerID = regexp.MustCompile(`^[0-9a-f]{12}$`)

// defaultHost is how the server names itself. In a container the name of the
// machine is a number that changes, so the public address is used instead.
func defaultHost(machine string, getenv func(string) string) string {
	if !containerID.MatchString(machine) {
		return machine
	}
	for _, setting := range []string{"APP_URL", "NEXTAUTH_URL"} {
		u, err := url.Parse(getenv(setting))
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host != "" && !slices.Contains([]string{"localhost", "127.0.0.1", "::1", "0.0.0.0", "::"}, host) {
			return host
		}
	}
	return machine
}

// forward takes a row and never waits.
func (f *forwarder) forward(row audit.Row) {
	select {
	case f.rows <- row:
	default:
		f.lost.Add(1)
	}
}

// run sends rows until ctx ends.
func (f *forwarder) run(ctx context.Context) {
	f.mu.Lock()
	f.life = ctx
	f.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case row := <-f.rows:
			f.deliver(ctx, row)
		}
	}
}

func (f *forwarder) deliver(ctx context.Context, row audit.Row) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.loaded) > configFor {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := f.load(ctx, f.db); err != nil {
			f.lost.Add(1)
			f.warn("cannot read the syslog destinations", "error", err)
			return
		}
	}
	if f.lost.Load() > 0 {
		f.warn("audit rows did not reach syslog")
	}
	for _, d := range f.config.Destinations {
		if d.Enabled && (len(d.Categories) == 0 || slices.Contains(d.Categories, row.Category)) {
			f.sender(d).send(format(row, d, f.as(d)))
		}
	}
}

// warn logs a problem at most every five minutes.
func (f *forwarder) warn(message string, args ...any) {
	if time.Since(f.warned) > 5*time.Minute {
		f.log.Warn(message, append(args, "lost", f.lost.Swap(0))...)
		f.warned = time.Now()
	}
}

// as is how the server names itself to a destination.
func (f *forwarder) as(d destination) source {
	from := f.from
	if d.Hostname != "" {
		from.host = d.Hostname
	}
	return from
}

// load reads the destinations. Damaged settings count as none.
func (f *forwarder) load(ctx context.Context, db settings.Querier) error {
	saved, _, err := settings.Get(ctx, db, settingKey, "default")
	if err != nil {
		return err
	}
	f.config = parse(saved)
	f.loaded = time.Now()
	return nil
}

// Configured reports whether any destination is enabled.
func Configured(ctx context.Context, db settings.Querier) (bool, error) {
	saved, _, err := settings.Get(ctx, db, settingKey, "default")
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(parse(saved).Destinations, func(d destination) bool { return d.Enabled }), nil
}

func parse(saved any) config {
	c := config{Version: 1, Destinations: []destination{}}
	if saved == nil {
		return c
	}
	var stored config
	if issues, err := configForm.Decode(saved, &stored); err != nil || len(issues) > 0 {
		return c
	}
	return stored
}

// sender returns the connection of a destination. A change of anything but the
// address keeps it open.
func (f *forwarder) sender(d destination) *sender {
	if old := f.senders[d.ID]; old != nil {
		if old.to.Host == d.Host && old.to.Port == d.Port && old.to.Transport == d.Transport && old.to.Framing == d.Framing && old.to.TLS == d.TLS {
			return old
		}
		old.cancel()
	}
	f.senders[d.ID] = newSender(f.life, d)
	return f.senders[d.ID]
}

type answer struct {
	Destinations []destination       `json:"destinations"`
	Status       map[string]counters `json:"status"`
	Limits       map[string]int      `json:"limits"`
	Hostname     string              `json:"defaultHostname"`
}

func (f *forwarder) answer() answer {
	status := map[string]counters{}
	for id, s := range f.senders {
		status[id] = s.status()
	}
	return answer{f.config.Destinations, status, map[string]int{"maxDestinations": maxDestinations}, f.from.host}
}

func (f *forwarder) get(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	out, err := f.reload(c.Context())
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, out)
}

func (f *forwarder) reload(ctx context.Context) (answer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.load(ctx, f.db); err != nil {
		return answer{}, err
	}
	return f.answer(), nil
}

// read reads a body of a form into v.
func read(c *api.Call, form s.Type, v any, message string) error {
	body, err := settings.Body(c)
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	issues, err := form.Decode(body, v)
	if len(issues) > 0 {
		return settings.Invalid(message, issues)
	}
	return err
}

func (f *forwarder) put(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	var sent config
	if err := read(c, putForm, &sent, "Invalid destinations"); err != nil {
		return err
	}
	after := config{Version: 1, Destinations: sent.Destinations}
	seen := map[string]bool{"": true}
	for i := range after.Destinations {
		d := &after.Destinations[i]
		for seen[d.ID] {
			d.ID = settings.NewNanoid()
		}
		seen[d.ID] = true
	}
	out, err := f.save(c, after)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, out)
}

// save stores the destinations. The lock ends before the answer is sent, so
// that a slow reader does not hold up the rows.
func (f *forwarder) save(c *api.Call, after config) (answer, error) {
	// The row about the change goes to the new destinations: it waits for this
	// lock.
	f.mu.Lock()
	defer f.mu.Unlock()
	err := c.Tx(func(tx pgx.Tx) error {
		if err := settings.Lock(c.Context(), tx, settingKey, "default"); err != nil {
			return err
		}
		saved, _, err := settings.Get(c.Context(), tx, settingKey, "default")
		if err != nil {
			return err
		}
		if err := settings.Set(c.Context(), tx, settingKey, "default", after); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "update", Category: "settings", ResourceType: settingKey, ResourceID: settingKey, ResourceName: "Syslog destinations",
			Details: map[string]any{"before": summarize(parse(saved)), "after": summarize(after)}})
		return err
	})
	if err != nil {
		return answer{}, err
	}
	f.config, f.loaded = after, time.Now()
	for id, s := range f.senders {
		if !slices.ContainsFunc(after.Destinations, func(d destination) bool { return d.ID == id && d.Enabled }) {
			s.cancel()
			delete(f.senders, id)
		}
	}
	return f.answer(), nil
}

// summarize is what the audit log keeps: everything but the certificates.
func summarize(c config) []map[string]any {
	out := make([]map[string]any, len(c.Destinations))
	for i, d := range c.Destinations {
		out[i] = map[string]any{"id": d.ID, "name": d.Name, "enabled": d.Enabled, "host": d.Host, "port": d.Port, "transport": d.Transport, "format": d.Format,
			"framing": d.Framing, "facility": d.Facility, "hostname": d.Hostname, "categories": d.Categories, "tlsVerify": d.TLS.Verify}
	}
	return out
}

// test sends one line to a destination, which need not be saved.
func (f *forwarder) test(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	var d destination
	if err := read(c, sentForm, &d, "Invalid destination"); err != nil {
		return err
	}
	if d.ID == "" {
		d.ID = "test"
	}
	out := struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error,omitempty"`
		Message string `json:"message"`
	}{Message: format(testRow(d, c.Caller.UserID, c.Caller.Email, time.Now()), d, f.as(d))}
	if err := sendOnce(c.Context(), d, out.Message); err != nil {
		out.Error = err.Error()
	} else {
		out.OK = true
	}
	return c.JSON(http.StatusOK, out)
}

func jsonText(s string) string {
	raw, _ := json.Marshal(s) // text never fails
	return string(raw)
}
