package settings

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// page is a setting of the provider as a whole, checked against a schema.
type page struct {
	key  string
	form s.Type
	// kind and title name the setting in the audit log.
	kind, title string
	read, write func(*api.Call) error
	// more adds to the answer, when set.
	more func(*api.Call, any) (any, error)
}

func providerSettings(c *api.Call) error { return c.ProviderAdmin(Permission) }

const (
	mib = 1 << 20
	gib = 1 << 30
	tib = 1 << 40
)

var driveLetter = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

func is(ok func(string) bool) func(any) bool { return func(v any) bool { return ok(v.(string)) } }

// fileRestore is read by everyone who restores files of a guest.
var fileRestore = page{
	key: "guest_file_restore", kind: "guest_file_restore_settings", title: "Guest file restore settings",
	read: func(*api.Call) error { return nil }, write: ProviderSuperAdmin,
	form: s.Object(
		s.Field{Name: "agentEnabled", Type: s.Bool().Default(true)},
		s.Field{Name: "sshEnabled", Type: s.Bool().Default(true)},
		s.Field{Name: "agentMaxBytes", Type: s.Int(mib, 64*gib).Default(gib)},
		s.Field{Name: "agentParallelWrites", Type: s.Int(1, 16).Default(4)},
		s.Field{Name: "defaultConflict", Type: s.Enum("keep", "overwrite", "skip").Default("keep")},
		s.Field{Name: "restoredPrefix", Type: s.String().Min(1).Max(32).
			Refine(is(func(v string) bool { return !strings.ContainsAny(v, `\/`) }), "The prefix cannot contain a path separator").Default("RESTORED-")},
		s.Field{Name: "defaultCustomDirLinux", Type: s.String().Min(1).Max(1024).
			Refine(is(func(v string) bool { return v == "~" || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, "/") }), "Must be an absolute path or start with ~/").
			Default("~/proxcenter-restore")},
		s.Field{Name: "defaultCustomDirWindows", Type: s.String().Min(1).Max(1024).
			Refine(is(driveLetter.MatchString), `Must start with a drive letter, e.g. C:\`).Default(`C:\ProxCenter-Restore`)},
		s.Field{Name: "sshConnectTimeoutSec", Type: s.Int(5, 120).Default(20)},
		s.Field{Name: "maxConcurrentJobs", Type: s.Int(1, 20).Default(3)},
		s.Field{Name: "jobRetentionDays", Type: s.Int(1, 365).Default(30)},
		s.Field{Name: "spoolDir", Type: s.String().Trim().Max(1024).
			Refine(is(func(v string) bool { return v == "" || strings.HasPrefix(v, "/") }), "Must be an absolute path").Default("")},
		s.Field{Name: "spoolMinFreeBytes", Type: s.Int(0, tib).Default(2 * gib)},
		s.Field{Name: "sourceStallTimeoutSec", Type: s.Int(10, 3600).Default(120)},
	),
}

// GuestRestore are the settings of file restores into a guest.
type GuestRestore struct {
	Agent          bool   `json:"agentEnabled"`
	SSH            bool   `json:"sshEnabled"`
	AgentMost      int64  `json:"agentMaxBytes"` // bytes of one job
	AgentParallel  int    `json:"agentParallelWrites"`
	Conflict       string `json:"defaultConflict"`
	Prefix         string `json:"restoredPrefix"`
	FolderLinux    string `json:"defaultCustomDirLinux"`
	FolderWindows  string `json:"defaultCustomDirWindows"`
	ConnectSeconds int    `json:"sshConnectTimeoutSec"`
	Jobs           int    `json:"maxConcurrentJobs"`
	KeepDays       int    `json:"jobRetentionDays"`
	Spool          string `json:"spoolDir"` // empty for the usual temporary folder
	SpoolFree      int64  `json:"spoolMinFreeBytes"`
	StallSeconds   int    `json:"sourceStallTimeoutSec"`
}

// LoadGuestRestore reads the settings of file restores.
func LoadGuestRestore(ctx context.Context, db Querier) (g GuestRestore, err error) {
	v, err := fileRestore.load(ctx, db)
	if err != nil {
		return g, err
	}
	raw, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(raw, &g)
	}
	return g, err
}

// vdcMoves bounds the moves of guests between virtual datacenters.
var vdcMoves = page{
	key: "vdc.moves", kind: "vdc_move_settings", title: "vDC move settings", read: providerSettings, write: providerSettings,
	form: s.Object(
		s.Field{Name: "tenantSelfService", Type: s.Bool().Default(true)},
		s.Field{Name: "maxConcurrentPerTenant", Type: s.Int(1, 10).Default(1)},
		s.Field{Name: "bwlimitMiBps", Type: s.Int(0, 100_000).Default(0)},
	),
}

// usageHistory says how often the use of virtual datacenters is measured. Node
// still measures it.
var usageHistory = page{
	key: "vdc.usageHistory", kind: "vdc_usage_history_settings", title: "vDC usage history settings", read: providerSettings, write: providerSettings,
	form: s.Object(
		s.Field{Name: "enabled", Type: s.Bool().Default(true)},
		s.Field{Name: "intervalMinutes", Type: s.Int(1, 1440).Default(15)},
		s.Field{Name: "retentionDays", Type: s.Int(1, 3650).Default(400)},
	),
	more: func(c *api.Call, saved any) (any, error) {
		var status struct {
			Samples int       `json:"samples"`
			Last    *web.Time `json:"lastSampledAt"`
			Active  bool      `json:"samplerActive"`
		}
		err := c.DB.QueryRow(c.Context(), `SELECT count(*), max(sampled_at), EXISTS (SELECT 1 FROM scheduler_leases WHERE name = 'vdc-usage-sampler' AND expires_at > $1)
			FROM vdc_usage_history`, time.Now().UTC()).Scan(&status.Samples, &status.Last, &status.Active)
		return struct {
			data
			Status any `json:"status"`
		}{data{saved}, status}, err
	},
}

// load returns the stored setting, or the defaults when it is damaged.
func (p page) load(ctx context.Context, db Querier) (any, error) {
	saved, _, err := Get(ctx, db, p.key, authz.DefaultTenant)
	if err != nil {
		return nil, err
	}
	if saved != nil {
		if v, issues := p.form.Parse(saved); len(issues) == 0 {
			return v, nil
		}
	}
	v, _ := p.form.Parse(map[string]any{})
	return v, nil
}

func (p page) answer(c *api.Call, saved any) error {
	if p.more == nil {
		return c.JSON(http.StatusOK, data{saved})
	}
	body, err := p.more(c, saved)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body)
}

func (p page) get(c *api.Call) error {
	if err := p.read(c); err != nil {
		return err
	}
	saved, err := p.load(c.Context(), c.DB)
	if err != nil {
		return err
	}
	return p.answer(c, saved)
}

func (p page) put(c *api.Call) error {
	if err := p.write(c); err != nil {
		return err
	}
	body, err := Body(c)
	if err != nil {
		return api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	after, issues := p.form.Parse(body)
	if len(issues) > 0 {
		return Invalid("Invalid settings", issues)
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := Lock(c.Context(), tx, p.key, authz.DefaultTenant); err != nil {
			return err
		}
		before, err := p.load(c.Context(), tx)
		if err != nil {
			return err
		}
		if err := Set(c.Context(), tx, p.key, authz.DefaultTenant, after); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "update", Category: "settings", ResourceType: p.kind, ResourceID: p.kind, ResourceName: p.title,
			Details: map[string]any{"before": before, "after": after}})
		return err
	})
	if err != nil {
		return err
	}
	return p.answer(c, after)
}

// Invalid refuses a body with the list of what is wrong with it.
func Invalid(message string, issues []s.Issue) error {
	return &api.Refusal{Status: http.StatusBadRequest, Body: struct {
		Error  string    `json:"error"`
		Issues []s.Short `json:"issues"`
	}{message, s.Shorten(issues)}}
}
