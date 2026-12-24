// Package platform tells how the installation itself is doing: whether it is
// set up, its load, its database and whether there is a new version.
//
// Intended differences from Node: there is no license check, and Go has no
// orchestrator, so the answers are those Node gives without one. The service
// called "frontend" is the Go server.
package platform

import (
	"context"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes and the job that measures the load.
func Register(k *api.Kit) {
	s := &status{started: time.Now(), history: &history{}}
	k.Background(func(ctx context.Context) { s.history.run(ctx, func() *host { return readHost("/proc") }) })
	k.Path("/api/v1/app/status", map[string]api.Route{"GET": {Do: appStatus, Public: "the sign-in page asks whether to show the first setup", NoKeys: true}})
	k.Path("/api/v1/system/status", map[string]api.Route{"GET": {Do: s.get}})
	k.Path("/api/v1/system/status/history", map[string]api.Route{"GET": {Do: s.getHistory}})
	releases := &releases{url: "https://api.github.com/repos/adminsyspro/proxcenter-ui/releases/latest", now: time.Now}
	k.Path("/api/v1/version/check", map[string]api.Route{"GET": {Do: releases.check}})
}

type setup struct {
	Required  bool `json:"setupRequired"`
	Connected bool `json:"connectionsConfigured"`
}

// appStatus answers everyone. As in Node, any trouble looks like a new
// installation. It gives nothing away, and the setup itself checks again.
func appStatus(c *api.Call) error {
	var out setup
	tenant := "default"
	u, err := c.Sessions.User(c.R)
	if err == nil {
		tenant = u.Tenant
	} else if session.SignedOut(err) {
		err = nil
	}
	if err == nil {
		err = c.DB.QueryRow(c.Context(), `SELECT NOT EXISTS (SELECT 1 FROM users),
			EXISTS (SELECT 1 FROM "Connection" WHERE tenant_id = $1) OR EXISTS (SELECT 1 FROM vdcs WHERE tenant_id = $1 AND enabled)`, tenant).Scan(&out.Required, &out.Connected)
	}
	if err != nil {
		c.Log.Error("cannot read the state of the setup", "error", err)
		out = setup{Required: true}
	}
	return c.JSON(http.StatusOK, out)
}

type service struct {
	ID          string   `json:"id"`
	State       string   `json:"state"`
	Version     *string  `json:"version"`
	Uptime      *int64   `json:"uptimeSeconds"`
	CPU         *float64 `json:"cpuPercent"`
	Memory      *uint64  `json:"memoryBytes"`
	MemoryLimit *uint64  `json:"memoryLimitBytes"`
	Reason      *string  `json:"reason"`
}

type status struct {
	started time.Time
	meter   meter
	history *history
}

// get answers with everything that can be read. A part that cannot is null.
func (s *status) get(c *api.Call) error {
	if err := c.ProviderAdmin(settings.Permission); err != nil {
		return err
	}
	db, err := readDatabase(c.Context(), c.DB)
	if err != nil {
		c.Log.Error("cannot read the state of the database", "error", err)
	}
	now := time.Now()
	self := readServer(c.Tokens.Version, c.Getenv("NEXT_PUBLIC_GIT_SHA"), now.Sub(s.started))
	inside := readContainer("/sys/fs/cgroup")
	server := service{ID: "frontend", State: "up", Version: &self.Version, Uptime: &self.Uptime, Memory: &self.Memory}
	if inside != nil {
		inside.CPU = s.meter.observe(inside.used, now)
		server.CPU, server.Memory = inside.CPU, &inside.Memory
		if inside.MemoryLimit > 0 {
			server.MemoryLimit = &inside.MemoryLimit
		}
	}
	unreachable := "unreachable"
	database, overall := service{ID: "database", State: "down", Reason: &unreachable}, "down"
	if db != nil {
		up := max(0, int64(now.Sub(db.Started.Time).Seconds()))
		database, overall = service{ID: "database", State: "up", Version: &db.Version, Uptime: &up}, "up"
	}
	dir := c.Getenv("PROXCENTER_DATA_DIR")
	if dir == "" {
		dir = "data"
	}
	return c.JSON(http.StatusOK, struct {
		Generated    web.Time      `json:"generatedAt"`
		Edition      string        `json:"edition"`
		Overall      string        `json:"overall"`
		Services     []service     `json:"services"`
		Server       process       `json:"frontend"`
		Container    *container    `json:"container"`
		Host         *host         `json:"host"`
		Disks        []disk        `json:"disks"`
		Database     *databaseInfo `json:"database"`
		Orchestrator any           `json:"orchestrator"`
		HA           any           `json:"ha"`
		Offline      bool          `json:"offline"`
	}{web.Time{Time: now}, "community", overall, []service{server, database}, self, inside, readHost("/proc"), readDisks(dir), db, nil, nil, offline(c.Getenv)})
}
