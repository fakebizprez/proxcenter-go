// Package server puts the parts of the Go server together.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/edge"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/session"
)

// Config has the settings of the server.
type Config struct {
	// Getenv reads the settings, such as os.Getenv.
	Getenv  func(string) string
	Version string
}

// Server is the Go server. As a handler, it answers plain HTTP.
type Server struct {
	http.Handler
	*edge.Edge
	kit *api.Kit
}

// New returns the server. Run it before it gets requests.
func New(c Config, db *pgxpool.Pool, log *slog.Logger) (*Server, error) {
	if err := checkEnvironment(c.Getenv); err != nil {
		return nil, err
	}
	front := gateway.New(http.HandlerFunc(rest))
	sessions, err := session.New(db, log, session.Config{
		Secret:    c.Getenv("NEXTAUTH_SECRET"),
		PublicURL: c.Getenv("NEXTAUTH_URL"),
		Idle:      seconds(c.Getenv("SESSION_IDLE_TIMEOUT")),
		Absolute:  seconds(c.Getenv("SESSION_ABSOLUTE_TIMEOUT")),
	})
	if err != nil {
		return nil, err
	}
	keys, err := keyring.New(db, log, c.Getenv)
	if err != nil {
		return nil, err
	}
	kit, err := api.New(api.Config{DB: db, Log: log, Keys: keys, Sessions: sessions, Front: front, Getenv: c.Getenv, Version: c.Version})
	if err != nil {
		return nil, err
	}
	for _, register := range routes {
		register(kit)
	}
	if left := kit.Tokens.Unserved(); left != nil {
		panic(fmt.Sprintf("server: no route takes the token entries %q", left))
	}
	e := listeners(kit)
	return &Server{Handler: e.Plain(), Edge: e, kit: kit}, nil
}

// Kit is what the routes are built on. Tests reach stand-ins through it.
func (s *Server) Kit() *api.Kit { return s.kit }

// Run does the background work until ctx ends. It returns once the stored
// secrets were read for the first time, or could not be: then the
// routes answer 503 until they can. wait returns when the work has
// stopped.
func (s *Server) Run(ctx context.Context, log *slog.Logger) (wait func()) {
	if err := s.kit.Keys.Refresh(ctx); err != nil {
		log.Error("cannot read the stored keys", "error", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { s.kit.Keys.Run(ctx) })
	wg.Go(func() { s.kit.Run(ctx) })
	return wg.Wait
}

// seconds reads a duration in seconds. It is zero, which means the default,
// when the setting is missing or not a positive number.
func seconds(setting string) time.Duration {
	n, err := strconv.ParseFloat(setting, 64)
	if err != nil || n <= 0 || n > 1e9 {
		return 0
	}
	return time.Duration(n * float64(time.Second))
}

// checkEnvironment refuses settings that mean something else than the server does.
func checkEnvironment(get func(string) string) error {
	if strings.EqualFold(get("DEMO_MODE"), "true") {
		return errors.New("DEMO_MODE: demo mode was dropped")
	}
	return nil
}
