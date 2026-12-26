// Command proxcenter is the server. docs/install.md lists its settings.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/atrest"
	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/edge"
	"github.com/fakebizprez/proxcenter-go/backend/migrate"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/backend/standby"
)

// version is the ProxCenter version the server was ported from.
const version = "1.6.0"

// longestEnd is how long the server may take to stop. Docker waits no longer.
const longestEnd = 10 * time.Second

func main() {
	if len(os.Args) == 2 && os.Args[1] == "health" {
		if err := healthy(env("PROXCENTER_LISTEN", edge.DefaultListen)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	again, err := run(log)
	if again {
		restart(log)
	}
	if err != nil {
		log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// restart puts a fresh copy in the place of this process, which stands by.
// Whatever still ran here ends at once, open connections too.
func restart(log *slog.Logger) {
	path, err := os.Executable()
	if err == nil {
		err = syscall.Exec(path, os.Args, os.Environ())
	}
	log.Error("cannot start again", "error", err)
	os.Exit(1)
}

// run is the server until it ends. again says that it should stand by now.
func run(log *slog.Logger) (again bool, err error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	connections, _ := strconv.ParseInt(os.Getenv("PG_POOL_MAX"), 10, 32)
	db, err := database.Open(ctx, os.Getenv("DATABASE_URL"), int32(connections))
	if err != nil {
		return false, err
	}
	defer db.Close()
	own, err := database.Open(ctx, os.Getenv("DATABASE_URL"), 1)
	if err != nil {
		return false, err
	}
	defer own.Close()
	// What says which server is in charge must be there first. An older server may
	// still work on any other database, so that one has to wait for its turn.
	fresh, err := migrate.Fresh(ctx, db)
	if err != nil {
		return false, fmt.Errorf("look at the database: %w", err)
	}
	if fresh {
		if err := migrate.Run(ctx, db, log); err != nil {
			return false, err
		}
	}
	me, err := standby.New(own, log, standby.Config{Getenv: os.Getenv, Version: version})
	if err != nil {
		return false, err
	}
	if err := waitForCharge(ctx, me); err != nil {
		me.Leave()
		if ctx.Err() != nil {
			return false, nil
		}
		return false, err
	}
	over := me.Lead()
	defer me.Leave()
	if err := migrate.Run(ctx, db, log); err != nil {
		return false, err
	}
	if err := seed.Run(ctx, db); err != nil {
		return false, err
	}
	if err := atrest.Start(ctx, db, log, os.Getenv); err != nil {
		return false, err
	}

	handler, err := server.New(server.Config{Getenv: os.Getenv, Version: version}, db, log)
	if err != nil {
		return false, err
	}
	work, stopWork := context.WithCancel(context.Background())
	wait := handler.Run(work, log)
	defer wait()
	defer stopWork()

	defer handler.Close()

	failed, err := handler.Open()
	if err != nil {
		return false, err
	}
	log.Info("ready")

	select {
	case err := <-failed:
		return false, err
	case why := <-over:
		log.Warn("this server is no longer in charge", "why", why)
		if errors.Is(why, standby.ErrLost) {
			restart(log)
		}
		again = true
	case <-ctx.Done():
		stop() // a second signal ends it at once
	}
	time.AfterFunc(longestEnd, func() {
		log.Error("the server took too long to stop")
		if again {
			restart(log)
		}
		os.Exit(1)
	})
	go func() { // it can still be lost while the work ends
		if errors.Is(<-over, standby.ErrLost) {
			restart(log)
		}
	}()
	return again, nil
}

// waitForCharge returns when this server is in charge. Until then it only says
// that it stands by. The port is free again when it returns.
func waitForCharge(ctx context.Context, me *standby.Member) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l, err := net.Listen("tcp", env("PROXCENTER_LISTEN", edge.DefaultListen))
	if err != nil {
		return err
	}
	s := &http.Server{Handler: http.HandlerFunc(standby.Answer), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.Serve(l) }()
	defer func() { _ = s.Close() }()
	return me.Wait(ctx)
}

// healthy asks the server on this computer whether it lives, for the health check
// of a container. One that stands by lives too.
func healthy(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	client := http.Client{Timeout: 4 * time.Second}
	res, err := client.Get("http://" + net.JoinHostPort(host, port) + "/api/health/live")
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
