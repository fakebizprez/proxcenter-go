// Command proxcenter is the Go server that replaces ProxCenter's Node backend
// route by route.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/edge"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/backend/standby"
)

// version is the ProxCenter version the server was ported from.
const version = "1.6.0"

// longestEnd is how long the server may take to stop. Docker waits no longer.
const longestEnd = 10 * time.Second

func main() {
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
	if err := seed.Run(ctx, db); err != nil {
		return false, err
	}

	node := env("PROXCENTER_NODE_URL", "http://127.0.0.1:3100")
	handler, err := server.New(server.Config{NodeURL: node, Getenv: os.Getenv, Version: version}, db, log)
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
	log.Info("listening", "node", node)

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

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
