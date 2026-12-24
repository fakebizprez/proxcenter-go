// Command proxcenter is the Go server that replaces ProxCenter's Node backend
// route by route.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/server"
)

// version is the ProxCenter version the server was ported from.
const version = "1.6.0"

// longestEnd is how long the server may take to stop. Docker waits no longer.
const longestEnd = 10 * time.Second

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	connections, _ := strconv.ParseInt(os.Getenv("PG_POOL_MAX"), 10, 32)
	db, err := database.Open(ctx, os.Getenv("DATABASE_URL"), int32(connections))
	if err != nil {
		return err
	}
	defer db.Close()
	if err := seed.Run(ctx, db); err != nil {
		return err
	}

	node := env("PROXCENTER_NODE_URL", "http://127.0.0.1:3100")
	handler, err := server.New(server.Config{NodeURL: node, Getenv: os.Getenv, Version: version}, db, log)
	if err != nil {
		return err
	}
	work, stopWork := context.WithCancel(context.Background())
	wait := handler.Run(work, log)
	defer wait()
	defer stopWork()

	defer handler.Close()

	failed, err := handler.Open()
	if err != nil {
		return err
	}
	log.Info("listening", "node", node)

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
		stop() // a second signal ends it at once
		time.AfterFunc(longestEnd, func() {
			log.Error("the server took too long to stop")
			os.Exit(1)
		})
		return nil
	}
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
