// Command proxcenter is the Go server that replaces ProxCenter's Node backend
// route by route.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/backend/session"
)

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

	if err := server.CheckEnvironment(os.Getenv); err != nil {
		return err
	}
	connections, _ := strconv.ParseInt(os.Getenv("PG_POOL_MAX"), 10, 32)
	db, err := database.Open(ctx, os.Getenv("DATABASE_URL"), int32(connections))
	if err != nil {
		return err
	}
	defer db.Close()

	node := env("PROXCENTER_NODE_URL", "http://127.0.0.1:3100")
	handler, err := server.New(server.Config{
		NodeURL: node,
		AppURL:  os.Getenv("APP_URL"),
		Session: session.Config{
			Secret:    os.Getenv("NEXTAUTH_SECRET"),
			PublicURL: os.Getenv("NEXTAUTH_URL"),
			Idle:      seconds("SESSION_IDLE_TIMEOUT"),
			Absolute:  seconds("SESSION_ABSOLUTE_TIMEOUT"),
		},
	}, db, log)
	if err != nil {
		return err
	}
	front := &http.Server{
		Addr:              env("PROXCENTER_LISTEN", "127.0.0.1:3000"),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	failed := make(chan error, 1)
	go func() { failed <- front.ListenAndServe() }()
	log.Info("listening", "address", front.Addr, "node", node)

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Consoles and live streams never end by themselves, so stop waiting.
	shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := front.Shutdown(shutdown); errors.Is(err, context.DeadlineExceeded) {
		return front.Close()
	} else if err != nil {
		return err
	}
	return nil
}

// seconds reads a duration in seconds. It is zero, which means the default,
// when the setting is missing or not a positive number.
func seconds(name string) time.Duration {
	n, err := strconv.ParseFloat(os.Getenv(name), 64)
	if err != nil || n <= 0 || n > 1e9 {
		return 0
	}
	return time.Duration(n * float64(time.Second))
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
