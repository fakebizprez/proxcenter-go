// Package server puts the parts of the Go server together.
package server

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/favorites"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Config has the settings of the server.
type Config struct {
	NodeURL string
	AppURL  string // APP_URL
	Session session.Config
}

type signedHandler = func(http.ResponseWriter, *http.Request, session.User)

// New returns the handler for every request.
func New(c Config, db *pgxpool.Pool, log *slog.Logger) (http.Handler, error) {
	front, err := gateway.New(c.NodeURL, log)
	if err != nil {
		return nil, err
	}
	sessions, err := session.New(db, log, c.Session)
	if err != nil {
		return nil, err
	}
	// route takes over a path. GET also answers HEAD.
	route := func(path string, methods map[string]signedHandler) {
		var allowed []string
		handlers := map[string]http.Handler{}
		for method, h := range methods {
			allowed = append(allowed, method)
			handlers[method] = sessions.Signed(h)
			if method == http.MethodGet {
				allowed = append(allowed, http.MethodHead)
				handlers[http.MethodHead] = handlers[method]
			}
		}
		allowed = append(allowed, http.MethodOptions)
		slices.Sort(allowed)
		other := sessions.HasCookie(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions {
				w.Header().Set("Allow", strings.Join(allowed, ", "))
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		}))
		front.HandlePath(path, web.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if h := handlers[r.Method]; h != nil {
				h.ServeHTTP(w, r)
				return
			}
			other.ServeHTTP(w, r)
		}), log, c.Session.PublicURL, c.AppURL))
	}

	f := &favorites.Handler{DB: db, Log: log}
	route(favorites.Path, map[string]signedHandler{"GET": f.List, "POST": f.Add, "DELETE": f.Remove})
	return front, nil
}

// CheckEnvironment refuses settings whose behavior Go does not have yet.
func CheckEnvironment(get func(string) string) error {
	if get("HA_ENABLED") == "true" && get("HA_REDIRECT_DISABLED") != "true" && get("VIP") != "" {
		return errors.New("HA_ENABLED: Go cannot redirect to the shared address yet, set HA_REDIRECT_DISABLED=true")
	}
	if strings.EqualFold(get("DEMO_MODE"), "true") {
		return errors.New("DEMO_MODE: demo mode was dropped")
	}
	return nil
}
