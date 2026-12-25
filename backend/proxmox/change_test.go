package proxmox

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

// Whoever keeps the answer of a request must know whether it changed something.
func TestOnChange(t *testing.T) {
	text := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) }
	}
	for name, tt := range map[string]struct {
		method      string
		usual, peer http.HandlerFunc // nil refuses the connection
		want        int32
	}{
		"a read":                          {"GET", ok, ok, 0},
		"a read without an answer":        {"GET", reset, reset, 0},
		"done":                            {"POST", ok, ok, 1},
		"deleted":                         {"DELETE", ok, ok, 1},
		"done, but no JSON":               {"POST", text("<html>"), ok, 1},
		"done, but nothing in it":         {"PUT", text("null"), ok, 1},
		"refused":                         {"POST", status(500), ok, 0},
		"not allowed":                     {"POST", status(403), ok, 0},
		"the connection broke":            {"POST", reset, ok, 1},
		"no answer in time":               {"POST", stuck, ok, 1},
		"a proxy reached no node":         {"POST", status(595), ok, 0},
		"a proxy got no answer":           {"POST", status(596), ok, 1},
		"another node did it":             {"POST", nil, ok, 1},
		"another node refused":            {"POST", nil, status(500), 0},
		"another node gave no answer":     {"POST", nil, aliveBut(reset), 1},
		"no node was there to hear it":    {"POST", nil, nil, 0},
		"a node was not there to be read": {"GET", nil, ok, 0},
	} {
		k := newCluster(t)
		for ip, h := range map[string]http.HandlerFunc{"10.0.0.1": tt.usual, "10.0.0.2": tt.peer} {
			if h != nil {
				k.up(t, ip, h)
			}
		}
		var told atomic.Int32
		ctx := OnChange(t.Context(), func() { told.Add(1) })
		_, _ = k.PVE(ctx, k.conn, Request{Method: tt.method, Path: "/nodes"})
		if got := told.Load(); got != tt.want {
			t.Errorf("%s: told %d times, want %d", name, got, tt.want)
		}
	}
}

// A Backup Server is changed too, and work that goes on after the request still
// has its context.
func TestOnChangeElsewhere(t *testing.T) {
	k := newCluster(t)
	k.up(t, "10.0.0.1", ok)
	var told atomic.Int32
	ctx, cancel := context.WithCancel(OnChange(t.Context(), func() { told.Add(1) }))
	cancel()
	if _, err := k.PBS(context.WithoutCancel(ctx), k.conn, Request{Method: "DELETE", Path: "/x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.PBS(ctx, k.conn, Request{Method: "DELETE", Path: "/x"}); err == nil {
		t.Error("sent for a caller who left")
	}
	if _, err := k.PBS(t.Context(), k.conn, Request{Method: "DELETE", Path: "/x"}); err != nil { // nobody listens
		t.Fatal(err)
	}
	if got := told.Load(); got != 1 {
		t.Errorf("told %d times", got)
	}
}
