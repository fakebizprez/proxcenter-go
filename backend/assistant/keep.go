package assistant

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const mostKept = 1000

// readings keeps what Proxmox answered for a while, so that a model which asks
// the same twice does not make Proxmox work twice. Calls that come together
// share one read.
type readings struct {
	mu  sync.Mutex
	all map[string]*reading
}

type reading struct {
	at    time.Time
	done  chan struct{}
	value json.RawMessage
	err   error
}

// get returns what is kept under a key, or reads it. before may refuse a read.
func (r *readings) get(ctx context.Context, key string, fresh time.Duration, before func() error, read func(context.Context) (json.RawMessage, error)) (json.RawMessage, error) {
	r.mu.Lock()
	had := r.all[key]
	if had == nil || time.Since(had.at) >= fresh {
		if before != nil {
			if err := before(); err != nil {
				r.mu.Unlock()
				return nil, err
			}
		}
		if r.all == nil || len(r.all) >= mostKept {
			r.all = map[string]*reading{}
		}
		now := &reading{at: time.Now(), done: make(chan struct{})}
		r.all[key], had = now, now
		go func() {
			defer close(now.done)
			// Others may wait for it when whoever asked first has left.
			now.value, now.err = read(context.WithoutCancel(ctx))
			if now.err != nil {
				r.mu.Lock()
				if r.all[key] == now {
					delete(r.all, key)
				}
				r.mu.Unlock()
			}
		}()
	}
	r.mu.Unlock()
	select {
	case <-had.done:
		return had.value, had.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// read asks Proxmox, or takes what is kept. The tenant is a part of the key.
func (q *question) read(conn, path string, fresh time.Duration) (any, error) {
	return q.readWith(conn, path, fresh, nil)
}

func (q *question) readWith(conn, path string, fresh time.Duration, before func() error) (any, error) {
	raw, err := q.a.kept.get(q.Context(), q.Caller.Tenant+"|"+conn+"|"+path, fresh, before, func(ctx context.Context) (json.RawMessage, error) {
		to, err := q.PVE(conn)
		if err != nil {
			return nil, err
		}
		return q.Proxmox.PVE(ctx, to, proxmox.Request{Path: path})
	})
	if err != nil || raw == nil {
		return nil, err
	}
	var v any
	err = json.Unmarshal(raw, &v)
	return v, err
}

// live asks Proxmox each time.
func (q *question) live(conn, path string) (any, error) {
	to, err := q.PVE(conn)
	if err != nil {
		return nil, err
	}
	return q.now(to, path)
}

// now is live for a connection that is at hand.
func (q *question) now(conn proxmox.Connection, path string) (any, error) {
	return proxmox.Get[any](q.Context(), q.Proxmox, conn, path)
}

// rowsOf returns the objects of a list, and nothing for any other answer.
func rowsOf(v any) []row {
	all, _ := v.([]any)
	out := []row{}
	for _, x := range all {
		if r, ok := x.(row); ok {
			out = append(out, r)
		}
	}
	return out
}

func inner(r row, name string) row { out, _ := r[name].(row); return out }

// clock writes a time as the reader reads it: in their zone when it is known.
func (q *question) clock(t time.Time) string {
	if q.zone == nil {
		return t.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	return t.In(q.zone).Format("2006-01-02 15:04")
}

func (q *question) date(t time.Time) string {
	if q.zone == nil {
		return t.UTC().Format(time.DateOnly)
	}
	return t.In(q.zone).Format(time.DateOnly)
}

func seconds(n float64) time.Time { return time.UnixMilli(int64(n * 1000)) }

// num is Number(row.name), and nil when that is none or not there.
func num(r row, name string) *float64 {
	v, there := r[name]
	if !there {
		return nil
	}
	n := 0.0
	if v != nil && v != "" {
		var ok bool
		if n, ok = number(v); !ok {
			return nil
		}
	}
	return &n
}

// first returns the first number there is, or the last argument.
func first(otherwise float64, of ...*float64) float64 {
	for _, n := range of {
		if n != nil {
			return *n
		}
	}
	return otherwise
}

// some returns the first value JavaScript takes for true, or nil.
func some(of ...any) any {
	for _, v := range of {
		if loose.Truthy(v) {
			return v
		}
	}
	return nil
}

// someText is some as a text, "" when there is none.
func someText(of ...any) string { return loose.Text(some(of...)) }

// together does something for every item at the same time.
func together[T, U any](from []T, do func(T) (U, error)) ([]U, error) {
	return apart(len(from), from, do)
}

// apart does it for a few at a time. It returns the first error.
func apart[T, U any](most int, from []T, do func(T) (U, error)) ([]U, error) {
	out, errs := make([]U, len(from)), make([]error, len(from))
	free := make(chan struct{}, max(1, most))
	var all sync.WaitGroup
	for i, v := range from {
		free <- struct{}{}
		all.Go(func() {
			defer func() { <-free }()
			out[i], errs[i] = do(v)
		})
	}
	all.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
