package compliance

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

const (
	mostKept    = 50
	longestKept = 30 * time.Minute // the longest a tenant can choose
	// Nobody waits this long, but a collection that hangs must not hold up the
	// requests after it for ever.
	longestCollection = 10 * time.Minute
)

// shelf keeps what was read for a short while, because the screens and reports
// all start from the same. Callers check the rights of the user first, each
// time. Nobody may change a value they get.
type shelf[K comparable, V any] struct {
	log     *slog.Logger
	mu      sync.Mutex
	kept    map[K]kept[V]
	running map[K]*flight[V]
}

type kept[V any] struct {
	value V
	at    time.Time
}

type flight[V any] struct {
	done  chan struct{}
	found kept[V]
	err   error
}

func newShelf[K comparable, V any](log *slog.Logger) *shelf[K, V] {
	return &shelf[K, V]{log: log, kept: map[K]kept[V]{}, running: map[K]*flight[V]{}}
}

// get returns what is kept when fresh accepts its age. It collects otherwise,
// or joins a collection that already runs. An error is not kept.
func (s *shelf[K, V]) get(ctx context.Context, key K, fresh func(age time.Duration) bool, keep bool, collect func(context.Context) (V, error)) (kept[V], error) {
	s.mu.Lock()
	if known, ok := s.kept[key]; ok && fresh(time.Since(known.at)) {
		s.mu.Unlock()
		return known, nil
	}
	c := s.running[key]
	if c == nil {
		c = &flight[V]{done: make(chan struct{})}
		s.running[key] = c
		// Others may wait for it, so it goes on when this caller leaves.
		ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), longestCollection)
		go func() {
			defer stop()
			c.found.value, c.err = guarded(s.log, func() (V, error) { return collect(ctx) })
			c.found.at = time.Now()
			s.finish(key, c, keep)
		}()
	}
	s.mu.Unlock()
	select {
	case <-c.done:
		return c.found, c.err
	case <-ctx.Done():
		return kept[V]{}, ctx.Err()
	}
}

func (s *shelf[K, V]) finish(key K, c *flight[V], keep bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(c.done)
	delete(s.running, key)
	if c.err != nil {
		return
	}
	delete(s.kept, key)
	for other, known := range s.kept {
		if time.Since(known.at) >= longestKept {
			delete(s.kept, other)
		}
	}
	if !keep {
		return
	}
	for len(s.kept) >= mostKept {
		var oldest K
		at := time.Now()
		for other, known := range s.kept {
			if known.at.Before(at) {
				oldest, at = other, known.at
			}
		}
		delete(s.kept, oldest)
	}
	s.kept[key] = c.found
}

var errCrashed = errors.New("the server failed")

// guarded turns a panic into an error and logs it. In the background nobody
// else would catch it, and the server would end.
func guarded[V any](log *slog.Logger, do func() (V, error)) (v V, err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Error("panic in the background", "panic", p, "stack", string(debug.Stack()))
			err = errCrashed
		}
	}()
	return do()
}
