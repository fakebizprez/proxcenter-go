package resources

import (
	"context"
	"sync"
	"time"
)

const (
	keepCopy   = 15 * time.Minute
	keepFailed = 2 * time.Minute // so a model that comes back is used soon
	mostCopies = 200
)

// copies keeps what a model wrote, because it costs time and money and is about
// averages of whole days. Callers who come at the same time share one answer.
type copies struct {
	mu    sync.Mutex
	by    map[string]*written
	order []string // the oldest first
}

type written struct {
	target string // the model that wrote it
	until  time.Time
	done   chan struct{}
	value  any
}

func newCopies() *copies { return &copies{by: map[string]*written{}} }

func (w *written) finished() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

func (w *written) good(target string) bool {
	return w != nil && w.finished() && w.target == target && time.Now().Before(w.until)
}

// kept returns the copy under a key, or nil.
func (c *copies) kept(key, target string) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w := c.by[key]; w.good(target) {
		return w.value
	}
	return nil
}

// get returns the copy under a key, or makes one. write also says whether the
// model failed.
func (c *copies) get(ctx context.Context, key, target string, again bool, write func(context.Context) (any, bool)) (any, error) {
	c.mu.Lock()
	w := c.by[key]
	if w == nil || w.finished() && (again || !w.good(target)) {
		if w != nil {
			c.forget(key)
		}
		w = &written{target: target, done: make(chan struct{})}
		c.by[key], c.order = w, append(c.order, key)
		if len(c.order) > mostCopies {
			c.forget(c.order[0])
		}
		// Others may wait for it when this caller has left.
		go func() {
			defer close(w.done)
			value, failed := write(context.WithoutCancel(ctx))
			w.value, w.until = value, time.Now().Add(keepCopy)
			if failed {
				w.until = time.Now().Add(keepFailed)
			}
		}()
	}
	c.mu.Unlock()
	select {
	case <-w.done:
		return w.value, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// forget needs the lock.
func (c *copies) forget(key string) {
	delete(c.by, key)
	for i, k := range c.order {
		if k == key {
			c.order = append(c.order[:i], c.order[i+1:]...)
			return
		}
	}
}
