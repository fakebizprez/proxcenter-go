package k8sfind

import (
	"strings"
	"sync"
	"time"
)

// Cache keeps answers for a while. Its keys begin with the id of a cluster and a
// colon. The zero value is ready.
type Cache[T any] struct {
	mu  sync.Mutex
	all map[string]entry[T]
}

type entry[T any] struct {
	value T
	until time.Time
}

// Get returns what was put under a key, unless it is too old.
func (c *Cache[T]) Get(key string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.all[key]
	return e.value, time.Now().Before(e.until)
}

// Put keeps a value for some time.
func (c *Cache[T]) Put(key string, value T, age time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.all == nil {
		c.all = map[string]entry[T]{}
	}
	now := time.Now()
	for k, e := range c.all {
		if !now.Before(e.until) || len(c.all) >= 1000 {
			delete(c.all, k)
		}
	}
	c.all[key] = entry[T]{value, now.Add(age)}
}

// Forget drops everything about a cluster.
func (c *Cache[T]) Forget(cluster string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.all {
		if strings.HasPrefix(k, cluster+":") {
			delete(c.all, k)
		}
	}
}
