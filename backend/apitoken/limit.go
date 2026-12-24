package apitoken

import (
	"sync"
	"time"
)

const window = time.Minute

// limiter counts requests per minute. It is in memory, so with several servers
// each one counts for itself, as in Node.
type limiter struct {
	mu      sync.Mutex
	start   time.Time // of the current window
	counted map[string]int
}

// usage is what the RateLimit headers say. reset is in seconds.
type usage struct{ limit, remaining, reset int }

// use counts one request, and reports whether it is within the limit.
func (l *limiter) use(key string, limit int, now time.Time) (usage, bool) {
	start := now.Truncate(window)
	reset := int((start.Add(window).Sub(now) + time.Second - 1) / time.Second)
	l.mu.Lock()
	defer l.mu.Unlock()
	// Every key shares the window, so a new one drops all the old counts. A
	// request that lost the race into it is counted there, not in the old one.
	if l.counted == nil || start.After(l.start) || l.start.Sub(start) > window {
		l.start, l.counted = start, map[string]int{}
	}
	if l.counted[key] >= limit {
		return usage{limit, 0, reset}, false
	}
	l.counted[key]++
	return usage{limit, limit - l.counted[key], reset}, true
}
