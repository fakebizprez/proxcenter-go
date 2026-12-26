package invites

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// counts is how often something happened, by key. It is in memory, so nothing
// that a stranger sends is written to the database for it, and a server that
// takes over starts at zero.
type counts struct {
	window time.Duration

	mu    sync.Mutex
	start time.Time // of the current window
	by    map[string]int
}

type limit struct {
	key  string
	most int
}

// use counts one more for every key. When one of them is at its limit, it counts
// none and returns how long that lasts. All keys share the window, so a new one
// drops the old counts.
func (n *counts) use(at time.Time, limits ...limit) (wait time.Duration, ok bool) {
	start := at.Truncate(n.window)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.by == nil || !start.Equal(n.start) {
		n.start, n.by = start, map[string]int{}
	}
	for _, l := range limits {
		if n.by[l.key] >= l.most {
			return start.Add(n.window).Sub(at), false
		}
	}
	for _, l := range limits {
		n.by[l.key]++
	}
	return 0, true
}

// tooOften is the answer over a limit. It leaves no row in the audit log, so that
// nobody fills that.
func tooOften(c *api.Call, wait time.Duration, message string) error {
	audit.HasRow(c.Context())
	c.W.Header().Set("Retry-After", fmt.Sprint(int((wait+time.Second-1)/time.Second)))
	return refuse(http.StatusTooManyRequests, "TOO_OFTEN", message)
}
