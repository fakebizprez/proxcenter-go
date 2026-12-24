package encryption

import (
	"sync"
	"time"
)

const (
	perAddress = 10
	inAll      = 60
)

// tries limits how often someone without a session can try a recovery key in a
// minute. As in Node it is in memory.
type tries struct {
	mu     sync.Mutex
	minute time.Time
	from   map[string]int
	all    int
}

func (t *tries) allow(address string) bool { return t.allowAt(address, time.Now()) }

func (t *tries) allowAt(address string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if minute := now.Truncate(time.Minute); !minute.Equal(t.minute) {
		t.minute, t.from, t.all = minute, map[string]int{}, 0
	}
	if t.from[address] >= perAddress || t.all >= inAll {
		return false
	}
	t.from[address]++
	t.all++
	return true
}
