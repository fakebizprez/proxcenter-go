package provision

import (
	"slices"
	"sync"
	"time"
)

// progress remembers what a copied guest still goes through after its task has
// ended, so that a client can wait before it changes the copy.
type progress struct {
	mu sync.Mutex
	of map[string]*steps // by connection and guest
}

type steps struct {
	waiting  []string
	failures []string
	until    time.Time
}

// state is what the configuration of the guest shows of it.
type state struct {
	State    string   `json:"state"` // "running" or "failed"
	Failures []string `json:"failures"`
}

// begin replaces what is known of a guest. The function it returns ends a step.
func (p *progress) begin(connection, vmid string, names ...string) func(name string, err error) {
	key := connection + ":" + vmid
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.of, key)
	if len(names) == 0 {
		return func(string, error) {}
	}
	s := &steps{waiting: names, failures: []string{}, until: time.Now().Add(2 * time.Hour)}
	if p.of == nil {
		p.of = map[string]*steps{}
	}
	p.of[key] = s
	return func(name string, err error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		at := slices.Index(s.waiting, name)
		if at < 0 {
			return
		}
		s.waiting = slices.Delete(s.waiting, at, at+1)
		if err != nil {
			s.failures = append(s.failures, name+": "+err.Error())
		}
		if len(s.waiting) == 0 && len(s.failures) == 0 && p.of[key] == s {
			delete(p.of, key)
		}
	}
}

func (p *progress) state(connection, vmid string) *state {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := connection + ":" + vmid
	s := p.of[key]
	switch {
	case s == nil:
		return nil
	case time.Now().After(s.until):
		delete(p.of, key)
		return nil
	case len(s.waiting) > 0:
		return &state{"running", slices.Clone(s.failures)}
	}
	return &state{"failed", slices.Clone(s.failures)}
}
