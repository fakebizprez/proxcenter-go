package netguard

import (
	"errors"
	"sync"
)

// queue runs functions one at a time per key. A function that waits stands in
// for the ones that come after it.
type queue struct {
	mu    sync.Mutex
	slots map[string]*slot
}

type (
	slot struct{ running, next *run }
	run  struct {
		done chan struct{}
		err  error
	}
)

func (q *queue) do(key string, f func() error) error {
	q.mu.Lock()
	if q.slots == nil {
		q.slots = map[string]*slot{}
	}
	s := q.slots[key]
	if s == nil {
		s = &slot{}
		q.slots[key] = s
	}
	if r := s.next; r != nil {
		q.mu.Unlock()
		<-r.done
		return r.err
	}
	r := &run{done: make(chan struct{}), err: errors.New("the change was not applied")}
	if before := s.running; before != nil {
		s.next = r
		q.mu.Unlock()
		<-before.done
		q.mu.Lock()
		s.next = nil
	}
	s.running = r
	q.mu.Unlock()

	defer func() {
		q.mu.Lock()
		if s.running == r {
			s.running = nil
			if s.next == nil {
				delete(q.slots, key)
			}
		}
		q.mu.Unlock()
		close(r.done)
	}()
	r.err = f()
	return r.err
}
