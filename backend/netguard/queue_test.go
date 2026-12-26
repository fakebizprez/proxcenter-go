package netguard

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Changes to one cluster never overlap, and the ones that wait share one.
func TestQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			q             queue
			work          sync.WaitGroup
			running, runs atomic.Int32
		)
		odd := errors.New("odd")
		apply := func() error {
			if running.Add(1) > 1 {
				t.Error("two at the same time")
			}
			defer running.Add(-1)
			runs.Add(1)
			time.Sleep(time.Second)
			return odd
		}
		for range 10 {
			work.Go(func() {
				if err := q.do("a", apply); err != odd {
					t.Error(err)
				}
			})
			synctest.Wait()
		}
		work.Wait()
		if runs.Load() != 2 {
			t.Errorf("%d runs, want the first and one for the rest", runs.Load())
		}
		if len(q.slots) != 0 {
			t.Error("the queue keeps a cluster")
		}
		_ = q.do("a", apply)
		if runs.Load() != 3 {
			t.Error("a later change was not applied")
		}
	})
}
