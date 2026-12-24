package quota

import (
	"context"
	"testing"
	"time"
)

func TestLock(t *testing.T) {
	unlock, err := Lock(t.Context(), "a")
	if err != nil {
		t.Fatal(err)
	}
	other, err := Lock(t.Context(), "b")
	if err != nil {
		t.Fatal(err)
	}
	other()
	soon, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := Lock(soon, "a"); err == nil {
		t.Error("two hold one lock")
	}
	got := make(chan struct{})
	go func() {
		if next, err := Lock(t.Context(), "a"); err == nil {
			next()
			close(got)
		}
	}()
	unlock()
	unlock() // does nothing, so it does not free the lock of the next one
	<-got
	if len(state.turns) != 0 {
		t.Errorf("%d locks are kept", len(state.turns))
	}
}
