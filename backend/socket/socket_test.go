package socket

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWatch(t *testing.T) {
	w := Watch{Every: time.Millisecond, Longest: 20 * time.Millisecond, Again: []time.Duration{0, 0, 0}}
	lost := errors.New("the database is lost")
	gone := &Withdrawn{"permission_removed"}
	for _, tt := range []struct {
		name  string
		looks []error
		want  string
	}{
		{"gone", []error{nil, nil, gone}, "permission_removed"},
		{"lost for a moment", []error{nil, lost, lost, lost, nil, gone}, "permission_removed"},
		{"lost for good", []error{nil, lost, lost, lost, lost}, Unverified},
	} {
		n := 0
		err := w.Until(t.Context(), func(context.Context) error { n++; return tt.looks[n-1] })
		var got *Withdrawn
		if !errors.As(err, &got) || got.Cause != tt.want || n != len(tt.looks) {
			t.Errorf("%s: %v after %d looks", tt.name, err, n)
		}
	}
	// A look that hangs counts as one that failed.
	if err := w.Look(t.Context(), func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }); err == nil {
		t.Error("a look that never ends kept the socket open")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := w.Until(ctx, func(context.Context) error { return nil }); err != nil {
		t.Errorf("at the end of the time: %v", err)
	}
}
