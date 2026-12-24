package compliance

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"testing"
	"testing/synctest"
	"time"
)

func within(limit time.Duration) func(time.Duration) bool {
	return func(age time.Duration) bool { return age < limit }
}

func TestShelf(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newShelf[string, int](slog.New(slog.DiscardHandler))
		runs := 0
		var failure error
		collect := func(ctx context.Context) (int, error) {
			runs++
			n := runs
			time.Sleep(time.Second)
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return n, failure
		}
		get := func(ctx context.Context, key string, keep bool) (int, error) {
			found, err := s.get(ctx, key, within(time.Minute), keep, collect)
			return found.value, err
		}

		// Someone who leaves does not end the collection others wait for.
		gone, leave := context.WithCancel(t.Context())
		left, got := make(chan error), make(chan int)
		go func() { _, err := get(gone, "a", true); left <- err }()
		synctest.Wait()
		go func() { n, _ := get(t.Context(), "a", true); got <- n }()
		synctest.Wait()
		leave()
		if err := <-left; !errors.Is(err, context.Canceled) {
			t.Errorf("the one who left got %v", err)
		}
		if n := <-got; n != 1 || runs != 1 {
			t.Errorf("got %d after %d runs", n, runs)
		}
		if n, _ := get(t.Context(), "a", true); n != 1 {
			t.Errorf("a fresh value was read again: %d", n)
		}
		if n, _ := get(t.Context(), "b", true); n != 2 {
			t.Errorf("another key got %d", n)
		}
		time.Sleep(time.Minute)
		if n, _ := get(t.Context(), "a", true); n != 3 {
			t.Errorf("an old value was served: %d", n)
		}

		time.Sleep(time.Minute)
		failure = errors.New("no")
		if _, err := get(t.Context(), "a", true); err != failure { //nolint:errorlint // the very one
			t.Errorf("got %v", err)
		}
		failure = nil
		if n, err := get(t.Context(), "a", true); n != 5 || err != nil {
			t.Errorf("after a failure: %d, %v", n, err)
		}
		if _, err := s.get(t.Context(), "crash", within(0), true, func(context.Context) (int, error) { panic("no") }); err != errCrashed || len(s.running) != 0 { //nolint:errorlint // the very one
			t.Errorf("after a panic: %v", err)
		}
		if _, _ = get(t.Context(), "c", false); len(s.kept) != 2 {
			t.Errorf("%d values are kept", len(s.kept))
		}
		for i := range 2 * mostKept {
			_, _ = get(t.Context(), strconv.Itoa(i), true)
		}
		if len(s.kept) > mostKept {
			t.Errorf("%d values are kept", len(s.kept))
		}
	})
}

func TestPage(t *testing.T) {
	for in, want := range map[string]string{`a"b\c`: `a\"b\\c`, "</style><script>": `\3c /style>\3c script>`, "a\r\nb": "a b"} {
		if got := inStyle(in); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
	for color, want := range map[string]string{"#E57000": "#fff", "#fff": "rgba(0, 0, 0, 0.87)", "#000000": "#fff", "#fde68a": "rgba(0, 0, 0, 0.87)"} {
		if got := textOn(color); got != want {
			t.Errorf("%s: got %s", color, got)
		}
	}
}
