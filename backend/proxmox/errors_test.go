package proxmox

import (
	"errors"
	"fmt"
	"testing"
)

func TestMaybeDone(t *testing.T) {
	status := func(s int) error { return fmt.Errorf("x: %w", &StatusError{Status: s}) }
	for _, test := range []struct {
		err  error
		want bool
	}{
		{nil, false}, {errors.New("x"), false}, {&ConnError{}, false}, {&ConnError{Sent: true}, true},
		{status(200), true}, {status(400), false}, {status(403), false}, {status(500), false}, {status(501), false}, {status(502), true},
		{status(503), false}, {status(504), true}, {status(595), false}, {status(596), true}, {status(599), true},
	} {
		if got := MaybeDone(test.err); got != test.want {
			t.Errorf("%v %+v: %v", test.err, errors.Unwrap(test.err), got)
		}
	}
}
