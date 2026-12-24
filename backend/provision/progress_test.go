package provision

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestProgress(t *testing.T) {
	var p progress
	check := func(want *state) {
		t.Helper()
		if got := p.state("c", "1"); !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
	check(nil)
	end := p.begin("c", "1", "ipam", "qos")
	check(&state{"running", []string{}})
	end("ipam", errors.New("no"))
	check(&state{"running", []string{"ipam: no"}})
	end("qos", nil)
	end("qos", errors.New("again")) // it has ended
	check(&state{"failed", []string{"ipam: no"}})

	old := p.begin("c", "1", "ha")
	p.begin("c", "1", "ha") // another copy got the number
	old("ha", nil)
	check(&state{"running", []string{}})
	p.of["c:1"].until = time.Now()
	check(nil)
}
