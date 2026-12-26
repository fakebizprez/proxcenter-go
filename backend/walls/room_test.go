package walls

import (
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// An address that could not be taken out of the list of a guest is not given out
// the next time either, as long as the guest may still use it.
func TestRoomIsMadeAgain(t *testing.T) {
	s := standing(t)
	s.on(102) // may use all that is free
	room := Room(s.k, s.guest(102).Conn)
	card := ipam.Card{MAC: "BC:24:11:00:09:01"}
	apitest.Exec(t, s.k, gives("s", "c", "10.0.0.8", card.MAC, "NULL")) // as ipam does before it asks
	for name, trouble := range map[string]*lab.Trouble{"refused": {Status: 500, Message: "got no lock"}, "no answer": {Away: true}} {
		s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
			if method != "GET" && strings.Contains(path, "/102/") {
				return trouble
			}
			return nil
		}
		for range 2 {
			if err := room(t.Context(), "s", "10.0.0.8", card); err == nil {
				t.Errorf("%s: 10.0.0.8 was given out, and the other guest may still use it", name)
			}
		}
		s.out("10.0.0.8", 102, lab.All)
	}
	s.lab.Trouble = nil
	if err := room(t.Context(), "s", "10.0.0.8", card); err != nil {
		t.Error(err)
	}
	s.out("10.0.0.8", 102, lab.None)
}
