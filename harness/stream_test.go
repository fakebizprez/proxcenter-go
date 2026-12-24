package harness

import "testing"

func TestEvents(t *testing.T) {
	got, ok := events("event: init\ndata: {\"a\": 1}\n\nevent: done\ndata: null\n\n")
	if want := `[{"data":{"a":1},"event":"init"},{"data":null,"event":"done"}]`; !ok || encode(got) != want {
		t.Errorf("got %s, want %s", encode(got), want)
	}
	for _, other := range []string{"", "event: a\ndata: 1", "data: 1\n\n", "event: a\n\n", "event: a\ndata: x\n\n", "event: a\ndata: 1\ndata: 2\n\n", "event: a\ndata: 1\nid: 5\n\n", "event:a\ndata: 1\n\n", ": hi\n\nevent: a\ndata: 1\n\n"} {
		if v, ok := events(other); ok {
			t.Errorf("%q was read as %s", other, encode(v))
		}
	}
}
