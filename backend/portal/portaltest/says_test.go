package portaltest

import "testing"

func TestSays(t *testing.T) {
	const id = `<a href="/portal/balancers/60900080-0000-4000-8000-000000009000">x</a> JBSWY3DPEHPK3PXPJBSPVEDPEH `
	for text, want := range map[string]bool{"9000": false, "PVE": false, "60900080-0000": true, "portal": true} {
		if Says(id, text) != want {
			t.Errorf("%s: %v", text, !want)
		}
	}
	if !Says(id+"machine 9000", "9000") || !Says(id+"PVE 500", "PVE") {
		t.Error("what a page says is taken for chance")
	}
}
