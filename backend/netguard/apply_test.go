package netguard

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const applied = "PUT /cluster/sdn"

func TestApply(t *testing.T) {
	g, c, conn := stage(t)
	expect := func(what string, want ...string) {
		t.Helper()
		if got := c.Changes(); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	runs := func(vnet string) bool { running, _ := c.Net("vnets"); return running[vnet] != nil }
	make := func(vnet, tag string) {
		t.Helper()
		if err := g.put(t, conn, "POST", vnetsPath, "vnet="+vnet+"&zone=lab&tag="+tag+"&type=vnet"); err != nil {
			t.Fatal(err)
		}
		c.Changes()
	}

	if err := g.Clear(t.Context(), conn); err != nil {
		t.Errorf("nothing waits: %v", err)
	}
	make("v1", "1")
	if err := g.Clear(t.Context(), conn); err != nil {
		t.Errorf("our own change waits: %v", err)
	}
	if err := g.Apply(t.Context(), conn); err != nil || !runs("v1") {
		t.Errorf("our own change: %v", err)
	}
	expect("our own change", applied)
	if n := len(g.at(conn).notes); n != 0 || !g.PausedSince(conn).IsZero() {
		t.Errorf("%d notes are left, paused since %v", n, g.PausedSince(conn))
	}

	// Somebody else puts something aside.
	make("v2", "2")
	c.Stage("zones", "lab", row{"mtu": 1400})
	var paused *Paused
	if err := g.Clear(t.Context(), conn); !errors.As(err, &paused) || paused.Late || paused.Connection != "c" || !slices.Equal(brief(paused.Look.Waiting), []string{"zone lab changed mtu:->1400"}) {
		t.Errorf("the first look: %v", err)
	} else if text := err.Error(); strings.Contains(text, "lab") || !strings.Contains(text, "Nothing was changed") {
		t.Errorf("the first look: %q", text)
	}
	since := g.PausedSince(conn)
	if since.IsZero() || time.Since(since) > time.Minute {
		t.Errorf("paused since %v", since)
	}
	if err := g.Apply(t.Context(), conn); !errors.As(err, &paused) || !paused.Late || strings.Contains(err.Error(), "Nothing was changed") {
		t.Errorf("the look before the apply: %v", err)
	}
	if g.PausedSince(conn) != since {
		t.Error("the pause began anew")
	}
	expect("paused")

	// A person who has seen the list may apply it.
	_, seen, err := g.Confirm(t.Context(), conn, "")
	if !errors.Is(err, ErrConfirm) || seen.Digest == "" || len(seen.Waiting) != 1 || len(seen.Ours) != 1 {
		t.Errorf("without a digest: %v, %+v", err, seen)
	}
	c.Stage("zones", "lab", row{"mtu": 1500})
	if _, _, err := g.Confirm(t.Context(), conn, seen.Digest); !errors.Is(err, ErrConfirm) {
		t.Errorf("with an old digest: %v", err)
	}
	expect("not confirmed")
	_, seen, _ = g.Confirm(t.Context(), conn, "")
	task, again, err := g.Confirm(t.Context(), conn, seen.Digest)
	if err != nil || !strings.HasPrefix(task, "UPID:pve1:") || again.Digest != seen.Digest || !runs("v2") {
		t.Errorf("confirmed: %q, %v", task, err)
	}
	expect("confirmed", applied)
	if err := g.Clear(t.Context(), conn); err != nil || !g.PausedSince(conn).IsZero() {
		t.Errorf("afterwards: %v, paused since %v", err, g.PausedSince(conn))
	}
	if task, seen, err := g.Confirm(t.Context(), conn, "anything"); err != nil || task == "" || seen.Paused() {
		t.Errorf("nothing waits: %q, %v", task, err)
	}
	c.Changes()

	// A node that does not answer pauses them too.
	c.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/nodes/pve2/network" {
			return &lab.Trouble{Status: 596}
		}
		return nil
	}
	if err := g.Apply(t.Context(), conn); !errors.As(err, &paused) || !slices.Equal(paused.Look.Unread, []string{"pve2"}) {
		t.Errorf("a node that does not answer: %v", err)
	}
	c.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == zonesPath {
			return &lab.Trouble{Status: 500, Message: "got timeout"}
		}
		return nil
	}
	for what, tt := range map[string]struct {
		err  error
		late bool
	}{"the first look": {g.Clear(t.Context(), conn), false}, "the look before the apply": {g.Apply(t.Context(), conn), true}} {
		var unknown *Unknown
		if !errors.As(tt.err, &unknown) || unknown.Late != tt.late || unknown.Connection != "c" || !Refused(tt.err) {
			t.Errorf("%s while nobody can tell: %v", what, tt.err)
		} else if text := tt.err.Error(); strings.Contains(text, "got timeout") || strings.Contains(text, "/cluster") || strings.Contains(text, "Nothing was changed") == tt.late {
			t.Errorf("%s while nobody can tell: %q", what, text)
		}
	}
	if _, _, err := g.Confirm(t.Context(), conn, ""); err == nil || errors.Is(err, ErrConfirm) {
		t.Errorf("the page while nobody can tell: %v", err)
	}
	expect("in doubt")
}

// After an apply that failed or got no answer, our changes stay ours.
func TestApplyFails(t *testing.T) {
	for what, trouble := range map[string]lab.Trouble{"refused": {Status: 500, Message: "got lock request timeout"}, "not reached": {Away: true}, "lost": {Lost: true}} {
		g, c, conn := stage(t)
		if err := g.put(t, conn, "POST", vnetsPath, "vnet=v1&zone=lab&tag=1&type=vnet"); err != nil {
			t.Fatal(err)
		}
		c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
			if method == "PUT" {
				return &trouble
			}
			return nil
		}
		var paused *Paused
		if err := g.Apply(t.Context(), conn); err == nil || errors.As(err, &paused) {
			t.Errorf("%s: %v", what, err)
		}
		if n := len(g.at(conn).notes); n != 1 {
			t.Errorf("%s: %d notes", what, n)
		}
		c.Trouble = nil
		want := 1
		if trouble.Lost {
			want = 0 // it was done
		}
		if l := g.see(t, conn); len(l.Ours) != want || l.Paused() {
			t.Errorf("%s: %+v", what, l)
		}
		if n := len(g.at(conn).notes); n != want {
			t.Errorf("%s: %d notes after the next look", what, n)
		}
	}
}

// A look that read our change before an apply took it still knows that it was
// ours, and a write nobody answered is not taken for applied.
func TestApplyDuringLook(t *testing.T) {
	g, c, conn := stage(t)
	c.Stage("subnets", "lab-10.0.0.0-24", row{"type": "subnet", "vnet": "web"})
	c.Settle()
	g.must(t, conn, "DELETE", vnetsPath+"/web/subnets/lab-10.0.0.0-24", "")
	once := false
	c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "GET" && path == zonesPath && !once { // the subnets were read before the lists
			once = true
			if err := g.Apply(t.Context(), conn); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	if l := g.see(t, conn); len(l.Ours) != 1 || l.Paused() {
		t.Errorf("%+v", l)
	}
	if n := len(g.at(conn).notes); n != 0 {
		t.Errorf("%d notes are left", n)
	}

	c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "POST" {
			return &lab.Trouble{Status: 596}
		}
		return nil
	}
	if err := g.put(t, conn, "POST", vnetsPath, "vnet=v2&zone=lab&tag=2&type=vnet"); err == nil {
		t.Fatal("made")
	}
	s := g.at(conn)
	s.taken(s.tick())
	if len(s.notes) != 1 {
		t.Error("an apply took a write that may still come")
	}
}

// A change of several clusters is refused when one of them is paused.
func TestClearSeveral(t *testing.T) {
	g, c, conn := stage(t)
	other := lab.New(t, "far1", nil)
	connect(t, g.kit, "far", other)
	far := load(t, g.kit, "far")
	if err := g.Clear(t.Context(), conn, far); err != nil {
		t.Fatal(err)
	}
	other.Cards("far1", "+auto vmbr7")
	var paused *Paused
	if err := g.Clear(t.Context(), conn, far); !errors.As(err, &paused) || paused.Connection != "far" {
		t.Errorf("one of two is paused: %v", err)
	}
	if g.PausedSince(far).IsZero() || !g.PausedSince(conn).IsZero() {
		t.Error("the wrong cluster is paused")
	}
	// That one is paused says more than that another does not answer.
	c.Trouble = func(string, string, url.Values) *lab.Trouble {
		return &lab.Trouble{Status: 500, Message: "got timeout"}
	}
	if err := g.Clear(t.Context(), conn, far); !errors.As(err, &paused) || paused.Connection != "far" {
		t.Errorf("one is paused and one does not answer: %v", err)
	}
	if err := g.Clear(t.Context(), conn); err == nil || errors.As(err, &paused) {
		t.Errorf("one does not answer: %v", err)
	}
	if len(c.Changes())+len(other.Changes()) != 0 {
		t.Error("a look changed something")
	}
}

// A node that hangs makes a look long, and nobody else can make a network while
// one runs before a write. So a script that asks again and again gets the same
// answer for a while, and the cluster is left alone.
func TestSlowRefusal(t *testing.T) {
	g, c, conn := stage(t)
	asked := 0
	hangs := func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/nodes/pve2/network" {
			asked++
			time.Sleep(slow + 50*time.Millisecond)
			return &lab.Trouble{Status: 596, Message: "Connection timed out"}
		}
		return nil
	}
	c.Trouble = hangs
	var paused *Paused
	for range 3 {
		if err := g.Clear(t.Context(), conn); !errors.As(err, &paused) || !slices.Equal(paused.Look.Unread, []string{"pve2"}) {
			t.Fatalf("a node that hangs: %v", err)
		}
	}
	if asked != 1 {
		t.Errorf("it was asked %d times", asked)
	}
	// Whoever looks, such as the alert, and finds it well again ends that.
	c.Trouble = nil
	if err := g.Clear(t.Context(), conn); err == nil {
		t.Error("the cluster was asked again at once")
	}
	g.see(t, conn)
	if err := g.Clear(t.Context(), conn); err != nil {
		t.Errorf("well again: %v", err)
	}
	// A refusal that took no time is not kept.
	c.Stage("zones", "lab", row{"mtu": 1400})
	if err := g.Clear(t.Context(), conn); err == nil {
		t.Error("not paused")
	}
	c.Stage("zones", "lab", row{"mtu": nil})
	if err := g.Clear(t.Context(), conn); err != nil {
		t.Errorf("no longer paused: %v", err)
	}
}
