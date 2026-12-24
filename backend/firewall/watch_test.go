package firewall

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/guests"
)

func guestList(n int) (out []guest) {
	for i := range n {
		out = append(out, guest{kind: "qemu", node: fmt.Sprintf("pve%d", i%3), vmid: fmt.Sprint(100 + i)})
	}
	return out
}

func TestGuestsOf(t *testing.T) {
	got := guestsOf([]object{
		{"type": "node", "node": "pve2", "status": "offline"}, {"type": "storage", "node": "pve1"},
		{"type": "qemu", "vmid": 101.0, "node": "pve2", "name": "b", "tags": "x; y,z"}, {"type": "lxc", "vmid": 100.0, "node": "pve1"},
		{"type": "qemu", "vmid": 102.0, "node": "pve1", "template": 1.0}, {"type": "qemu", "vmid": 103.0, "node": "../x"},
	})
	if len(got) != 2 || got[0].key() != "lxc/100" || got[0].offline || got[0].called() != "lxc/100" || !got[1].offline || fmt.Sprint(got[1].tags) != "[x y z]" {
		t.Errorf("%+v", got)
	}
}

func TestSample(t *testing.T) {
	all := guestList(300)
	before := map[string]bool{}
	for _, g := range sample(all, 200) {
		before[g.key()] = true
	}
	kept := 0
	for _, g := range sample(guestList(301), 200) {
		if before[g.key()] {
			kept++
		}
	}
	if len(before) != 200 || kept < 199 {
		t.Errorf("%d guests, %d of them still there with one more guest", len(before), kept)
	}
}

func TestSurvey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, ctx := &survey[int]{}, t.Context()
		var (
			mu      sync.Mutex // guards what follows
			all     = guestList(8)
			reads   = 0
			value   = 1
			silent  = ""
			listing error
		)
		q := questions[int]{
			list: func(context.Context) ([]guest, error) {
				mu.Lock()
				defer mu.Unlock()
				return all, listing
			},
			ask: func(_ context.Context, g guest) (int, bool) {
				mu.Lock()
				reads++
				now, ok := value, g.vmid != silent
				mu.Unlock()
				time.Sleep(9 * time.Second)
				return now, ok
			},
		}
		set := func(f func()) { mu.Lock(); defer mu.Unlock(); f() }
		asked := func() int { mu.Lock(); defer mu.Unlock(); return reads }
		get := func(w want) (*result[int], bool) {
			t.Helper()
			r, running, err := s.get(ctx, "c1", w, q, waitFor)
			if err != nil {
				t.Fatal(err)
			}
			return r, running
		}
		// Eight guests, four at once, take 18 s; three callers share the read.
		leaving, leave := context.WithCancel(ctx)
		go func() { _, _, _ = s.get(leaving, "c1", want{}, q, waitFor) }()
		synctest.Wait()
		leave()
		time.Sleep(5 * time.Second)
		if r, running := get(want{}); r == nil || running || len(r.known) != 8 || asked() != 8 {
			t.Fatalf("first: %+v, %v, %d reads", r, running, asked())
		}
		get(want{force: true}) // too new to be read again
		if asked() != 8 {
			t.Errorf("%d reads, want 8", asked())
		}

		// A change makes one guest be read, and a change during that read again.
		s.forget("c1", "qemu", "100")
		set(func() { value = 2 })
		go func() { get(want{}) }()
		synctest.Wait()
		s.forget("c1", "qemu", "100")
		set(func() { value = 3 })
		get(want{})
		if r, _ := get(want{}); r.known[all[0].spot()] != 3 || r.known[all[1].spot()] != 1 || asked() != 10 {
			t.Errorf("after two changes: %v, %d reads", r.known, asked())
		}

		// One that does not answer is asked again.
		s.forget("c1", "qemu", "101")
		set(func() { silent = "101" })
		if r, _ := get(want{}); len(r.known) != 7 {
			t.Errorf("a silent guest: %v", r.known)
		}
		set(func() { silent = "" })
		if r, _ := get(want{}); len(r.known) != 8 || asked() != 12 {
			t.Errorf("it answers again: %v, %d reads", r.known, asked())
		}

		// A guest whose node is down is not asked, and one that is gone is forgotten.
		set(func() { all = guestList(8)[1:]; all[1].offline = true })
		time.Sleep(keepFor)
		if r, _ := get(want{}); len(r.guests) != 7 || asked() != 18 || r.known[all[1].spot()] != 1 {
			t.Errorf("one down, one gone: %d guests, %d reads, %v", len(r.guests), asked(), r.known)
		}

		// Reading takes too long: the caller gets the last result meanwhile.
		set(func() { all = guestList(100) })
		if r, running := get(want{}); !running || len(r.guests) != 7 {
			t.Errorf("a long read: %d guests, running %v", len(r.guests), running)
		}
		time.Sleep(10 * time.Minute)

		set(func() { listing = errors.New("no answer") })
		if _, _, err := s.get(ctx, "c1", want{force: true}, q, waitFor); err == nil {
			t.Error("a cluster that is down is an error")
		}
	})
}

func TestCoverageOf(t *testing.T) {
	all := guestList(5)
	known := map[string]options{all[0].spot(): {"enable": 1.0}, all[1].spot(): {"enable": "1"}, all[2].spot(): {}, all[3].spot(): {"enable": 1.0}, all[4].spot(): nil}
	cards := func(_, vmid string) (guests.Cards, bool) {
		return guests.Cards{Count: 1, Firewall: vmid != "101", VLANs: []int{5}}, vmid != "103"
	}
	out := coverageOf(&result[options]{guests: all, known: known}, cards, false)
	same(t, "counts", []any{out["total"], out["enabled"], out["disabled"], out["unknown"], out["partial"], out["sampled"]}, []any{5, 1, 2, 2, true, false})
}
