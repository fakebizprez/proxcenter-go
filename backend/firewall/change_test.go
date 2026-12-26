package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const nobody = "/nodes/pve1/qemu/100/firewall/ipset/s"

// wants is what the loop asks for: a set that has some addresses, and nothing
// else. What is too much goes first.
func wants(p *proxmox.Client, conn proxmox.Connection, all ...string) func(context.Context) (*Write, error) {
	return func(ctx context.Context) (*Write, error) {
		rows, err := proxmox.Get[[]object](ctx, p, conn, nobody)
		if err != nil {
			return nil, err
		}
		there := []string{}
		for _, r := range rows {
			ip, digest := r["cidr"].(string), r["digest"].(string)
			if !slices.Contains(all, ip) {
				return Delete(nobody+"/"+ip, digest), nil
			}
			there = append(there, ip)
		}
		for _, ip := range all {
			if !slices.Contains(there, ip) {
				return Post(nobody, proxmox.Form{{"cidr", ip}}, ""), nil
			}
		}
		return nil, nil
	}
}

func TestChangeNeverRepeats(t *testing.T) {
	const second = "POST " + nobody + " 10.0.0.2"
	stranger := func(c *lab.Cluster) { c.GuestSet(100, "s", "", "10.0.0.1", "10.0.0.66") }
	for name, test := range map[string]struct {
		before []string // in the set
		// happens is asked at each change, with how often it was sent before.
		happens func(c *lab.Cluster, change string, before int) *lab.Trouble
		sent    map[string]int // that are not sent exactly once
		fails   string
		settle  time.Duration
	}{
		"all is well": {},
		"done without an answer": {happens: func(_ *lab.Cluster, change string, _ int) *lab.Trouble {
			return map[bool]*lab.Trouble{true: {Lost: true}}[change == second]
		}},
		"every answer is lost": {happens: func(*lab.Cluster, string, int) *lab.Trouble { return &lab.Trouble{Lost: true} }},
		"neither answered nor done": {fails: "gave no answer to a change, and has not done it", happens: func(_ *lab.Cluster, change string, _ int) *lab.Trouble {
			return map[bool]*lab.Trouble{true: {Away: true}}[change == second]
		}},
		"a proxy answers": {fails: "gave no answer to a change, and has not done it", happens: func(_ *lab.Cluster, change string, _ int) *lab.Trouble {
			return map[bool]*lab.Trouble{true: {Status: 502, Message: "bad gateway"}}[change == second]
		}},
		"done late": {settle: 300 * time.Millisecond, happens: func(c *lab.Cluster, change string, _ int) *lab.Trouble {
			if change != second {
				return nil
			}
			time.AfterFunc(20*time.Millisecond, func() { c.GuestSet(100, "s", "", "10.0.0.1", "10.0.0.2") })
			return &lab.Trouble{Away: true}
		}},
		// Something else has to be done in between, but the first one may still come.
		"neither answered nor done, and somebody else is there": {fails: "gave no answer to a change, and has not done it", happens: func(c *lab.Cluster, change string, _ int) *lab.Trouble {
			if change != second {
				return nil
			}
			stranger(c)
			return &lab.Trouble{Away: true}
		}},
		"a yes that was none": {fails: "said yes to a change, and has not done it", happens: func(_ *lab.Cluster, change string, _ int) *lab.Trouble {
			return map[bool]*lab.Trouble{true: {Status: 200}}[change == second]
		}},
		"refused": {fails: "got no lock", happens: func(_ *lab.Cluster, change string, _ int) *lab.Trouble {
			return map[bool]*lab.Trouble{true: {Status: 500, Message: "got no lock"}}[change == second]
		}},
		// That is surely not done, so it goes again with what is there now.
		"somebody else was faster": {before: []string{"10.0.0.9"}, sent: map[string]int{"DELETE " + nobody + "/10.0.0.9": 2}, happens: func(c *lab.Cluster, change string, before int) *lab.Trouble {
			if strings.HasPrefix(change, "DELETE") && before == 0 {
				c.GuestSet(100, "s", "", "10.0.0.9", "10.0.0.1")
			}
			return nil
		}},
		"somebody else is always faster": {before: []string{"10.0.0.9"}, fails: "file changed by other user", sent: map[string]int{"DELETE " + nobody + "/10.0.0.9": 6}, happens: func(c *lab.Cluster, change string, before int) *lab.Trouble {
			c.GuestSet(100, "s", fmt.Sprint(before), slices.Repeat([]string{"10.0.0.9"}, before+2)...)
			return nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			c := lab.New(t, "pve1", nil)
			c.Put(100, lab.Guest{Kind: "qemu", Config: object{}})
			c.GuestSet(100, "s", "", test.before...)
			sent := map[string]int{}
			c.Trouble = func(method, path string, form url.Values) *lab.Trouble {
				if method == "GET" {
					return nil
				}
				change := strings.TrimSpace(method + " " + path + " " + form.Get("cidr"))
				sent[change]++
				if test.happens == nil {
					return nil
				}
				return test.happens(c, change, sent[change]-1)
			}
			p := proxmox.New(nil, slog.New(slog.DiscardHandler), proxmox.TimeoutsFromEnv(func(string) string { return "" }, slog.New(slog.DiscardHandler)))
			conn := proxmox.Connection{BaseURL: c.URL, Token: lab.Token, InsecureTLS: true}
			err := Change(t.Context(), p, conn, max(test.settle, time.Millisecond), wants(p, conn, "10.0.0.1", "10.0.0.2", "10.0.0.3"))
			switch {
			case test.fails == "" && err != nil:
				t.Error(err)
			case test.fails != "" && (err == nil || !strings.Contains(err.Error(), test.fails)):
				t.Errorf("it ends with %v, want something about %q", err, test.fails)
			case test.fails == "" && len(c.Sets(100)["s"]) != 3:
				t.Errorf("the set has %q", c.Sets(100))
			}
			for change, n := range sent {
				if want := max(test.sent[change], 1); n != want {
					t.Errorf("%s was sent %d times, want %d", change, n, want)
				}
			}
		})
	}
}

// Who stops the work does not wait for a change to settle.
func TestChangeStops(t *testing.T) {
	c := lab.New(t, "pve1", nil)
	c.Put(100, lab.Guest{Kind: "qemu", Config: object{}})
	c.GuestSet(100, "s", "")
	ctx, stop := context.WithCancel(t.Context())
	c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "GET" {
			return nil
		}
		time.AfterFunc(20*time.Millisecond, stop)
		return &lab.Trouble{Away: true}
	}
	p := proxmox.New(nil, slog.New(slog.DiscardHandler), proxmox.TimeoutsFromEnv(func(string) string { return "" }, slog.New(slog.DiscardHandler)))
	conn := proxmox.Connection{BaseURL: c.URL, Token: lab.Token, InsecureTLS: true}
	if err := Change(ctx, p, conn, time.Hour, wants(p, conn, "10.0.0.1")); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestSameComment(t *testing.T) {
	for a, b := range map[string]string{"[pc-wall] déjà": "[pc-wall] déj\uFFFD", "Š": "\uFFFD", "†": "\uFFFD", "end ": "end", "x\u00A0": "x\uFFFD", "x\u3000": "x", "à la carte": "à la carte"} {
		if !SameComment(a, b) {
			t.Errorf("%q and %q are not the same", a, b)
		}
	}
	for a, b := range map[string]string{"à la carte": "\uFFFD la carte", "déjà": "déj", "café": "caf\uFFFD", "one": "two"} {
		if SameComment(a, b) {
			t.Errorf("%q and %q are the same", a, b)
		}
	}
}
