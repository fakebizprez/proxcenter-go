package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const packet = "IN=fwbr101i0 OUT=fwbr101i0 PHYSIN=fwln101i0 PHYSOUT=veth101i0 SRC=10.0.0.5 DST=10.0.1.9 ID=7 PROTO=TCP SPT=40000 DPT=443 ID=9"

func logged(at time.Time, vmid int, chain, rest string) entry {
	return entry{1, fmt.Sprintf("%d 6 %s %s %s", vmid, chain, at.Format("02/Jan/2006:15:04:05 -0700"), rest)}
}

func TestReadLine(t *testing.T) {
	l, ok := readLine("0 6 GROUP-web-server-IN 15/Oct/2026:22:59:42 +0200 policy DROP: " + packet)
	if !ok {
		t.Fatal("not read")
	}
	same(t, "line", []any{l.vmid, l.level, l.group, l.direction, l.action, l.policy, l.guest, l.card, l.at.Unix(), l.fields["ID"], *l.number("DPT")},
		[]any{0, 6, "web-server", "in", "DROP", true, 101, 0, time.Date(2026, 10, 15, 20, 59, 42, 0, time.UTC).Unix(), "7", 443})
	if l, _ = readLine("0 6 PVEFW-HOST-IN 15/Oct/2026:22:59:42 -0130 IN=vmbr0 PROTO=ICMP TYPE=8"); l.guest != -1 || l.group != "" || l.action != "" || l.number("DPT") != nil {
		t.Errorf("line of a host: %+v", l)
	}
	for _, raw := range []string{"", "no content", "0 6 - 15/Oct/2026:22:59:42 +0200 starting pvefw logger", "0 6 tap1i0-IN 15/Foo/2026:22:59:42 +0200 IN=x"} {
		if _, ok := readLine(raw); ok {
			t.Errorf("%q is no packet", raw)
		}
	}
	if _, ok := lineTime("0 6 - 15/Oct/2026:22:59:42 +0200 starting pvefw logger"); !ok {
		t.Error("a line of the logger has a time")
	}
}

func TestMatches(t *testing.T) {
	l, _ := readLine("0 6 GROUP-web-IN 15/Oct/2026:22:59:42 +0200 " + packet)
	b := book{
		aliases: []object{{"name": "office", "cidr": "10.0.0.0/24"}},
		sets: []object{{"name": "admins", "members": []object{{"cidr": "10.9.0.0/16"}, {"cidr": "10.0.0.5"}}},
			{"name": "holes", "members": []object{{"cidr": "10.0.0.0/8"}, {"cidr": "10.0.0.5", "nomatch": 1.0}}}, {"name": "unread"}},
	}
	for _, tt := range []struct {
		rule object
		want match
	}{
		{object{}, yes},
		{object{"macro": "SSH", "proto": "udp"}, maybe},
		{object{"proto": "6"}, yes}, {object{"proto": "udp"}, no},
		{object{"dport": "80,400:500"}, yes}, {object{"dport": "80, 22"}, no}, {object{"dport": "80,https"}, maybe}, {object{"sport": 40000.0}, yes},
		{object{"source": "10.0.0.0/24"}, yes}, {object{"source": "10.0.0.1-10.0.0.4"}, no}, {object{"source": "10.0.0.1-10.0.0.5"}, yes}, {object{"source": "10.0.0.5/33"}, maybe},
		{object{"source": "dc/office"}, yes}, {object{"source": "gone"}, maybe}, {object{"dest": "office"}, no}, {object{"source": "fd00::/8"}, maybe},
		{object{"source": "+dc/admins"}, yes}, {object{"dest": "+admins"}, no}, {object{"source": "+holes"}, maybe}, {object{"source": "+unread"}, maybe},
		{object{"iface": "net0"}, yes}, {object{"iface": "net1"}, no},
		{object{"source": "gone", "dport": "22"}, no},
	} {
		if got := b.matches(tt.rule, l); got != tt.want {
			t.Errorf("%v: %d, want %d", tt.rule, got, tt.want)
		}
	}

	rule := func(pos int, action, port string, more ...any) object {
		r := object{"pos": pos, "type": "in", "enable": 1.0, "log": "info", "action": action, "dport": port}
		for i := 0; i < len(more); i += 2 {
			r[more[i].(string)] = more[i+1]
		}
		return r
	}
	rules := []object{rule(0, "DROP", "443", "enable", 0.0), rule(1, "DROP", "443", "log", "nolog"), rule(2, "DROP", "443", "type", "out"), rule(3, "ACCEPT", "https"), rule(4, "ACCEPT", "443"), rule(5, "DROP", "443")}
	var found []any
	for _, r := range b.candidates(l, rules) {
		found = append(found, r["pos"])
	}
	same(t, "candidates", found, []int{3, 4})
	same(t, "all agree", b.deduce(l, rules), "ACCEPT")
	rules[3]["action"] = "DROP"
	same(t, "they do not", b.deduce(l, rules), "")
}

// file is a log of Proxmox: older files, and the one of today.
type file struct {
	older, today []entry
	fail         error // of the older files
	asked        []query
}

func (f *file) read(_ context.Context, q query) (page, error) {
	f.asked = append(f.asked, q)
	if !q.old() {
		lines := f.today[min(q.start, len(f.today)):]
		return page{len(f.today), lines[:min(q.limit, len(lines))]}, nil
	}
	if f.fail != nil {
		return page{}, f.fail
	}
	var p page
	for _, e := range append(append([]entry{}, f.older...), f.today...) {
		if at, _ := lineTime(e.T); at.Unix() >= q.since && (q.until == 0 || at.Unix() <= q.until) {
			p.lines = append(p.lines, e)
		}
	}
	p.total = len(p.lines)
	return p, nil
}

func TestReadWindow(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ago := func(minutes ...int) (out []entry) {
		for _, m := range minutes {
			out = append(out, logged(now.Add(-time.Duration(m)*time.Minute), 1, "tap1i0-IN", "m="+fmt.Sprint(m)))
		}
		return out
	}
	many := func(minutes, n int) (out []entry) {
		for range n {
			out = append(out, ago(minutes)...)
		}
		return out
	}
	for _, tt := range []struct {
		name    string
		file    file
		minutes int
		lines   int
		cut     bool
		old     int // reads of older files
		missing bool
	}{
		{"today is enough", file{older: ago(300, 200), today: ago(120, 50, 10)}, 60, 2, false, 0, false},
		{"older files too", file{older: ago(300, 200, 130), today: ago(120, 50, 10)}, 240, 5, false, 1, false},
		{"older files fail", file{today: ago(120, 50, 10), fail: errors.New("596")}, 240, 3, false, 1, true},
		{"nothing today", file{older: ago(200)}, 240, 1, false, 1, false},
		{"a long file", file{today: append(ago(200), many(10, maxLines)...)}, 240, maxLines, true, 0, false},
		{"a long file, a short window", file{today: append(ago(200), many(10, maxLines)...)}, 5, 0, false, 0, false},
		{"long older files", file{older: many(200, maxLines), today: ago(100, 10)}, 240, maxLines, true, 1, false},
	} {
		log := remembered(tt.file.read)
		w, err := readWindow(t.Context(), log, now.Add(-time.Duration(tt.minutes)*time.Minute), func() (time.Time, bool, error) { return begins(t.Context(), log) })
		old := 0
		for _, q := range tt.file.asked {
			if q.old() {
				old++
			}
		}
		if err != nil || len(w.lines) != tt.lines || w.cut != tt.cut || old != tt.old || (w.missing != nil) != tt.missing || tt.missing && w.before.IsZero() {
			t.Errorf("%s: %d lines, cut %v, %d old reads, missing %v, %v", tt.name, len(w.lines), w.cut, old, w.missing, err)
		}
		if n := len(w.lines); n > 0 && (w.lines[0].N != 1 || w.lines[n-1].N != n) {
			t.Errorf("%s: lines are not numbered from 1", tt.name)
		}
	}
}

// Reads of older files hold up a node, so there is one at a time, and none for a
// while after a failure.
func TestGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, ctx := newGate(), t.Context()
		now := time.Now()
		reads, fail := 0, error(nil)
		slow := func(context.Context, query) (page, error) {
			reads++
			time.Sleep(time.Minute)
			return page{2, []entry{logged(now.Add(-3*time.Hour), 1, "a", ""), logged(now.Add(-time.Hour), 1, "a", "")}}, fail
		}
		since := func(hours int) query {
			return query{since: now.Add(-time.Duration(hours) * time.Hour).Unix(), until: 5}
		}
		one, other := g.guard("n1", "n1/a", slow), g.guard("n1", "n1/b", slow)

		leaving, leave := context.WithCancel(ctx)
		go func() { _, _ = one(leaving, since(4)) }()
		synctest.Wait()
		leave()
		if _, err := other(ctx, since(4)); err == nil || !strings.Contains(err.Error(), "for another view") {
			t.Errorf("a second read of the node: %v", err)
		}
		if p, err := other(ctx, query{limit: 1}); err != nil || p.total != 2 {
			t.Errorf("the file of today waits for nothing: %v", err)
		}
		p, err := one(ctx, since(2))
		if err != nil || p.total != 1 || reads != 2 {
			t.Errorf("a shorter window shares the read: %+v, %v, %d reads", p, err, reads)
		}
		if p, err = one(ctx, since(4)); err != nil || p.total != 2 || reads != 2 {
			t.Errorf("what was read is kept: %+v, %v, %d reads", p, err, reads)
		}
		if _, _ = one(ctx, since(5)); reads != 3 {
			t.Errorf("a longer window is read: %d reads", reads)
		}

		fail = errors.New("permission check failed (403)")
		_, _ = other(ctx, since(4))
		if _, err = other(ctx, since(4)); err == nil || reads != 5 {
			t.Errorf("a refusal costs the node nothing: %v, %d reads", err, reads)
		}
		fail = errors.New("PVE 596")
		_, _ = other(ctx, since(4))
		fail = nil
		if _, err = other(ctx, since(4)); err == nil || !strings.Contains(err.Error(), "waits 15 min") || reads != 6 {
			t.Errorf("a node that failed rests: %v, %d reads", err, reads)
		}
		if _, err = one(ctx, since(4)); err != nil {
			t.Errorf("what is kept needs no read: %v", err)
		}
		time.Sleep(restAfter)
		if _, err = other(ctx, since(4)); err != nil || reads != 7 {
			t.Errorf("afterwards: %v, %d reads", err, reads)
		}
	})
}

func TestPageOf(t *testing.T) {
	var asked []query
	read := func(_ context.Context, q query) (page, error) {
		asked = append(asked, q)
		return page{total: 45}, nil
	}
	for text, want := range map[string][]query{
		"page=0":                      {{limit: 1}, {start: 25, limit: 20}},
		"page=2":                      {{limit: 1}, {start: 0, limit: 5}},
		"page=3":                      {{limit: 1}},
		"page=0&total=10&size=4":      {{start: 6, limit: 4}},
		"page=0&after=45":             {{start: 45, limit: 20}},
		"page=x&size=-1&total=1":      {{start: 0, limit: 1}},
		"page=0&total=9000&size=9000": {{start: 7000, limit: 2000}},
		"page=9007199254740992&total=5&size=2000": nil,
	} {
		asked = nil
		values, _ := url.ParseQuery(text)
		if _, err := pageOf(t.Context(), values, read); err != nil || fmt.Sprint(asked) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v (%v)", text, asked, want, err)
		}
	}
}
