package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// entry is a line of a log as Proxmox gives it. N counts from 1, the oldest.
type entry struct {
	N any    `json:"n"`
	T string `json:"t"`
}

// query asks for a part of a log. Without a time Proxmox reads only the file of
// today, and otherwise all files of a week, which can take a node minutes.
type query struct {
	start, limit int // a limit of 0 means all
	since, until int64
}

func (q query) old() bool { return q.since != 0 || q.until != 0 }

type page struct {
	total int
	lines []entry
}

type pages func(context.Context, query) (page, error)

// log reads a log of a node or of a guest.
func (s source) pages(path string) pages {
	return func(ctx context.Context, q query) (page, error) {
		path := path + "/log?limit=" + strconv.Itoa(q.limit)
		if q.since != 0 {
			path += "&since=" + strconv.FormatInt(q.since, 10)
		}
		if q.until != 0 {
			path += "&until=" + strconv.FormatInt(q.until, 10)
		}
		if q.start != 0 {
			path += "&start=" + strconv.Itoa(q.start)
		}
		raw, err := s.client.PVE(ctx, s.conn, proxmox.Request{Path: path, Envelope: true, Slow: true})
		if err != nil {
			return page{}, err
		}
		var body struct {
			Total any     `json:"total"`
			Data  []entry `json:"data"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return page{}, fmt.Errorf("read a firewall log: %w", err)
		}
		total, _ := loose.Whole(body.Total)
		return page{total, body.Data}, nil
	}
}

// remembered reads each part once.
func remembered(read pages) pages {
	type reading struct {
		once sync.Once
		page page
		err  error
	}
	var known sync.Map
	return func(ctx context.Context, q query) (page, error) {
		v, _ := known.LoadOrStore(q, &reading{})
		r := v.(*reading)
		r.once.Do(func() { r.page, r.err = read(ctx, q) })
		return r.page, r.err
	}
}

// begins returns when the file of today starts. Its first line is that of the
// logger, so only the log of the node tells.
func begins(ctx context.Context, log pages) (time.Time, bool, error) {
	head, err := log(ctx, query{limit: 1})
	if err != nil || len(head.lines) == 0 {
		return time.Time{}, false, err
	}
	at, ok := lineTime(head.lines[0].T)
	return at, ok, nil
}

// maxLines is how much of one log is read. More would take longer to match
// against the rules than anyone waits.
const maxLines = 20000

// window is the end of a log.
type window struct {
	lines []entry
	cut   bool // older lines were left out
	// The older files could not be read, so what is before today is missing.
	missing error
	before  time.Time // zero when nobody knows when today began
}

// readWindow reads the lines since a time. It takes them from the end of the
// file of today, and reads the older ones only when that began later.
func readWindow(ctx context.Context, log pages, since time.Time, start func() (time.Time, bool, error)) (window, error) {
	inside := func(lines []entry) (out []entry) {
		for _, e := range lines {
			if at, ok := lineTime(e.T); ok && !at.Before(since) {
				out = append(out, e)
			}
		}
		return out
	}
	head, err := log(ctx, query{limit: 1})
	if err != nil {
		return window{}, err
	}
	first := max(0, head.total-maxLines)
	tail, err := log(ctx, query{start: first, limit: maxLines})
	if err != nil {
		return window{}, err
	}
	today := inside(tail.lines)
	if first > 0 {
		var oldest time.Time
		known := false
		if len(tail.lines) > 0 {
			oldest, known = lineTime(tail.lines[0].T)
		}
		return newest(today, known && !oldest.Before(since)), nil
	}
	began, known, err := start()
	known = known && err == nil
	if known && !began.After(since) {
		return newest(today, false), nil
	}
	q := query{since: since.Unix()}
	if known {
		q.until = began.Unix() - 1
	}
	older, err := log(ctx, q)
	if err != nil {
		w := newest(today, false)
		w.missing = err
		if known {
			w.before = began
		}
		return w, nil
	}
	lines := inside(older.lines)
	if known {
		lines = append(lines, today...)
	}
	return newest(lines, older.total > len(older.lines)), nil
}

// newest keeps the end of the lines and numbers them anew.
func newest(lines []entry, cut bool) window {
	if len(lines) > maxLines {
		lines, cut = lines[len(lines)-maxLines:], true
	}
	w := window{lines: make([]entry, len(lines)), cut: cut}
	for i, e := range lines {
		w.lines[i] = entry{i + 1, e.T}
	}
	return w
}

// gate guards reads of older files. pvedaemon has three workers on a node, and
// such a read may hold one for minutes, even after the caller got an error. So
// there is one at a time on a node, its result serves shorter windows too, and
// a node where one failed is left alone for a while.
type gate struct {
	mu      sync.Mutex
	kept    map[string]*older // by log
	running map[string]*older // by node
	resting map[string]time.Time
}

const (
	keepOlder = 6 * time.Hour // the files change once a day
	maxOlder  = 64
	restAfter = 15 * time.Minute
)

type older struct {
	log          string
	since, until int64
	at           time.Time
	lines        []entry
	dropped      int
	done         chan struct{}
	err          error
}

func newGate() *gate {
	return &gate{kept: map[string]*older{}, running: map[string]*older{}, resting: map[string]time.Time{}}
}

func (o *older) covers(log string, q query) bool {
	return o.log == log && o.until == q.until && q.since >= o.since
}

// page returns the lines that q asks for.
func (o *older) page(q query) page {
	since := time.Unix(q.since, 0)
	var p page
	for _, e := range o.lines {
		if at, ok := lineTime(e.T); ok && !at.Before(since) {
			p.lines = append(p.lines, e)
		}
	}
	p.total = len(p.lines)
	// All that was dropped is older than the first line.
	if o.dropped > 0 && len(p.lines) == len(o.lines) {
		p.total += o.dropped
	}
	return p
}

var noPermission = regexp.MustCompile(`(?i)\b403\b|permission check failed`)

// guard lets reads of older files through one at a time. node and log must name
// the connection too.
func (g *gate) guard(node, log string, read pages) pages {
	return func(ctx context.Context, q query) (page, error) {
		if !q.old() {
			return read(ctx, q)
		}
		o, mine, err := g.enter(node, log, q)
		if err != nil {
			return page{}, err
		}
		if mine {
			// Proxmox goes on with it when the caller leaves, and so do others who wait.
			go g.fetch(context.WithoutCancel(ctx), node, o, read, q)
		}
		select {
		case <-o.done:
		case <-ctx.Done():
			return page{}, ctx.Err()
		}
		if o.err != nil {
			return page{}, o.err
		}
		return o.page(q), nil
	}
}

func (g *gate) enter(node, log string, q query) (o *older, mine bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if o := g.kept[log]; o != nil && time.Since(o.at) < keepOlder && o.covers(log, q) {
		return o, false, nil
	}
	if left := time.Until(g.resting[node]); left > 0 {
		return nil, false, fmt.Errorf("the last read failed, ProxCenter waits %d min before reading this node's rotated logs again", int(math.Ceil(left.Minutes())))
	}
	if o := g.running[node]; o != nil {
		if o.covers(log, q) {
			return o, false, nil
		}
		return nil, false, errors.New("PVE is still reading this node's rotated firewall logs for another view")
	}
	o = &older{log: log, since: q.since, until: q.until, done: make(chan struct{})}
	g.running[node] = o
	return o, true, nil
}

func (g *gate) fetch(ctx context.Context, node string, o *older, read pages, q query) {
	defer close(o.done)
	p, err := read(ctx, q)
	for _, e := range p.lines {
		if _, ok := lineTime(e.T); ok {
			o.lines = append(o.lines, e)
		}
	}
	if o.dropped = max(0, len(o.lines)-maxLines); o.dropped > 0 {
		o.lines = append([]entry(nil), o.lines[o.dropped:]...)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.running, node)
	if err != nil {
		o.err = err
		if !noPermission.MatchString(err.Error()) {
			g.resting[node] = time.Now().Add(restAfter)
		}
		return
	}
	o.at = time.Now()
	g.kept[o.log] = o
	if len(g.kept) > maxOlder {
		oldest := o
		for _, k := range g.kept {
			if k.at.Before(oldest.at) {
				oldest = k
			}
		}
		delete(g.kept, oldest.log)
	}
}
