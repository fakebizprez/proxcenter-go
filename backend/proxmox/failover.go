package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	failureThreshold = 2 // failures in a row before a connection moves to another node
	recoveryProbes   = 3 // good probes in a row before it moves back
	probeWait        = time.Minute
	confirmWait      = 30 * time.Second
	maxProbeWait     = 8 * time.Minute
	scanLimit        = 30 * time.Second // after this, a search no longer holds others back
)

// circuit is what is known about the nodes of one connection. Client.mu
// guards it. It is never stored: the address in the database is the one the
// operator chose.
type circuit struct {
	fallback *fallback // nil while the usual node is in use
	failures int
	scan     *scan
}

// fallback is the node in use while the usual one is down.
type fallback struct {
	url     string
	checked time.Time
	wait    time.Duration // from checked to the next probe
	probing bool
	good    int // probes in a row
	bad     int
}

// scan is a search for a node that works. url is set before done closes.
type scan struct {
	started time.Time
	done    chan struct{}
	url     string
}

func newFallback(url string) *fallback {
	return &fallback{url: url, checked: time.Now(), wait: probeWait}
}

// note records a probe of the usual node, and reports whether to go back to
// it. A busy node answers now and then, so one good probe is not enough.
func (f *fallback) note(ok bool) bool {
	f.checked = time.Now()
	if !ok {
		f.good, f.bad = 0, min(f.bad+1, 4)
		f.wait = min(probeWait<<f.bad, maxProbeWait)
		return false
	}
	f.bad = 0
	f.good++
	f.wait = confirmWait
	return f.good >= recoveryProbes
}

// with runs f on the circuit of a connection.
func (c *Client) with(id string, f func(*circuit)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.circuits[id] == nil {
		c.circuits[id] = &circuit{}
	}
	f(c.circuits[id])
}

func (c *Client) fallback(id string) (f *fallback) {
	c.with(id, func(s *circuit) { f = s.fallback })
	return f
}

// unreachable reports whether err is evidence that the host is down. A slow
// answer to a read counts, so that a stuck node is left. It does not count
// when the caller allowed a longer time, nor for a change, which the host may
// still be working on.
func (q *call) unreachable(err error) bool {
	switch classOf(err) {
	case Unreachable, ConnectTimeout:
		return true
	case NoAnswer:
		return q.read() && !q.long
	}
	return false
}

// neverArrived reports whether the request surely did not reach the host.
func (q *call) neverArrived(err error) bool {
	var e *ConnError
	if !errors.As(err, &e) || !q.mayRepeat(err) {
		return false
	}
	return e.Class == ConnectTimeout || e.Class == Unreachable && (q.read() || e.code != "ECONNRESET")
}

func (c *Client) sendToCluster(ctx context.Context, q *call) (json.RawMessage, error) {
	id, usual := q.conn.ID, q.conn.BaseURL
	for f := c.fallback(id); f != nil; {
		if c.usualIsBack(ctx, q, f) {
			data, err := c.send(ctx, q, usual)
			if err == nil {
				c.with(id, func(s *circuit) {
					if s.fallback == f {
						s.fallback, s.failures = nil, 0
						c.log.Info("the usual node is back", "connection", id)
					}
				})
				return data, nil
			}
			// It can fail right after the probe. A read goes on to the fallback.
			if !q.read() || !q.unreachable(err) {
				return nil, err
			}
		}
		// Another request may have changed it during the probe.
		if f = c.fallback(id); f == nil {
			break
		}
		data, err := c.send(ctx, q, f.url)
		if err == nil || !q.unreachable(err) {
			return data, err
		}
		dropped := false
		c.with(id, func(s *circuit) {
			if dropped = s.fallback == f; dropped {
				s.fallback = nil
			}
		})
		if !q.mayRepeat(err) || dropped && q.conn.BehindProxy || ctx.Err() != nil {
			return nil, err
		}
		if dropped {
			return c.failOver(ctx, q, errors.New("all cached failover nodes failed"), true)
		}
		f = c.fallback(id)
	}

	data, err := c.send(ctx, q, usual)
	if err == nil {
		c.with(id, func(s *circuit) { s.failures = 0 })
		return data, nil
	}
	if q.conn.BehindProxy || !q.unreachable(err) {
		return nil, err
	}
	// A server that stands alone fails at once and counts nothing.
	if others, _ := c.otherNodes(ctx, q.conn); len(others) == 0 {
		return nil, err
	}
	failures := 0
	c.with(id, func(s *circuit) { s.failures++; failures = s.failures })
	if failures >= failureThreshold {
		return c.failOver(ctx, q, err, q.mayRepeat(err))
	}
	c.log.Warn("a node cannot be reached", "connection", id, "failures", failures, "class", classOf(err))
	if q.neverArrived(err) {
		return c.sendToPeer(ctx, q, err)
	}
	return nil, err
}

// usualIsBack probes the usual node when it is time to, one request at a time.
func (c *Client) usualIsBack(ctx context.Context, q *call, f *fallback) bool {
	due := false
	c.with(q.conn.ID, func(*circuit) {
		due = !f.probing && time.Since(f.checked) >= f.wait
		f.probing = f.probing || due
	})
	if !due {
		return false
	}
	// The caller leaving says nothing about the node.
	_, err := c.send(context.WithoutCancel(ctx), q.probe(), q.conn.BaseURL)
	back := false
	c.with(q.conn.ID, func(s *circuit) {
		back = f.note(err == nil) && s.fallback == f
		f.probing = false
	})
	return back
}

// otherNodes returns the addresses of the cluster other than the usual one,
// and how many there are with it.
func (c *Client) otherNodes(ctx context.Context, conn Connection) (others []string, all int) {
	// The caller's time may have run out on the dead node.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	ips, err := c.nodeIPs(ctx, conn.ID)
	if err != nil {
		c.log.Error("cannot read the node addresses for failover", "connection", conn.ID, "error", err)
	}
	for _, ip := range ips {
		if ip != hostOf(conn.BaseURL) {
			others = append(others, ip)
		}
	}
	return others, len(ips)
}

// sendToPeer sends this one request through another node, before there are
// enough failures to move the connection.
func (c *Client) sendToPeer(ctx context.Context, q *call, cause error) (json.RawMessage, error) {
	probing, stop := context.WithCancel(ctx)
	defer stop()
	nodes, _ := c.otherNodes(ctx, q.conn)
	alive := make(chan string, len(nodes))
	for _, ip := range nodes {
		go func() {
			peer, err := replaceHost(q.conn.BaseURL, ip)
			if err == nil {
				_, err = c.send(probing, q.probe(), peer)
			}
			if err != nil {
				peer = ""
			}
			alive <- peer
		}()
	}
	for range nodes {
		if peer := <-alive; peer != "" {
			stop()
			if ctx.Err() != nil {
				return nil, cause
			}
			c.log.Info("request served by another node", "url", peer)
			return c.send(ctx, q, peer)
		}
	}
	return nil, cause
}

// failOver moves the connection to a node that answers, and sends the request
// there if that is safe. Requests that fail together share one search, which
// goes on when its caller leaves.
func (c *Client) failOver(ctx context.Context, q *call, cause error, repeat bool) (json.RawMessage, error) {
	id := q.conn.ID
	nodes, all := c.otherNodes(ctx, q.conn)
	if len(nodes) == 0 {
		c.log.Error("no other node is known for failover", "connection", id)
		return nil, cause
	}
	var search *scan
	mine := false
	c.with(id, func(s *circuit) {
		if s.scan == nil || time.Since(s.scan.started) > scanLimit {
			s.scan, mine = &scan{started: time.Now(), done: make(chan struct{})}, true
		}
		search = s.scan
	})
	if mine {
		go c.search(context.WithoutCancel(ctx), q, nodes, search)
	}
	if !repeat {
		return nil, cause
	}
	select {
	case <-ctx.Done():
		return nil, cause
	case <-search.done:
	}
	switch {
	case ctx.Err() != nil:
		return nil, cause
	case search.url != "":
		// The failures stay counted, so requests that miss the fallback move at once.
		return c.send(ctx, q, search.url)
	case !mine:
		return nil, cause
	}
	return nil, fmt.Errorf("PVE connection %s: all cluster nodes unreachable (tried %d nodes). Original error: %w", id, all, cause)
}

func (c *Client) search(ctx context.Context, q *call, nodes []string, search *scan) {
	for _, ip := range nodes {
		candidate, err := replaceHost(q.conn.BaseURL, ip)
		if err != nil {
			continue
		}
		if _, err := c.send(ctx, q.probe(), candidate); err == nil {
			search.url = candidate
			break
		}
	}
	c.with(q.conn.ID, func(s *circuit) {
		if search.url != "" {
			s.fallback = newFallback(search.url)
			c.log.Info("connection moved to another node", "connection", q.conn.ID, "url", search.url)
		}
		if s.scan == search {
			s.scan = nil
		}
	})
	close(search.done)
}
