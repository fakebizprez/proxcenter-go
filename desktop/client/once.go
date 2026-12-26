package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	onceHeader = "Idempotency-Key"
	// onceCounts is a header of answers that were given after a look at the key.
	onceCounts = "Idempotency-Replayed"

	// What the server says about a key, see docs/safe-retries.md.
	onceRunning   = "ONCE_RUNNING"
	onceUnknown   = "ONCE_UNKNOWN"
	onceNotStored = "ONCE_NOT_STORED"

	asksFor   = 3 * time.Minute
	asksAgain = time.Second // unless the server says when
)

// Once is something to make once, however often it is asked for. It has the key
// that the server knows it by, and the numbers of guests, which are chosen before
// the first request. Take a new one for each new thing: a dialog takes one each
// time it opens.
type Once struct {
	key  string
	lost func(what string)
	turn context.Context // of who wants it

	mu      sync.Mutex
	numbers []int
}

// Once returns one with a fresh key, for who is signed in now. lost hears when the
// server is asked again because an answer got lost, which can take minutes. It may
// be nil.
func (c *Client) Once(lost func(what string)) *Once {
	return &Once{key: rand.Text(), lost: lost, turn: c.turn.Load().Context}
}

// part is one of several things that are made together.
func (o *Once) part(i int) *Once {
	return &Once{key: fmt.Sprintf("%s-%d", o.key, i+1), lost: o.lost, turn: o.turn}
}

// turn is the time in which one user is signed in and works in one tenant. A key
// belongs to both. For anybody else the server does not know it, and would make the
// thing anew in their name.
type turn struct {
	context.Context
	end context.CancelFunc
}

func newTurn() *turn {
	ctx, end := context.WithCancel(context.Background())
	return &turn{ctx, end}
}

// EndTurn ends the turn of who is signed in, before the cookies or the tenant
// change. What they wanted once is not asked again.
func (c *Client) EndTurn() { c.turn.Swap(newTurn()).end() }

var errTurn = errors.New("somebody else has signed in since, or you work in another tenant, so nothing was made")

// guests returns the numbers of some new guests, which stay the same.
func (o *Once) guests(ctx context.Context, c *Client, cluster string, n int) (ids []int, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.numbers == nil {
		o.numbers, err = c.NextIDs(ctx, cluster, n)
	}
	return o.numbers, err
}

// Unsure is the error of a request that may have made something, although nobody
// knows. A person has to look before it is made again.
type Unsure struct {
	What   string // to look for, such as: guest 105 “web”
	Said   string // what the server said about it, or ""
	Reason error
}

func (e *Unsure) Error() string {
	text := "Nobody knows whether " + e.What + " was made. Look whether it is there before you make it again."
	if e.Said != "" {
		text += " The server said: " + e.Said
	}
	return text
}
func (e *Unsure) Unwrap() error { return e.Reason }

// SendOnce posts a body that makes something, and reads the answer into a T.
// After a lost answer it sends the same again with the same key, and the server
// makes no second one. It gives up after some minutes. When the thing may be
// there all the same, the error is an *Unsure with what, which names it. After
// any other error it is not there. It stops when the turn of who wants it ends.
//
// It is only for routes that know keys. Another route would make a second one.
func SendOnce[T any](ctx context.Context, c *Client, o *Once, what, path string, body any) (out T, err error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return out, err
	}
	if o.turn.Err() != nil {
		return out, errTurn
	}
	own, cancel := context.WithTimeout(o.turn, c.patience)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	ctx = own
	maybe := false // it may be there already
	for {
		answer, lost, err := c.askOnce(ctx, o.key, path, raw)
		if err == nil {
			if out, err = parse[T](answer, path); err != nil { // such as the page of a hotel. It does not say that nothing was made
				err = &Unsure{what, "", err}
			}
			return out, err
		}
		if lost && !maybe && o.lost != nil {
			o.lost(what)
		}
		maybe = maybe || lost
		again, wait, said := maybe, asksAgain, ""
		var no *Error
		if errors.As(err, &no) {
			again, maybe = no.about(maybe)
			wait, said = no.wait(), no.words()
		}
		if again {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
				continue
			}
		}
		if maybe {
			return out, &Unsure{what, said, err}
		}
		return out, err
	}
}

// askOnce sends a request with a key. lost reports that the server may have got
// it, although no answer of the server came.
func (c *Client) askOnce(ctx context.Context, key, path string, body []byte) (answer []byte, lost bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	res, err := c.do(ctx, request{method: http.MethodPost, path: path, body: bytes.NewReader(body), kind: "application/json", accept: "application/json",
		header: map[string]string{onceHeader: key}, lost: func() { lost = true }})
	if err != nil {
		var no *Error
		return nil, lost || errors.As(err, &no) && no.lost(), err
	}
	answer, err = whole(res)
	return answer, err != nil, err
}

// about tells what a refusal means for something that may be there already, or
// not: whether to ask again, and whether it may be there now.
func (e *Error) about(maybe bool) (again, may bool) {
	counted := e.header.Get(onceCounts) != ""
	switch {
	case e.Code == onceRunning, e.lost():
		return true, true
	case e.Code == onceNotStored, maybe && !counted && e.Status >= 500: // it did not come to the key
		return true, maybe
	case strings.HasPrefix(e.Code, "ONCE_"):
		return false, true
	case counted && e.Status != http.StatusForbidden: // it ran now, and changed nothing
		return false, false
	}
	return false, maybe
}

// lost reports whether a refusal says nothing about what the server did: its end is
// missing, or it comes from something before the server, which got no answer. The
// server itself always says why, in JSON.
func (e *Error) lost() bool {
	return e.cut || e.Message == "" && e.Status >= http.StatusInternalServerError || e.header.Get(onceCounts) != "" && !json.Valid(e.Body)
}

// wait is how long the server wants to have peace.
func (e *Error) wait() time.Duration {
	if n, err := strconv.Atoi(e.header.Get("Retry-After")); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return asksAgain
}

// words is what the server says about a thing, without what it says about keys.
func (e *Error) words() string {
	if e.Code == onceRunning || e.Code == onceNotStored || strings.HasPrefix(e.Message, "Nobody knows") {
		return ""
	}
	return e.Message
}
