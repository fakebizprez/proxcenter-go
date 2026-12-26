package api

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// askAgain is how many seconds a client waits for a request that still runs.
const askAgain = "2"

// OnceRoutes returns the routes that take a key, such as "POST /api/v1/things".
func (k *Kit) OnceRoutes() []string { return slices.Clone(k.once) }

// trouble is the answer to a request whose key stands in the way.
type trouble struct {
	Error string      `json:"error"`
	Code  string      `json:"code"`
	Look  *once.Thing `json:"look,omitempty"`
}

// onlyOnce runs a route for a request with a key, unless the request ran
// before. See package once.
func (r Route) onlyOnce(c *Call) error {
	if _, sent := c.R.Header[once.Header]; !sent {
		return r.Do(c)
	}
	key, err := once.Key(c.R.Header)
	if err != nil {
		return &Refusal{http.StatusBadRequest, trouble{Error: err.Error(), Code: "ONCE_BAD_KEY"}}
	}
	body, err := io.ReadAll(io.LimitReader(c.R.Body, once.MaxBody+1))
	if err != nil {
		return Refuse(http.StatusBadRequest, "The request body cannot be read")
	}
	if len(body) > once.MaxBody {
		return Refuse(http.StatusRequestEntityTooLarge, "Request body too large: with a key it may have 1 MiB")
	}
	var fields loose.Object
	_ = json.Unmarshal(body, &fields) // the route judges the body
	who := once.Caller{Tenant: c.Caller.Tenant, Kind: string(c.Caller.Kind), ID: c.Caller.UserID}
	if c.Caller.Kind == principal.Token {
		who.ID = c.Caller.TokenID
	}
	work, earlier, err := c.requests.Begin(c.Context(), once.Request{
		Caller: who, Key: key, Route: c.R.Method + " " + c.R.Pattern,
		Method: c.R.Method, Path: c.R.URL.EscapedPath(), Query: c.R.URL.RawQuery, Body: body, Makes: r.Once.Makes(c.R, fields),
	})
	if err != nil {
		c.Log.Error("cannot store the key of a request", "path", c.R.URL.Path, "error", err)
		return &Refusal{http.StatusServiceUnavailable, trouble{
			Error: "The key of this request cannot be checked at the moment, so nothing was done this time. If you sent the request before, that one may have been done. Send it again with the same key.", Code: "ONCE_NOT_STORED"}}
	}
	c.W.Header().Set(once.Replayed, "false")
	if earlier != nil {
		return c.again(r.Once.Right, earlier)
	}

	answer := &paper{head: c.W.Header()}
	returned := false
	defer func() {
		if !returned { // a crash, which goes on
			work.Broke()
		}
	}()
	own := &Call{Kit: c.Kit, W: answer, R: c.R.WithContext(work.Context(c.Context())), Caller: c.Caller}
	own.R.Body = io.NopCloser(bytes.NewReader(body))
	if err := r.Do(own); err != nil {
		own.fail(err)
	}
	returned = true
	status := cmp.Or(answer.status, http.StatusOK)
	if !work.End(status, answer.body.Bytes()) {
		made := work.Made()
		var said map[string]any
		if json.Unmarshal(answer.body.Bytes(), &said) != nil || said == nil {
			said = map[string]any{"error": lost(made)}
		}
		said["code"], said["look"] = "ONCE_UNKNOWN", made
		return c.JSON(status, said)
	}
	c.W.WriteHeader(status)
	_, _ = c.W.Write(answer.body.Bytes())
	return nil
}

func lost(made once.Thing) string {
	return fmt.Sprintf("Nobody knows whether %s was made. Look whether it is there. Ask again with a new key only if it is not.", made)
}

// again answers a request whose key was used before. Who lost the right since
// hears nothing about it.
func (c *Call) again(right string, e *once.Earlier) error {
	if _, err := c.Scope(right); err != nil {
		return err
	}
	switch e.State {
	case once.Done:
		// It changed nothing, so it needs no row.
		audit.HasRow(c.Context())
		c.W.Header().Set(once.Replayed, "true")
		c.W.Header().Set("Content-Type", "application/json")
		c.W.WriteHeader(e.Status)
		_, _ = c.W.Write(e.Answer)
		return nil
	case once.Running:
		c.W.Header().Set("Retry-After", askAgain)
		return &Refusal{http.StatusConflict, trouble{Error: "The first request with this key still runs. Ask again in a moment, with the same key.", Code: "ONCE_RUNNING"}}
	case once.Other:
		return &Refusal{http.StatusUnprocessableEntity, trouble{
			Error: fmt.Sprintf("This key was used for another request, about %s. Look what became of it, and take a new key only for a new thing.", e.Made), Code: "ONCE_OTHER_REQUEST", Look: &e.Made}}
	case once.NoAnswer:
		return &Refusal{http.StatusConflict, trouble{
			Error: fmt.Sprintf("This request was done, but its answer cannot be given again. Look for %s.", e.Made), Code: "ONCE_NO_ANSWER", Look: &e.Made}}
	}
	return &Refusal{http.StatusConflict, trouble{Error: lost(e.Made), Code: "ONCE_UNKNOWN", Look: &e.Made}}
}

// Tx runs f in a transaction. A request with a key hears when it was committed,
// or may have been.
func (c *Call) Tx(f func(pgx.Tx) error) error {
	asked := false // for the commit
	err := pgx.BeginFunc(c.Context(), c.DB, func(tx pgx.Tx) error {
		err := f(tx)
		asked = err == nil
		return err
	})
	if asked && !rolledBack(err) {
		once.Changed(c.Context())
	}
	return err
}

// rolledBack reports whether a commit that failed with err surely stored
// nothing. A server that closes the connection says nothing about it.
func rolledBack(err error) bool {
	var refused *pgconn.PgError
	return errors.Is(err, pgx.ErrTxCommitRollback) || errors.As(err, &refused) && refused.SeverityUnlocalized == "ERROR" || err != nil && pgconn.SafeToRetry(err)
}
