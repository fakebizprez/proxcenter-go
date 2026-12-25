// Package once lets a client send a request again without having it done twice.
// The client gives the request a key. The first request with the key runs, and
// a row says what became of it: one that is sent again gets the answer of then,
// or hears that nobody knows. See docs/safe-retries.md.
//
// The error of a route cannot tell whether something was changed. So whoever
// changes something says so to the context of the request: the client for
// Proxmox, Call.Tx of package api, and with Changed whatever else a route does.
package once

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	// Header is where a client sends its key.
	Header = "Idempotency-Key"
	// Replayed is the header that says whether an answer is the one of then.
	Replayed = "Idempotency-Replayed"

	// MaxBody is the largest body of a request with a key.
	MaxBody = 1 << 20
	// MaxAnswer is the largest answer that is kept.
	MaxAnswer = 256 << 10

	table        = "once_requests"
	keepsAnswer  = 24 * time.Hour
	keepsUnknown = 7 * 24 * time.Hour
	storing      = 15 * time.Second // how long a row may take to be written
	longestName  = 200
	longestError = 500
)

// Route says how a route takes keys.
type Route struct {
	// Right is the permission the caller must hold somewhere in the tenant to
	// hear what became of a request.
	Right string
	// Makes tells what a request is about, from its path and its body. The body
	// is empty when it is no JSON object.
	Makes func(r *http.Request, body loose.Object) Thing
}

// Thing is what a request makes, for whoever has to look whether it is there.
type Thing struct {
	Kind       string `json:"kind"`
	ID         string `json:"id,omitempty"`
	Name       string `json:"name,omitempty"`
	Connection string `json:"connectionId,omitempty"`
	Node       string `json:"node,omitempty"`
}

func (t Thing) String() string {
	switch {
	case t.ID != "":
		return t.Kind + " " + t.ID
	case t.Name != "":
		return t.Kind + ` "` + t.Name + `"`
	}
	return "the " + t.Kind
}

// plain is what a request may show of itself: its sender can write anything
// into it.
func (t Thing) plain() Thing {
	return Thing{plain(t.Kind, longestName), plain(t.ID, longestName), plain(t.Name, longestName), plain(t.Connection, longestName), plain(t.Node, longestName)}
}

// plain shortens a text and takes out what is not to be read.
func plain(s string, most int) string {
	clean := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "")))
	return string(clean[:min(len(clean), most)])
}

// ErrKey refuses a header without exactly one key that can be used.
var ErrKey = errors.New("The header " + Header + " takes one key of 1 to 255 visible ASCII characters, without quotes and backslashes in it.") //nolint:staticcheck // shown to users

// Key reads the key of a request that has the header. Quotes around it do not
// belong to it.
func Key(h http.Header) (string, error) {
	sent := h.Values(Header)
	if len(sent) != 1 {
		return "", ErrKey
	}
	key := strings.TrimSpace(sent[0])
	if len(key) >= 2 && key[0] == '"' && key[len(key)-1] == '"' {
		key = key[1 : len(key)-1]
	}
	if key == "" || len(key) > 255 || strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
		return "", ErrKey
	}
	return key, nil
}

// Caller is whom a key belongs to.
type Caller struct{ Tenant, Kind, ID string }

// Request is one with a key.
type Request struct {
	Caller
	Key   string
	Route string // the method and the pattern of the path
	// What must be the same when it is sent again. Path and Query are as sent.
	Method, Path, Query string
	Body                []byte
	Makes               Thing
}

func (q Request) id() string {
	sum := sha256.Sum256([]byte(strings.Join([]string{q.Tenant, q.Kind, q.ID, q.Key}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// mac stands for the content of a request. A plain hash would let who reads the
// table try passwords.
func (q Request) mac(pepper string) (string, error) {
	key, err := hkdf.Key(sha256.New, []byte(pepper), nil, "proxcenter-once/request", 32)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.Join([]string{q.Method, q.Path, q.Query, ""}, "\x00")))
	m.Write(q.Body)
	return hex.EncodeToString(m.Sum(nil)), nil
}

// State is what became of a request that was sent before.
type State string

// States of a request.
const (
	Running  State = "running"
	Done     State = "done"
	Unknown  State = "unknown"   // nobody knows what it did
	NoAnswer State = "no answer" // it was done, but its answer is gone
	Other    State = "other"     // the key was used for something else
)

// Earlier is a request that was sent before with the same key.
type Earlier struct {
	State  State
	Made   Thing
	Status int // of the answer, once it is done
	Answer []byte
}

// Store keeps the requests. Several servers can share one database.
type Store struct {
	DB     *pgxpool.Pool
	Keys   *keyring.Keys
	Log    *slog.Logger
	Getenv func(string) string
}

// now is the time as the columns hold it.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// Begin stores a request that was never seen, and returns the work on it, which
// the caller must end. For any other it returns what became of it. After an
// error nothing may be done.
func (s *Store) Begin(ctx context.Context, q Request) (*Work, *Earlier, error) {
	ctx = context.WithoutCancel(ctx)
	at, cancel := context.WithTimeout(ctx, storing)
	defer cancel()
	mac, err := q.mac(s.Keys.Pepper())
	if err != nil {
		return nil, nil, err
	}
	w := &Work{store: s, id: q.id(), holder: lease.Name(s.Getenv), made: q.Makes.plain()}
	for range 5 {
		// A row that has run out counts as none, whether it was deleted or not.
		tag, err := s.DB.Exec(at, `INSERT INTO once_requests (id, tenant_id, route, request_mac, state, made, holder, beat, created_at, expires_at)
			VALUES ($1, $2, $3, $4, 'running', $5, $6, $7, $7, $8)
			ON CONFLICT (id) DO UPDATE SET tenant_id = excluded.tenant_id, route = excluded.route, request_mac = excluded.request_mac, state = excluded.state,
				made = excluded.made, status = NULL, answer_enc = NULL, problem = NULL, holder = excluded.holder, beat = excluded.beat,
				created_at = excluded.created_at, expires_at = excluded.expires_at
			WHERE once_requests.expires_at < excluded.beat`,
			w.id, q.Tenant, q.Route, mac, w.made, w.holder, now(), now().Add(keepsUnknown))
		if err != nil {
			w.free() // it may be there all the same, and nothing will be done
			return nil, nil, fmt.Errorf("store a request: %w", err)
		}
		if tag.RowsAffected() == 1 {
			_, w.rest = lease.Hold(ctx, s.DB, table, w.id, w.holder)
			return w, nil, nil
		}
		earlier, err := s.find(at, w.id, mac)
		if !errors.Is(err, pgx.ErrNoRows) { // otherwise its key was given free just now
			return nil, earlier, err
		}
	}
	return nil, nil, errors.New("the key of a request is taken and given free all the time")
}

func (s *Store) find(ctx context.Context, id, mac string) (*Earlier, error) {
	var (
		e      Earlier
		of     string
		status *int
		sealed *string
		beat   time.Time
	)
	err := s.DB.QueryRow(ctx, `SELECT request_mac, state, made, status, answer_enc, beat FROM once_requests WHERE id = $1`, id).
		Scan(&of, &e.State, &e.Made, &status, &sealed, &beat)
	if err != nil {
		return nil, fmt.Errorf("read a request: %w", err)
	}
	switch {
	case !hmac.Equal([]byte(of), []byte(mac)):
		e.State = Other
	case e.State == Running && time.Since(beat) > lease.Stale:
		// Not stored: a request that was only slow can still end.
		e.State = Unknown
	case e.State == Done && (sealed == nil || status == nil):
		e.State = NoAnswer
	case e.State == Done:
		answer, err := s.Keys.Decrypt(*sealed)
		if err != nil {
			s.Log.Error("cannot open the answer of a request", "error", err)
			e.State = NoAnswer
			break
		}
		e.Status, e.Answer = *status, []byte(answer)
	}
	return &e, nil
}

// Work is a request that runs. It may be told of changes from several
// goroutines.
type Work struct {
	store      *Store
	id, holder string
	made       Thing
	rest       func() // ends the beat

	mu      sync.Mutex
	changed bool
	over    bool
}

// Made is what the request is about.
func (w *Work) Made() Thing { return w.made }

type workKey struct{}

// Context returns the context for the route. It does not end when the client
// leaves, because the route runs to its end, and it hears what is changed.
func (w *Work) Context(ctx context.Context) context.Context {
	ctx = context.WithValue(context.WithoutCancel(ctx), workKey{}, w)
	return proxmox.OnChange(ctx, func() { w.note(true) })
}

// note remembers a change, or that all of it was put back. Once the route has
// returned it does nothing: what goes on after the answer belongs to its task.
func (w *Work) note(changed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.over {
		w.changed = changed
	}
}

func (w *Work) close() (changed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.over = true
	return w.changed
}

// Changed says that the request of a context has changed something, or may
// have. A route calls it before each change that goes neither through the
// client for Proxmox nor through Call.Tx. Without a key it does nothing.
func Changed(ctx context.Context) { note(ctx, true) }

// PutBack says that a route has surely undone everything it changed.
func PutBack(ctx context.Context) { note(ctx, false) }

func note(ctx context.Context, changed bool) {
	if w, _ := ctx.Value(workKey{}).(*Work); w != nil {
		w.note(changed)
	}
}

// End stores what the route answered, and reports whether it is known what the
// request did. The answer may go out after that. When the row cannot be written,
// it stays as one that runs until its beat is old.
func (w *Work) End(status int, answer []byte) (known bool) {
	changed := w.close()
	switch {
	case status >= http.StatusOK && status < http.StatusMultipleChoices:
		w.done(status, answer)
		return true
	case !changed:
		w.rest()
		w.free()
		return true
	}
	var problem struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(answer, &problem)
	w.lose(problem.Error)
	return false
}

// Broke stores that the route ended with a crash.
func (w *Work) Broke() {
	w.close()
	w.lose("the route broke off")
}

func (w *Work) done(status int, answer []byte) {
	var sealed *string
	if 0 < len(answer) && len(answer) <= MaxAnswer { // an empty one tells nobody what was made
		text, err := w.store.Keys.Encrypt(string(answer))
		if err != nil {
			w.store.Log.Error("cannot seal the answer of a request", "error", err)
		} else {
			sealed = &text
		}
	}
	w.rest()
	w.write(`UPDATE once_requests SET state = 'done', status = $3, answer_enc = $4, expires_at = $5 WHERE id = $1 AND holder = $2`, status, sealed, now().Add(keepsAnswer))
}

func (w *Work) lose(problem string) {
	w.rest()
	w.write(`UPDATE once_requests SET state = 'unknown', problem = $3, expires_at = $4 WHERE id = $1 AND holder = $2`,
		plain(problem, longestError), now().Add(keepsUnknown))
}

func (w *Work) free() {
	w.write(`DELETE FROM once_requests WHERE id = $1 AND holder = $2`)
}

// write changes the row while it is the one of this work.
func (w *Work) write(sql string, args ...any) {
	ctx, cancel := context.WithTimeout(context.Background(), storing)
	defer cancel()
	if _, err := w.store.DB.Exec(ctx, sql, append([]any{w.id, w.holder}, args...)...); err != nil {
		w.store.Log.Error("cannot store the end of a request", "made", w.made.String(), "error", err)
	}
}
