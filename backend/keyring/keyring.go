// Package keyring loads the data keys of the install from encryption_keys,
// keeps them fresh, and tells the other processes which keys this one holds.
//
// An administrator starts a rotation, a recovery or a change of the
// key-encrypting key here, and Run does the rest: it promotes, rewraps and
// retires keys, each once every live process is ready for it. So it must be
// running wherever Go reads or writes secrets. Package upkeep moves the stored
// values.
//
// Ported from legacy/frontend/src/lib/crypto/keyring.
package keyring

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	beatEvery = 30 * time.Second
	// A process not seen for this long is gone, and its row is removed.
	forgetAfter = 24 * time.Hour
	// Node treats only the role "orchestrator" specially.
	role = "go"
)

var kidPattern = regexp.MustCompile(`^[0-9a-f]{8}$`)

// Keys holds the data keys and the pepper of this process. All methods are
// safe for concurrent use.
type Keys struct {
	// Record writes the audit rows of what Run does. Set it before Run.
	Record Recorder

	db        *pgxpool.Pool
	log       *slog.Logger
	env       settings
	appSecret string
	process   string
	node      string

	current atomic.Pointer[snapshot]
	wake    chan struct{}

	// mu lets one refresh or beat run at a time, and guards the fields below.
	mu     sync.Mutex
	kek    *providers
	sealed string // the stored settings kek was made from
	held   map[string]heldKey
	kids   []string // the data keys in the current keyring
	active string
	// saidWaiting keeps the note about a missing recovery key to one.
	saidWaiting bool
}

// snapshot is what requests see. A refresh replaces it whole.
type snapshot struct {
	ring   *secret.Keyring
	pepper string
	err    error // why the keys cannot be loaded
}

// heldKey is an unwrapped key. from is the stored wrapping it came from, and
// is empty when that wrapping has changed and could not be opened.
type heldKey struct {
	clear []byte
	from  string
}

// New returns a keyring that holds no data key yet. getenv reads APP_SECRET
// and the PROXCENTER_KEK_ settings, which must be those Node runs with and
// must not change while the process runs.
//
// Node can start without APP_SECRET when the key-encrypting key is a file. Go
// refuses: it could neither read legacy values nor the settings card.
func New(db *pgxpool.Pool, log *slog.Logger, getenv func(string) string) (*Keys, error) {
	appSecret := getenv("APP_SECRET")
	ring, err := secret.NewKeyring(appSecret, nil, "")
	if err != nil {
		return nil, err
	}
	node, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("read the host name: %w", err)
	}
	k := &Keys{
		db: db, log: log, env: getenv, appSecret: appSecret,
		node: node, process: role + ":" + node + ":" + rand.Text(),
		wake: make(chan struct{}, 1),
	}
	// Node counts the keys as available until a load fails. Go starts closed,
	// so no request runs before the first load.
	k.current.Store(&snapshot{ring: ring, pepper: appSecret, err: errors.New("the keys are not loaded yet")})
	return k, nil
}

// Keyring returns the current keys. Do not keep it: a refresh makes a new one.
func (k *Keys) Keyring() *secret.Keyring { return k.current.Load().ring }

// Encrypt seals plain under the active data key.
func (k *Keys) Encrypt(plain string) (string, error) { return k.Keyring().Encrypt(plain) }

// Decrypt opens a stored value. As in Node, a value under a key this process
// does not hold fails, and asks Run to reload the keys.
func (k *Keys) Decrypt(value string) (string, error) {
	plain, err := k.Keyring().Decrypt(value)
	var unknown *secret.UnknownKeyError
	if errors.As(err, &unknown) {
		select {
		case k.wake <- struct{}{}:
		default: // already asked
		}
	}
	return plain, err
}

// Pepper is the key of the token hashes: the stored one, or APP_SECRET on an
// install that has none yet.
func (k *Keys) Pepper() string { return k.current.Load().pepper }

// Err says why the keys cannot be loaded. It is nil while they are available.
func (k *Keys) Err() error { return k.current.Load().err }

// Require answers 503 while the keys cannot be loaded. As in Node, it belongs
// after the cross-origin check and before the session check.
func (k *Keys) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k.Err() != nil {
			web.Fail(w, http.StatusServiceUnavailable, "key_unavailable")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Run keeps the keys fresh until ctx ends: now, every 30 seconds, and when
// Decrypt meets an unknown key.
func (k *Keys) Run(ctx context.Context) {
	ticker := time.NewTicker(beatEvery)
	defer ticker.Stop()
	next := k.beat
	for {
		if err := next(ctx); err != nil && ctx.Err() == nil {
			k.log.Error("cannot refresh the encryption keys", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			next = k.beat
		case <-k.wake:
			next = k.Refresh
		}
	}
}

// beat reloads the keys, says which ones this process holds, creates those a
// new install lacks, and goes on with what an administrator started.
func (k *Keys) beat(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.refresh(ctx); err != nil {
		return err
	}
	if err := k.heartbeat(ctx); err != nil {
		return err
	}
	if err := k.ensure(ctx); err != nil {
		return err
	}
	changed, err := k.upkeep(ctx)
	if changed {
		err = errors.Join(err, k.refresh(ctx))
	}
	return err
}

// Refresh reloads the keys. When it fails, the keys count as unavailable
// until a later refresh succeeds.
func (k *Keys) Refresh(ctx context.Context) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.refresh(ctx)
}

func (k *Keys) refresh(ctx context.Context) error {
	next, err := k.load(ctx)
	if err != nil {
		// A caller that gave up says nothing about the keys.
		if ctx.Err() != nil {
			return err
		}
		old := k.current.Load()
		next = &snapshot{ring: old.ring, pepper: old.pepper, err: err}
	}
	k.current.Store(next)
	return err
}

type keyRow struct{ KID, Purpose, Wrapped, KEKRef, State string }

func (k *Keys) load(ctx context.Context) (*snapshot, error) {
	if err := k.loadProviders(ctx); err != nil {
		return nil, err
	}
	// Retired keys too: a process that had not refreshed may still have sealed
	// a value under one.
	rows, err := k.db.Query(ctx, `SELECT kid, purpose, wrapped, kek_ref, state FROM encryption_keys WHERE purpose IN ('dek', 'pepper') ORDER BY kid`)
	if err != nil {
		return nil, fmt.Errorf("read the encryption keys: %w", err)
	}
	stored, err := pgx.CollectRows(rows, pgx.RowToStructByPos[keyRow])
	if err != nil {
		return nil, fmt.Errorf("read the encryption keys: %w", err)
	}

	held := map[string]heldKey{}
	data := map[string][]byte{}
	var kids, missing []string
	pepper, active := k.appSecret, ""
	for _, row := range stored {
		// The key service is asked only for new or rewrapped keys. A key
		// already held stays usable when the service stops answering.
		from := row.KEKRef + "\x00" + row.Wrapped
		key := k.held[row.KID]
		if key.from != from {
			key.from = ""
			if clear := k.unwrap(ctx, row); clear != nil {
				key = heldKey{clear, from}
			}
		}
		if key.clear == nil {
			if row.State == "active" {
				missing = append(missing, row.KID)
			}
			continue
		}
		held[row.KID] = key
		if row.Purpose == "pepper" {
			pepper = string(key.clear)
			continue
		}
		data[row.KID] = key.clear
		kids = append(kids, row.KID)
		if row.State == "active" {
			active = row.KID
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("the active encryption keys cannot be unwrapped with the configured key-encrypting key: %s", strings.Join(missing, ", "))
	}
	ring, err := secret.NewKeyring(k.appSecret, data, active)
	if err != nil {
		return nil, err
	}
	k.held, k.kids, k.active = held, kids, active
	return &snapshot{ring: ring, pepper: pepper}, nil
}

// unwrap opens a stored key, or logs why it cannot and returns nil.
func (k *Keys) unwrap(ctx context.Context, row keyRow) []byte {
	// Nothing should be sealed under a retired key any more, so one that does
	// not open is not worth a line every 30 seconds.
	level := slog.LevelError
	if row.State == "retired" {
		level = slog.LevelDebug
	}
	p := k.kek.byRef(row.KEKRef)
	if p == nil {
		k.log.Log(ctx, level, "a key is wrapped by a key-encrypting key this process is not configured for", "kid", row.KID, "kek", row.KEKRef)
		return nil
	}
	clear, err := p.unwrap(ctx, row.Wrapped)
	// Node takes any key that opens and fails when it uses it.
	if err == nil && row.Purpose == "dek" && (len(clear) != 32 || !kidPattern.MatchString(row.KID)) {
		err = errors.New("not a valid data key")
	}
	if err == nil && len(clear) == 0 {
		err = errors.New("the key is empty")
	}
	if err != nil {
		k.log.Log(ctx, level, "a key cannot be unwrapped", "kid", row.KID, "kek", row.KEKRef, "error", err)
		return nil
	}
	return clear
}

func (k *Keys) heartbeat(ctx context.Context) error {
	now := timestamp()
	kids := slices.Clone(k.kids)
	if kids == nil {
		kids = []string{} // the column is read as a list, never as null
	}
	_, err := k.db.Exec(ctx, `
INSERT INTO encryption_key_holders (process_id, role, node, kids, kek_refs, writes_v2, seen_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (process_id) DO UPDATE SET role = $2, node = $3, kids = $4, kek_refs = $5, writes_v2 = $6, seen_at = $7`,
		k.process, role, k.node, kids, k.kek.refs(), k.active != "", now)
	if err != nil {
		return fmt.Errorf("say which encryption keys this process holds: %w", err)
	}
	if _, err := k.db.Exec(ctx, `DELETE FROM encryption_key_holders WHERE seen_at < $1`, now.Add(-forgetAfter)); err != nil {
		return fmt.Errorf("forget the processes that are gone: %w", err)
	}
	return nil
}

// timestamp is the current time as the timestamp(3) columns hold it.
func timestamp() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }
