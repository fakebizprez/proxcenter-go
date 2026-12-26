package signin

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/session"
)

// setup makes the first user of a new installation.
type setup struct {
	token string
	show  func() // writes a token made here to the log, once

	mu     sync.Mutex
	minute time.Time
	tries  int
}

const setupTries = 10 // a minute

func newSetup(k *api.Kit) *setup {
	s := &setup{token: k.Getenv("PROXCENTER_SETUP_TOKEN"), show: func() {}}
	if s.token == "" {
		s.token = rand.Text()
		s.show = sync.OnceFunc(func() {
			k.Log.Warn("no users yet: send this token as X-Setup-Token to make the first one, or set PROXCENTER_SETUP_TOKEN", "token", s.token)
		})
	}
	return s
}

func (s *setup) needed(c *api.Call) error {
	var used bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&used); err != nil {
		return err
	}
	if !used {
		s.show()
	}
	return c.JSON(http.StatusOK, map[string]any{"setupRequired": !used})
}

// wait counts a try and returns how long the caller must wait, or zero.
func (s *setup) wait(at time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if minute := at.Truncate(time.Minute); !minute.Equal(s.minute) {
		s.minute, s.tries = minute, 0
	}
	if s.tries >= setupTries {
		return s.minute.Add(time.Minute).Sub(at)
	}
	s.tries++
	return 0
}

var (
	errSetupDone = api.Refuse(http.StatusBadRequest, "Initial setup has already been completed")
	emailForm    = regexp.MustCompile(`^[^\s\p{Z}\x{feff}@]+@[^\s\p{Z}\x{feff}@][^\s\p{Z}\x{feff}@.]*\.[^\s\p{Z}\x{feff}@]+$`)
)

func (s *setup) run(c *api.Call) error {
	ctx := c.Context()
	if d := s.wait(time.Now()); d > 0 {
		c.W.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(d.Seconds()))))
		return api.Refuse(http.StatusTooManyRequests, "Too many attempts, try again in a minute")
	}
	if subtle.ConstantTimeCompare([]byte(c.R.Header.Get("X-Setup-Token")), []byte(s.token)) != 1 {
		return api.Refuse(http.StatusForbidden, "Invalid setup token")
	}
	var used bool
	if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&used); err != nil {
		return err
	}
	if used {
		return errSetupDone
	}
	c.R.Body = http.MaxBytesReader(c.W, c.R.Body, maxBody)
	body, err := object(c)
	if err != nil {
		return err
	}
	if !truthy(body["email"]) || !truthy(body["password"]) {
		return api.Refuse(http.StatusBadRequest, "Email and password are required")
	}
	email, _ := body["email"].(string)
	if len(utf16.Encode([]rune(email))) > 254 || !emailForm.MatchString(email) {
		return api.Refuse(http.StatusBadRequest, "Invalid email format")
	}
	password, _ := body["password"].(string)
	if len(utf16.Encode([]rune(password))) < 8 {
		return api.Refuse(http.StatusBadRequest, "Password must be at least 8 characters")
	}
	var name *string
	if text := words(body["name"]); truthy(body["name"]) {
		if session.LongName(text) {
			return api.Refuse(http.StatusBadRequest, "A name has 200 characters at most.")
		}
		name = &text
	}
	hash, id, at := HashPassword(password), newID(21), now()
	email = lowered(email)
	err = pgx.BeginTxFunc(ctx, c.DB, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		// Two setups at once: the lock makes the second one see the first user.
		if _, err := tx.Exec(ctx, `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&used); err != nil {
			return err
		}
		if used {
			return errSetupDone
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, email, password, name, role, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, 'super_admin', true, $5, $5)`, id, email, hash, name, at); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, 'default', true, $2)`, id, at); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ($1, $2, 'role_super_admin', 'global', 'default', $3)`, newID(21), id, at)
		return err
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "40001" { // another setup won
		return errSetupDone
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{
		"success": true, "message": "Administrator account created",
		"user": map[string]any{"id": id, "email": email, "name": name, "role": "super_admin"},
	})
}
