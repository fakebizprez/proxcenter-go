package nodessh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

// HostKeys keeps the SSH host keys in ssh_host_keys, by "host:port" and key
// type. No key is trusted on first use: an unknown key waits there until an
// operator confirms its fingerprint.
//
// ssh_known_hosts, where the orchestrator pinned keys by host alone, is still
// read when it exists. A key it holds is accepted and copied.
type HostKeys struct {
	DB  *pgxpool.Pool
	Log *slog.Logger
}

// Refusal is a host key that was not accepted. State is "unconfirmed" or
// "mismatch".
type Refusal struct {
	Endpoint    string `json:"endpoint"`
	KeyType     string `json:"keyType"`
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
}

func (r *Refusal) Error() string {
	if r.State == "mismatch" {
		return fmt.Sprintf("SSH host key of %s changed: it presented %s %s, which is not the trusted key. Refusing to connect. If the host was reinstalled, confirm the new key in Settings > SSH commands > Host keys, or from the SSH test of the connection.", r.Endpoint, r.KeyType, r.Fingerprint)
	}
	return fmt.Sprintf("SSH host key of %s is not confirmed: it presented %s %s. Confirm this fingerprint from the SSH test of the connection, or in Settings > SSH commands > Host keys, and retry.", r.Endpoint, r.KeyType, r.Fingerprint)
}

// bareHost is the host as the tables hold it: lower case, no brackets.
func bareHost(host string) string {
	h := strings.ToLower(trim(host))
	if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	return h
}

func keyEndpoint(host string, port int) string {
	h := bareHost(host)
	if h == "" {
		return ""
	}
	if port <= 0 {
		port = defaultPort
	}
	return h + ":" + strconv.Itoa(port)
}

func withoutPort(endpoint string) string { return endpoint[:max(0, strings.LastIndex(endpoint, ":"))] }

// keyType reads the algorithm name inside a public key in SSH wire format.
func keyType(key []byte) string {
	if len(key) < 5 {
		return "unknown"
	}
	n := int64(binary.BigEndian.Uint32(key))
	if n == 0 || n > 64 || int64(len(key)) < 4+n {
		return "unknown"
	}
	return string(key[4 : 4+n])
}

func fingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// now is the time as Prisma stores it.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// noTable tells whether ssh_known_hosts does not exist, as on an install that
// never had the orchestrator.
func noTable(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "42P01"
}

func decodeKey(text string) ([]byte, error) {
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "="))
}

// legacyKey returns the key the orchestrator pinned for a host, or nil.
func (h *HostKeys) legacyKey(ctx context.Context, host string) ([]byte, error) {
	var kind, text string
	err := h.DB.QueryRow(ctx, `SELECT key_type, public_key FROM ssh_known_hosts WHERE host = $1`, host).Scan(&kind, &text)
	if errors.Is(err, pgx.ErrNoRows) || noTable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read legacy host key: %w", err)
	}
	key, err := decodeKey(text)
	if err != nil || keyType(key) != kind {
		return nil, nil
	}
	return key, nil
}

type storedKey struct {
	kind string
	key  []byte
	used time.Time
}

func (h *HostKeys) trusted(ctx context.Context, endpoint string) ([]storedKey, error) {
	rows, err := h.DB.Query(ctx, `SELECT key_type, key_data, last_used_at FROM ssh_host_keys
		WHERE host = $1 AND key_data IS NOT NULL ORDER BY key_type`, endpoint)
	if err != nil {
		return nil, fmt.Errorf("read host keys: %w", err)
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (k storedKey, err error) {
		return k, row.Scan(&k.kind, &k.key, &k.used)
	})
	if err != nil {
		return nil, fmt.Errorf("read host keys: %w", err)
	}
	return keys, nil
}

// Verify checks the key a host presents. The key is trusted only when both
// results are nil. Any other key is kept as pending and refused.
func (h *HostKeys) Verify(ctx context.Context, host string, port int, key []byte) (*Refusal, error) {
	endpoint := keyEndpoint(host, port)
	if endpoint == "" {
		return nil, errors.New("empty SSH host")
	}
	kind := keyType(key)
	refuse := func(state string) (*Refusal, error) {
		// Refused whether or not the pending key can be stored.
		if _, err := h.DB.Exec(ctx, `INSERT INTO ssh_host_keys (id, host, key_type, pending_key_data, pending_seen_at, first_seen_at, last_used_at)
			VALUES ($1, $2, $3, $4, $5, $5, $5)
			ON CONFLICT (host, key_type) DO UPDATE SET pending_key_data = $4, pending_seen_at = $5, last_used_at = $5`,
			ids.CUID(), endpoint, kind, key, now()); err != nil {
			h.Log.WarnContext(ctx, "cannot store a pending SSH host key", "endpoint", endpoint, "error", err)
		}
		return &Refusal{endpoint, kind, fingerprint(key), state}, nil
	}

	keys, err := h.trusted(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k.kind != kind {
			continue
		}
		if !bytes.Equal(k.key, key) {
			return refuse("mismatch")
		}
		if t := now(); t.Sub(k.used) > time.Hour {
			if _, err := h.DB.Exec(ctx, `UPDATE ssh_host_keys SET last_used_at = $3 WHERE host = $1 AND key_type = $2`, endpoint, kind, t); err != nil {
				h.Log.WarnContext(ctx, "cannot store the last use of an SSH host key", "endpoint", endpoint, "error", err)
			}
		}
		return nil, nil
	}
	if len(keys) > 0 {
		return refuse("unconfirmed")
	}

	legacy, err := h.legacyKey(ctx, withoutPort(endpoint))
	if err != nil {
		return nil, err
	}
	if legacy == nil || keyType(legacy) != kind {
		return refuse("unconfirmed")
	}
	if !bytes.Equal(legacy, key) {
		return refuse("mismatch")
	}
	// Another connection may have stored a key since: the first one stays.
	var kept []byte
	if err := h.DB.QueryRow(ctx, `INSERT INTO ssh_host_keys AS k (id, host, key_type, key_data, first_seen_at, last_used_at)
		VALUES ($1, $2, $3, $4, $5, $5)
		ON CONFLICT (host, key_type) DO UPDATE SET key_data = coalesce(k.key_data, $4), last_used_at = $5
		RETURNING key_data`, ids.CUID(), endpoint, kind, key, now()).Scan(&kept); err != nil {
		return nil, fmt.Errorf("copy legacy host key: %w", err)
	}
	if !bytes.Equal(kept, key) {
		return refuse("mismatch")
	}
	return nil, nil
}

// Offered in this order for a host without a trusted key, so every client
// meets the same key and one confirmation is enough.
var defaultAlgorithms = []string{
	"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa",
}

// algorithms lists the host key algorithms to offer: those of the trusted keys
// first, so the server presents a key that can be checked. The rest follow
// because ESXi runs no command for a client that does not offer RSA.
func (h *HostKeys) algorithms(ctx context.Context, host string, port int) []string {
	endpoint := keyEndpoint(host, port)
	if endpoint == "" {
		return defaultAlgorithms
	}
	// A failed lookup changes only the order. Verify still decides.
	wanted := map[string]bool{}
	want := func(kind string) {
		wanted[kind] = true
		if kind == "ssh-rsa" {
			wanted["rsa-sha2-512"], wanted["rsa-sha2-256"] = true, true
		}
	}
	keys, _ := h.trusted(ctx, endpoint)
	for _, k := range keys {
		want(k.kind)
	}
	if len(keys) == 0 {
		if legacy, _ := h.legacyKey(ctx, withoutPort(endpoint)); legacy != nil {
			want(keyType(legacy))
		}
	}
	var first, rest []string
	for _, a := range defaultAlgorithms {
		if wanted[a] {
			first = append(first, a)
		} else {
			rest = append(rest, a)
		}
	}
	return append(first, rest...)
}

// Confirm trusts the key of an endpoint whose fingerprint the operator saw. It
// returns false when no key of the endpoint has that fingerprint any more.
func (h *HostKeys) Confirm(ctx context.Context, endpoint, print, by string) (bool, error) {
	rows, err := h.DB.Query(ctx, `SELECT key_type, key_data, pending_key_data FROM ssh_host_keys WHERE host = $1 ORDER BY key_type`, endpoint)
	if err != nil {
		return false, fmt.Errorf("read host keys: %w", err)
	}
	type candidate struct {
		kind         string
		key, pending []byte
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c candidate, err error) {
		return c, row.Scan(&c.kind, &c.key, &c.pending)
	})
	if err != nil {
		return false, fmt.Errorf("read host keys: %w", err)
	}
	for _, c := range found {
		var key []byte
		switch {
		case c.pending != nil && fingerprint(c.pending) == print:
			key = c.pending
		case c.key != nil && fingerprint(c.key) == print:
			key = c.key
		default:
			continue
		}
		if _, err := h.DB.Exec(ctx, `UPDATE ssh_host_keys SET key_data = $3, pending_key_data = NULL, pending_seen_at = NULL,
			confirmed_at = $4, confirmed_by = $5, last_used_at = $4 WHERE host = $1 AND key_type = $2`, endpoint, c.kind, key, now(), by); err != nil {
			return false, fmt.Errorf("confirm host key: %w", err)
		}
		return true, nil
	}
	return false, nil
}

// HostKey is one row of the list of host keys.
type HostKey struct {
	Host    string // "host:port", or the host alone for a legacy key
	KeyType string
	// Fingerprint is nil when only a pending key exists.
	Fingerprint        *string
	PendingFingerprint *string
	PendingSeenAt      *time.Time
	Origin             string // "confirmed", "automatic" or "pending"
	ConfirmedAt        *time.Time
	ConfirmedBy        *string
	FirstSeenAt        time.Time
	LastUsedAt         time.Time
	Legacy             bool
}

// List returns every key, then the legacy keys of hosts without a trusted one.
func (h *HostKeys) List(ctx context.Context) ([]HostKey, error) {
	rows, err := h.DB.Query(ctx, `SELECT host, key_type, key_data, pending_key_data, pending_seen_at, confirmed_at, confirmed_by, first_seen_at, last_used_at
		FROM ssh_host_keys ORDER BY host, key_type`)
	if err != nil {
		return nil, fmt.Errorf("list host keys: %w", err)
	}
	covered := map[string]bool{}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (HostKey, error) {
		var (
			k            HostKey
			key, pending []byte
		)
		err := row.Scan(&k.Host, &k.KeyType, &key, &pending, &k.PendingSeenAt, &k.ConfirmedAt, &k.ConfirmedBy, &k.FirstSeenAt, &k.LastUsedAt)
		k.Origin = "pending"
		if key != nil {
			f := fingerprint(key)
			k.Fingerprint, k.Origin = &f, "automatic"
			if k.ConfirmedAt != nil {
				k.Origin = "confirmed"
			}
			covered[withoutPort(k.Host)] = true
		}
		if pending != nil {
			f := fingerprint(pending)
			k.PendingFingerprint = &f
		}
		return k, err
	})
	if err != nil {
		return nil, fmt.Errorf("list host keys: %w", err)
	}

	rows, err = h.DB.Query(ctx, `SELECT host, key_type, public_key, pinned_at FROM ssh_known_hosts ORDER BY host`)
	if err == nil {
		k, text := HostKey{Origin: "automatic", Legacy: true}, ""
		_, err = pgx.ForEachRow(rows, []any{&k.Host, &k.KeyType, &text, &k.FirstSeenAt}, func() error {
			key, err := decodeKey(text)
			if covered[k.Host] || err != nil {
				return nil // a damaged key is never trusted, so it is not listed
			}
			f := fingerprint(key)
			k.Fingerprint, k.LastUsedAt = &f, k.FirstSeenAt
			out = append(out, k)
			return nil
		})
	}
	if err != nil && !noTable(err) {
		return nil, fmt.Errorf("list legacy host keys: %w", err)
	}
	return out, nil
}

var hostAndPort = regexp.MustCompile(`^(?:([^:\n]*)|(\[.*\])):([0-9]+)$`)

// Forget removes the keys of a host, for every port, or of one "host:port". The
// legacy key of the host goes too. It returns how many rows it removed.
func (h *HostKeys) Forget(ctx context.Context, host string) (int64, error) {
	raw := strings.ToLower(trim(host))
	if raw == "" {
		return 0, nil
	}
	bare := bareHost(raw)
	// Node also removes "a::b:1:22" when asked for "a::b", and reads % and _ as
	// wildcards. Here only the ports of this very host match.
	sql, args := `DELETE FROM ssh_host_keys WHERE host = $1 OR (starts_with(host, $1 || ':') AND substr(host, length($1) + 2) ~ '^[0-9]+$')`, []any{bare}
	if m := hostAndPort.FindStringSubmatch(raw); m != nil {
		port, err := strconv.Atoi(m[3])
		if err != nil {
			return 0, nil // no such port
		}
		bare = bareHost(m[1] + m[2])
		sql, args = `DELETE FROM ssh_host_keys WHERE host = $1`, []any{keyEndpoint(bare, port)}
	}
	removed, err := h.DB.Exec(ctx, sql, args...)
	if err != nil {
		return 0, fmt.Errorf("forget host key: %w", err)
	}
	legacy, err := h.DB.Exec(ctx, `DELETE FROM ssh_known_hosts WHERE host = $1`, bare)
	if err != nil && !noTable(err) {
		return 0, fmt.Errorf("forget legacy host key: %w", err)
	}
	return removed.RowsAffected() + legacy.RowsAffected(), nil
}

// KnownHosts holds the trusted keys of an endpoint in the forms OpenSSH
// (known_hosts lines) and QEMU (SHA-256 in hex) read.
type KnownHosts struct {
	Lines, KeyTypes, SHA256 []string
}

// Known returns the trusted keys of an endpoint, for a program on a node that
// connects to it. It is empty when no key is trusted.
func (h *HostKeys) Known(ctx context.Context, host string, port int) (KnownHosts, error) {
	var out KnownHosts
	endpoint := keyEndpoint(host, port)
	if endpoint == "" {
		return out, nil
	}
	keys, err := h.trusted(ctx, endpoint)
	if err != nil {
		return out, err
	}
	name := bareHost(host)
	if port != defaultPort {
		name = fmt.Sprintf("[%s]:%d", name, port)
	}
	for _, k := range keys {
		sum := sha256.Sum256(k.key)
		out.Lines = append(out.Lines, name+" "+k.kind+" "+base64.StdEncoding.EncodeToString(k.key))
		out.KeyTypes = append(out.KeyTypes, k.kind)
		out.SHA256 = append(out.SHA256, hex.EncodeToString(sum[:]))
	}
	return out, nil
}

// KeyScope says which host keys a caller may list or forget.
type KeyScope struct {
	// All is for someone who holds the permission globally in the provider
	// tenant. It includes hosts that no longer belong to a connection.
	All   bool
	hosts map[string]bool
}

// Allows reports whether the scope covers a host, given without its port.
func (s KeyScope) Allows(host string) bool { return s.All || s.hosts[bareHost(host)] }

// Scope covers the hosts of the connections a caller holds the permission on.
// The caller passes the ids of those Proxmox VE connections of its own tenant.
// A host that another connection also uses is left out: a tenant writes its own
// SSH addresses, so naming a provider's node there must not hand over its key.
func (h *HostKeys) Scope(ctx context.Context, granted []string) (KeyScope, error) {
	own, _, err := h.hosts(ctx, granted)
	return KeyScope{hosts: own}, err
}

// OwnedBy lists the hosts only this connection uses. Read it before the
// connection is deleted, then Forget each one.
func (h *HostKeys) OwnedBy(ctx context.Context, connectionID string) ([]string, error) {
	_, order, err := h.hosts(ctx, []string{connectionID})
	return order, err
}

func (h *HostKeys) hosts(ctx context.Context, connections []string) (own map[string]bool, order []string, err error) {
	rows, err := h.DB.Query(ctx, `SELECT c.id, coalesce(c."baseUrl", ''), coalesce(m.ip, ''), coalesce(m."sshAddress", '')
		FROM "Connection" c LEFT JOIN "ManagedHost" m ON m."connectionId" = c.id ORDER BY c.id, m.node`)
	if err != nil {
		return nil, nil, fmt.Errorf("read connection hosts: %w", err)
	}
	own = map[string]bool{}
	others := map[string]bool{}
	var id, base, ip, address string
	_, err = pgx.ForEachRow(rows, []any{&id, &base, &ip, &address}, func() error {
		granted := slices.Contains(connections, id)
		for _, host := range []string{bareHost(urlHost(base)), bareHost(ip), bareHost(address)} {
			switch {
			case host == "":
			case !granted:
				others[host] = true
			case !own[host]:
				own[host] = true
				order = append(order, host)
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read connection hosts: %w", err)
	}
	for host := range others {
		delete(own, host)
	}
	return own, slices.DeleteFunc(order, func(host string) bool { return others[host] }), nil
}

// urlHost returns the host of a URL without brackets, or "" when it has none.
// An address gets its usual spelling, as in Node, because hosts are compared
// as text.
func urlHost(address string) string {
	u, err := url.Parse(trim(address))
	if err != nil {
		return ""
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		return ip.String()
	}
	return strings.ToLower(u.Hostname())
}
