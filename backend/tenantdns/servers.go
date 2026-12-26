package tenantdns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/net/publicsuffix"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// server is a PowerDNS server of the provider, as the provider sees it. Its key
// is never shown.
type server struct {
	ID          string   `json:"id" db:"id"`
	Name        string   `json:"name" db:"name"`
	URL         string   `json:"apiUrl" db:"api_url"`
	HasKey      bool     `json:"hasKey" db:"-"`
	ServerID    string   `json:"serverId" db:"server_id"`
	CA          string   `json:"ca" db:"ca"`
	NameServers []string `json:"nameServers" db:"name_servers"`
	Kind        string   `json:"kind" db:"kind"`
	SOA         soa      `json:"soa" db:"soa"`
	TTL         ttl      `json:"ttl" db:"ttl"`
	Parents     []string `json:"parents" db:"parents"`
	Reserved    []string `json:"reserved" db:"reserved"`
	HoldDays    int      `json:"holdDays" db:"hold_days"`
	// ReverseZones are those of the provider in which tenants can name their addresses.
	ReverseZones []string  `json:"reverseZones" db:"reverse_zones"`
	Paused       bool      `json:"paused" db:"paused"`
	LookedAt     *web.Time `json:"lookedAt" db:"looked_at"`
	Problem      string    `json:"problem" db:"problem"`

	Key string `json:"-" db:"api_key_enc"` // sealed
}

// soa is the start of authority of new zones.
type soa struct {
	Contact string `json:"contact"` // an e-mail address
	Refresh int    `json:"refresh"`
	Retry   int    `json:"retry"`
	Expire  int    `json:"expire"`
	Minimum int    `json:"minimum"`
}

// ttl is how many seconds others may remember a record of a tenant.
type ttl struct {
	Least int `json:"least"`
	Most  int `json:"most"`
}

const serverColumns = `id, name, api_url, server_id, ca, name_servers, kind, soa, ttl, parents, reserved, hold_days, reverse_zones, paused, looked_at, problem, api_key_enc`

func servers(ctx context.Context, db authz.Querier, where string, args ...any) ([]server, error) {
	rows, err := db.Query(ctx, `SELECT `+serverColumns+` FROM dns_servers `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("read the DNS servers: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[server])
	if err != nil {
		return nil, fmt.Errorf("read the DNS servers: %w", err)
	}
	for i := range all {
		all[i].HasKey = all[i].Key != ""
	}
	return all, nil
}

func serverByID(ctx context.Context, db authz.Querier, id string) (server, error) {
	all, err := servers(ctx, db, `WHERE id = $1`, id)
	if err == nil && len(all) == 0 {
		err = missing("DNS server")
	}
	if err != nil {
		return server{}, err
	}
	return all[0], nil
}

// client opens the way to the API of a server.
func (s server) client(k *api.Kit) (*client, error) {
	key, err := k.Keys.Decrypt(s.Key)
	if err != nil {
		return nil, fmt.Errorf("the key of a DNS server cannot be read: %w", err)
	}
	return open(s.URL, key, s.ServerID, s.CA)
}

// settings is what the provider sends. A list or number that is not sent keeps its
// value. An empty text gets the usual one.
type settings struct {
	Name         string
	APIURL       string
	APIKey       string
	ServerID     string
	CA           string
	NameServers  []string
	Kind         string
	SOA          soa
	TTL          *ttl
	Parents      []string
	Reserved     []string
	HoldDays     *int
	ReverseZones []string
	Paused       *bool
}

var (
	idForm   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	mailForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	keyForm  = regexp.MustCompile(`^[!-~]{1,512}$`)
	usualSOA = soa{Refresh: 10800, Retry: 3600, Expire: 604800, Minimum: 3600}
	usualTTL = ttl{Least: 60, Most: 86400}
)

const (
	mostNameServers = 8
	usualHold       = 90
	longestHold     = 3650
	longestTTL      = 604800
	longestCA       = 64 << 10
	mostNames       = 200
)

// names reads a list of domain names, each once.
func names(what string, in []string, one func(string) (string, error)) ([]string, error) {
	out := []string{}
	if len(in) > mostNames {
		return nil, bad("There can be %d %ss at most", mostNames, what)
	}
	for _, name := range in {
		clean, err := one(name)
		if err != nil {
			return nil, bad("%q is no name for a %s", name, what)
		}
		if slices.Contains(out, clean) {
			return nil, bad("The %s %s is there twice", what, clean)
		}
		out = append(out, clean)
	}
	return out, nil
}

// reservedName reads a name that nobody gets. Without a dot, it is a label that
// nobody gets below a parent domain.
func reservedName(name string) (string, error) {
	if label := strings.ToLower(strings.TrimSpace(name)); plainLabel.MatchString(label) {
		return label, nil
	}
	return ascii(name)
}

// into checks the settings and writes them into a server.
func (in settings) into(k *api.Kit, s *server) error {
	var err error
	if s.Name = strings.TrimSpace(in.Name); s.Name == "" || len(s.Name) > 100 {
		return bad("Give the DNS server a name of 100 characters at most")
	}
	if s.URL, err = address(in.APIURL); err != nil {
		return bad("The address of the API cannot be used: %s", err)
	}
	if u, err := url.Parse(s.URL); err == nil && u.Scheme == "http" {
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !near(ip) {
			return bad("The address of the API cannot be used: %s", errNoTLS)
		}
	}
	if s.ServerID = cmp.Or(in.ServerID, "localhost"); !idForm.MatchString(s.ServerID) {
		return bad("The id of the server is usually localhost, and has only letters, digits, dots and dashes")
	}
	if s.CA = strings.TrimSpace(in.CA); len(s.CA) > longestCA {
		return bad("The certificate authority is too large")
	}
	if _, err := open(s.URL, "", s.ServerID, s.CA); err != nil {
		return bad("The certificate authority cannot be used: %s", err)
	}
	if s.NameServers, err = names("name server", in.NameServers, ascii); err != nil {
		return err
	}
	if n := len(s.NameServers); n == 0 || n > mostNameServers {
		return bad("Give one to %d name servers that domains point to", mostNameServers)
	}
	if s.Kind = cmp.Or(in.Kind, "Native"); s.Kind != "Native" && s.Kind != "Master" {
		return bad("The kind is Native, when the database copies the zones, or Master, when name servers fetch them")
	}
	if s.SOA, err = in.SOA.checked(); err != nil {
		return err
	}
	if in.TTL != nil {
		s.TTL = *in.TTL
	}
	if s.TTL.Least < 1 || s.TTL.Most < s.TTL.Least || s.TTL.Most > longestTTL {
		return bad("The shortest and the longest TTL are between 1 and %d seconds", longestTTL)
	}
	if in.Reserved != nil {
		if s.Reserved, err = names("reserved name", in.Reserved, reservedName); err != nil {
			return err
		}
	}
	if in.Parents != nil {
		if s.Parents, err = names("parent domain", in.Parents, ascii); err != nil {
			return err
		}
	}
	for _, p := range s.Parents {
		if err := s.checkParent(k, p); err != nil {
			return err
		}
	}
	if in.HoldDays != nil {
		s.HoldDays = *in.HoldDays
	}
	if s.HoldDays < 0 || s.HoldDays > longestHold {
		return bad("A name can be held for %d days at most", longestHold)
	}
	if in.ReverseZones != nil {
		if s.ReverseZones, err = names("reverse zone", in.ReverseZones, reverseZone); err != nil {
			return bad("A reverse zone is that of a whole network, such as 113.0.203.in-addr.arpa for 203.0.113.0/24, or of a /16 or /8")
		}
	}
	if in.Paused != nil {
		s.Paused = *in.Paused
	}
	return nil
}

// checked fills in what is missing.
func (o soa) checked() (soa, error) {
	parsed, err := mail.ParseAddress(strings.ToLower(o.Contact))
	if err != nil || parsed.Name != "" {
		return o, bad("The SOA needs an e-mail address as its contact")
	}
	user, host, _ := strings.Cut(parsed.Address, "@")
	if host, err = ascii(host); err != nil || !mailForm.MatchString(user) {
		return o, bad("The SOA needs an e-mail address as its contact")
	}
	o.Contact = user + "@" + host
	o.Refresh, o.Retry, o.Expire, o.Minimum = cmp.Or(o.Refresh, usualSOA.Refresh), cmp.Or(o.Retry, usualSOA.Retry), cmp.Or(o.Expire, usualSOA.Expire), cmp.Or(o.Minimum, usualSOA.Minimum)
	for _, n := range []int{o.Refresh, o.Retry, o.Expire, o.Minimum} {
		if n < 60 || n > 31536000 {
			return o, bad("The times of the SOA are between a minute and a year, in seconds")
		}
	}
	if o.Expire <= o.Refresh {
		return o, bad("The SOA must expire later than it is refreshed")
	}
	return o, nil
}

// checkParent refuses a parent domain below which no zone could be made, or none
// should.
func (s *server) checkParent(k *api.Kit, parent string) error {
	// The provider may have put its own domain on the list of suffixes. That even
	// keeps the cookies of its customers apart.
	if suffix, icann := publicsuffix.PublicSuffix(parent); suffix == parent && icann || !icann && !strings.Contains(suffix, ".") {
		return bad("%s cannot be a parent domain: nobody can register it", parent)
	}
	for _, own := range ownDomains(k) {
		if within(parent, own) {
			return bad("%s cannot be a parent domain: ProxCenter itself is in %s, and a website there could set cookies for it", parent, own)
		}
	}
	for _, r := range s.Reserved {
		if strings.Contains(r, ".") && within(parent, r) {
			return bad("%s cannot be a parent domain while %s is reserved", parent, r)
		}
	}
	return nil
}

// usable are the parent domains below which zones can be made now. ProxCenter may
// have moved into the domain of one since it was saved.
func (s server) usable(k *api.Kit) []string {
	own := ownDomains(k)
	return slices.DeleteFunc(slices.Clone(s.Parents), func(p string) bool {
		return slices.ContainsFunc(own, func(o string) bool { return within(p, o) })
	})
}

// shown adds the problems that nobody has to look for.
func (s server) shown(k *api.Kit) server {
	if usable := s.usable(k); len(usable) < len(s.Parents) {
		lost := slices.DeleteFunc(slices.Clone(s.Parents), func(p string) bool { return slices.Contains(usable, p) })
		s.Problem = strings.TrimSpace("ProxCenter itself is now in the domain of " + strings.Join(lost, ", ") + ", so no zone is made below it. " + s.Problem)
	}
	return s
}

func listServers(c *api.Call) error {
	all, err := servers(c.Context(), c.DB, `ORDER BY lower(name), id`)
	if err != nil {
		return err
	}
	for i := range all {
		all[i] = all[i].shown(c.Kit)
	}
	return c.JSON(http.StatusOK, map[string]any{"servers": append([]server{}, all...)})
}

// grant lets a vDC use a server.
type grant struct {
	VDC        string   `json:"vdcId" db:"vdc_id"`
	VDCName    string   `json:"vdcName" db:"vdc_name"`
	Tenant     string   `json:"tenantId" db:"tenant_id"`
	TenantName string   `json:"tenantName" db:"tenant_name"`
	Server     string   `json:"-" db:"server_id"`
	Most       int      `json:"most" db:"most"`
	Used       int      `json:"used" db:"used"`
	Parents    []string `json:"parents" db:"parents"`
}

// used counts the zones of a vDC and the names that are held for it, each name
// once. $1 or the column goes in the place of the vDC. A zone that waits is
// nothing yet.
func used(of string) string {
	return `(SELECT count(*) FROM dns_zones z WHERE z.vdc_id = ` + of + ` AND z.state <> 'waiting')
		+ (SELECT count(*) FROM dns_freed f WHERE f.vdc_id = ` + of + ` AND f.until > now() AT TIME ZONE 'UTC' AND NOT EXISTS (SELECT FROM dns_zones z WHERE z.name = f.name AND z.state <> 'waiting'))`
}

func grants(ctx context.Context, db authz.Querier, where string, args ...any) ([]grant, error) {
	rows, err := db.Query(ctx, `SELECT g.vdc_id, v.name AS vdc_name, v.tenant_id, t.name AS tenant_name, g.server_id, g.most, (`+used("g.vdc_id")+`)::int AS used, g.parents
		FROM dns_grants g JOIN vdcs v ON v.id = g.vdc_id JOIN tenants t ON t.id = v.tenant_id `+where+` ORDER BY lower(t.name), lower(v.name), g.vdc_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read who may use the DNS servers: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[grant])
}

func showServer(c *api.Call) error {
	s, err := serverByID(c.Context(), c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	return answerServer(c, http.StatusOK, s)
}

func answerServer(c *api.Call, status int, s server) error {
	all, err := grants(c.Context(), c.DB, `WHERE g.server_id = $1`, s.ID)
	if err != nil {
		return err
	}
	return c.JSON(status, struct {
		server
		Grants []grant `json:"grants"`
	}{s.shown(c.Kit), append([]grant{}, all...)})
}

func (s server) args() []any {
	return []any{s.ID, s.Name, s.URL, s.Key, s.ServerID, s.CA, s.NameServers, s.Kind, s.SOA, s.TTL, s.Parents, s.Reserved, s.HoldDays, s.Paused, now(), s.ReverseZones}
}

func (s *server) seal(k *api.Kit, key string) (err error) {
	if !keyForm.MatchString(key) {
		return bad("The key of the API is one line without spaces")
	}
	s.Key, err = k.Keys.Encrypt(key)
	s.HasKey = true
	return err
}

func serverNameTaken(err error) error {
	if isTaken(err) {
		return conflict("There is a DNS server with this name already")
	}
	return err
}

func createServer(c *api.Call) error {
	var in settings
	if err := read(c, &in); err != nil {
		return err
	}
	s := server{ID: ids.UUID(), TTL: usualTTL, Parents: []string{}, Reserved: []string{}, ReverseZones: []string{}, HoldDays: usualHold}
	if err := in.into(c.Kit, &s); err != nil {
		return err
	}
	if err := s.seal(c.Kit, in.APIKey); err != nil {
		return err
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := alone(c.Context(), tx); err != nil {
			return err
		}
		if err := s.checkReverse(c.Context(), tx); err != nil {
			return err
		}
		_, err := tx.Exec(c.Context(), `INSERT INTO dns_servers (id, name, api_url, api_key_enc, server_id, ca, name_servers, kind, soa, ttl, parents, reserved, hold_days, paused, created_at, updated_at, reverse_zones)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15, $16)`, s.args()...)
		return err
	}); err != nil {
		return serverNameTaken(err)
	}
	return answerServer(c, http.StatusCreated, s)
}

func changeServer(c *api.Call) error {
	var in settings
	if err := read(c, &in); err != nil {
		return err
	}
	var s server
	if err := c.Tx(func(tx pgx.Tx) (err error) {
		if err := alone(c.Context(), tx); err != nil {
			return err
		}
		if s, err = serverByID(c.Context(), tx, c.Param("id")); err != nil {
			return err
		}
		before := s
		if err := in.into(c.Kit, &s); err != nil {
			return err
		}
		// Otherwise somebody could have the key sent to a server of theirs. The
		// authority decides who can pass as the server too.
		if in.APIKey == "" && (s.URL != before.URL || s.CA != before.CA) {
			return bad("Type the key again, because the address of the API or its certificate authority is another one")
		}
		if in.APIKey != "" {
			if err := s.seal(c.Kit, in.APIKey); err != nil {
				return err
			}
		}
		if err := s.checkReverse(c.Context(), tx); err != nil {
			return err
		}
		_, err = tx.Exec(c.Context(), `UPDATE dns_servers SET name = $2, api_url = $3, api_key_enc = $4, server_id = $5, ca = $6, name_servers = $7, kind = $8, soa = $9, ttl = $10, parents = $11, reserved = $12,
			hold_days = $13, paused = $14, updated_at = $15, reverse_zones = $16 WHERE id = $1`, s.args()...)
		return err
	}); err != nil {
		return serverNameTaken(err)
	}
	return answerServer(c, http.StatusOK, s)
}

// letGo refuses while there are zones, and otherwise deletes the attempts to make
// one.
func letGo(ctx context.Context, tx pgx.Tx, what, where string, args ...any) error {
	rows, err := tx.Query(ctx, `SELECT name FROM dns_zones WHERE `+where+` AND state <> 'waiting' ORDER BY name`, args...)
	if err != nil {
		return err
	}
	there, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if n := len(there); n > 0 {
		list := strings.Join(there[:min(n, 5)], ", ")
		if n > 5 {
			list += fmt.Sprintf(" and %d more", n-5)
		}
		return conflict("%s is still used by the zones %s. Delete them first.", what, list)
	}
	_, err = tx.Exec(ctx, `DELETE FROM dns_zones WHERE `+where, args...)
	return err
}

func removeServer(c *api.Call) error {
	id := c.Param("id")
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := alone(c.Context(), tx); err != nil {
			return err
		}
		s, err := serverByID(c.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := s.keepsNames(c.Context(), tx, []string{}); err != nil {
			return err
		}
		if err := letGo(c.Context(), tx, "The DNS server "+s.Name, `server_id = $1`, id); err != nil {
			return err
		}
		for _, table := range []string{`dns_grants WHERE server_id`, `dns_servers WHERE id`} {
			if _, err := tx.Exec(c.Context(), `DELETE FROM `+table+` = $1`, id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}

func setGrant(c *api.Call) error {
	var in struct {
		Most    *int
		Parents []string
	}
	if err := read(c, &in); err != nil {
		return err
	}
	if in.Most == nil || *in.Most < 0 || *in.Most > 10000 {
		return bad("Say how many zones the virtual datacenter may have, from 0 to 10000")
	}
	parents, err := names("parent domain", in.Parents, ascii)
	if err != nil {
		return err
	}
	id, of := c.Param("id"), c.Param("vdcId")
	if p, err := vdc.ByID(c.Context(), c.DB, of); err != nil {
		return err
	} else if p.Gone {
		return missing("virtual datacenter")
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := alone(c.Context(), tx); err != nil {
			return err
		}
		s, err := serverByID(c.Context(), tx, id)
		if err != nil {
			return err
		}
		for _, p := range parents {
			if !slices.Contains(s.Parents, p) {
				return bad("%s is no parent domain of this DNS server", p)
			}
		}
		done, err := tx.Exec(c.Context(), `INSERT INTO dns_grants AS g (vdc_id, server_id, most, parents, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $5)
			ON CONFLICT (vdc_id) DO UPDATE SET most = excluded.most, parents = excluded.parents, updated_at = excluded.updated_at WHERE g.server_id = excluded.server_id`, of, id, *in.Most, parents, now())
		if err == nil && done.RowsAffected() == 0 {
			err = conflict("This virtual datacenter uses another DNS server. Take that from it first.")
		}
		return err
	}); err != nil {
		return err
	}
	all, err := grants(c.Context(), c.DB, `WHERE g.vdc_id = $1`, of)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return errors.New("the grant is gone")
	}
	return c.JSON(http.StatusOK, all[0])
}

func removeGrant(c *api.Call) error {
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := alone(c.Context(), tx); err != nil {
			return err
		}
		done, err := tx.Exec(c.Context(), `DELETE FROM dns_grants WHERE vdc_id = $1 AND server_id = $2`, c.Param("vdcId"), c.Param("id"))
		if err != nil {
			return err
		}
		if done.RowsAffected() == 0 {
			return missing("grant")
		}
		return letGo(c.Context(), tx, "The DNS server", `vdc_id = $1`, c.Param("vdcId"))
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}
