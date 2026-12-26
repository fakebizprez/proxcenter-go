package tenantdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

var (
	errNoName  = errors.New("that is no domain name")
	plainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	onlyDigits = regexp.MustCompile(`^[0-9]+$`)
)

// longest is the longest name in DNS.
const longest = 253

// ascii returns a domain or a host name in the form that DNS has: small letters,
// without a dot at the end, and other alphabets as “xn--”.
func ascii(name string) (string, error) {
	out, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if err != nil || len(out) > longest {
		return "", errNoName
	}
	out = strings.ToLower(out)
	labels := strings.Split(out, ".")
	for _, label := range labels {
		if !plainLabel.MatchString(label) {
			return "", errNoName
		}
	}
	// An address looks like a name otherwise.
	if len(labels) < 2 || onlyDigits.MatchString(labels[len(labels)-1]) {
		return "", errNoName
	}
	return out, nil
}

// within reports whether a name is a zone or below it. The zone "" is the root.
func within(name, zone string) bool {
	return name == zone || zone == "" || strings.HasSuffix(name, "."+zone)
}

// related reports whether one name is the other, or above or below it.
func related(a, b string) bool { return within(a, b) || within(b, a) }

// suffixOf returns the public suffix of a name. known is false for an ending
// that is not on the list.
func suffixOf(name string) (suffix string, known bool) {
	suffix, icann := publicsuffix.PublicSuffix(name)
	return suffix, icann || strings.Contains(suffix, ".")
}

// registered returns the domain somebody registered to have a name.
func registered(name string) string {
	if domain, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return domain
	}
	return name
}

// ownDomains are the registered domains of ProxCenter itself. A website in one of
// them can set cookies for ProxCenter.
func ownDomains(k *api.Kit) (out []string) {
	for _, setting := range []string{"NEXTAUTH_URL", "APP_URL"} {
		u, err := url.Parse(k.Getenv(setting))
		if err != nil {
			continue
		}
		host := canon(u.Hostname())
		if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") {
			continue
		}
		if clean, err := ascii(host); err == nil {
			host = clean // all other names have this form too
		}
		out = append(out, registered(host))
	}
	return out
}

// labels are never given below a parent domain without a person. Programs look
// for some of them by themselves, and visitors take the others for the provider.
var labels = strings.Fields(`www www1 www2 web mail mail1 mail2 email webmail smtp imap pop pop3 mx mx1 mx2 relay autodiscover autoconfig wpad isatap mta-sts openpgpkey
	admin administrator root sysadmin hostmaster postmaster webmaster abuse noc security support help helpdesk info status billing account accounts
	login logon signin signup sso auth oauth oidc saml idp identity password secure
	panel portal console dashboard cpanel whm plesk my customer customers api app apps cloud proxcenter proxmox pve pbs
	ns ns0 ns1 ns2 ns3 ns4 dns dns1 dns2 resolver ntp time ldap kerberos vpn proxy gateway router firewall ftp sftp ssh git cdn static assets localhost local`)

// checkLabel checks the form of a label below a parent domain.
func checkLabel(label string) error {
	if len(label) < 3 {
		return bad("A name below a parent domain has three letters or more")
	}
	if strings.HasPrefix(label, "xn--") {
		return bad("A name below a parent domain has only the letters a to z, digits and dashes")
	}
	return nil
}

// holding is a name that somebody has: a zone, or a name that is held.
type holding struct{ Name, Tenant, Row string }

// claim is a name that somebody wants.
type claim struct {
	name   string
	parent string // the parent domain above it, when that is why no proof is needed
	tenant string
	row    string // of the zone that is to be made
	mark   string
	// vouched says that a person of the provider decided about the name.
	vouched bool
}

// book is all that is known about who has which name.
type book struct {
	own      []string // the domains of ProxCenter
	reserved []string // the name servers, and what the provider adds
	parents  []string
	zones    []remote // on the server
	rows     []holding
	held     []holding
}

// readBook reads what the database knows, of all servers. The zones come from the
// server.
func readBook(ctx context.Context, k *api.Kit, db authz.Querier) (book, error) {
	b := book{own: ownDomains(k)}
	all, err := servers(ctx, db, ``)
	if err != nil {
		return b, err
	}
	for _, s := range all {
		b.reserved = slices.Concat(b.reserved, s.NameServers, s.Reserved)
		b.parents = append(b.parents, s.Parents...)
	}
	for _, part := range []struct {
		into *[]holding
		sql  string
	}{
		{&b.rows, `SELECT z.name, v.tenant_id, z.id FROM dns_zones z JOIN vdcs v ON v.id = z.vdc_id WHERE z.state <> 'waiting'`},
		{&b.held, `SELECT name, tenant_id, '' FROM dns_freed WHERE until > now() AT TIME ZONE 'UTC'`},
	} {
		rows, err := db.Query(ctx, part.sql)
		if err == nil {
			*part.into, err = pgx.CollectRows(rows, pgx.RowToStructByPos[holding])
		}
		if err != nil {
			return b, fmt.Errorf("read who has which name: %w", err)
		}
	}
	return b, nil
}

// refuse returns why a claim cannot be met, or "". The reason is for the log of
// the provider. A tenant only hears that the name is taken, because the reason can
// tell of somebody else.
func (b book) refuse(c claim) string {
	if within(c.name, "arpa") {
		return "it is below arpa"
	}
	if suffix, known := suffixOf(c.name); !known {
		return "nobody can register its ending"
	} else if suffix == c.name {
		return "it is a public suffix"
	}
	for _, own := range b.own {
		if related(c.name, own) {
			return "ProxCenter itself is in " + own
		}
	}
	label, _, _ := strings.Cut(c.name, ".")
	for _, r := range b.reserved {
		if strings.Contains(r, ".") && related(c.name, r) {
			return r + " is reserved"
		}
		if r == label && c.parent != "" && !c.vouched {
			return "its label is reserved"
		}
	}
	if c.parent != "" && !c.vouched && slices.Contains(labels, label) {
		return "its label is on the list of those that nobody gets"
	}
	for _, p := range b.parents {
		if related(c.name, p) && !(c.parent != "" && within(c.parent, p)) {
			return p + " is a parent domain"
		}
	}
	for _, r := range b.rows {
		if r.Row != c.row && related(c.name, r.Name) {
			return "there is a zone " + r.Name + " of the tenant " + r.Tenant
		}
	}
	for _, z := range b.zones {
		mine := z.Name == c.name && c.mark != "" && z.Account == c.mark
		above := c.parent != "" && within(c.parent, z.Name) // then its records count, see occupied
		if related(c.name, z.Name) && !mine && !above {
			return "there is a zone " + z.Name + " on the server"
		}
	}
	for _, h := range b.held {
		if h.Tenant != c.tenant && related(c.name, h.Name) {
			return h.Name + " is held for the tenant " + h.Tenant
		}
	}
	return ""
}

// above returns the zones of the server that answer for a name below a parent
// domain as long as it has no zone of its own.
func (b book) above(c claim) (out []string) {
	for _, z := range b.zones {
		if c.parent != "" && within(c.parent, z.Name) {
			out = append(out, z.Name)
		}
	}
	return out
}

// occupied reports whether a zone has a record at a name or below it.
func (z remote) occupied(name string) bool {
	return slices.ContainsFunc(z.Sets, func(s rrset) bool { return within(canon(s.Name), name) })
}
