package tenantdns

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/fakebizprez/proxcenter-go/backend/api"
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
		out = append(out, registered(host))
	}
	return out
}
