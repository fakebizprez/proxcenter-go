package proxmox

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// parseIP reads an address with or without brackets or a zone. An IPv4
// address inside an IPv6 one counts as the IPv4 address.
func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]")
	s, _, _ = strings.Cut(s, "%")
	ip, err := netip.ParseAddr(s)
	return ip.Unmap(), err == nil
}

var (
	carrierNAT   = netip.MustParsePrefix("100.64.0.0/10")
	thisNetwork  = netip.MustParsePrefix("0.0.0.0/8")
	metadataIPv6 = netip.MustParseAddr("fd00:ec2::254")
)

// IsPrivateIP reports whether host is an address that is not reachable from
// the internet. A host name is not.
func IsPrivateIP(host string) bool {
	ip, ok := parseIP(host)
	if !ok {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
		carrierNAT.Contains(ip) || thisNetwork.Contains(ip) || ip.Is6() && ip.IsMulticast()
}

// isSearchableIP reports whether an address is worth finding a host by.
func isSearchableIP(s string) bool {
	s, _, _ = strings.Cut(s, "/")
	ip, ok := parseIP(s)
	return ok && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast() &&
		(ip.Is6() || !thisNetwork.Contains(ip) && ip.As4()[0] < 224)
}

var hostPort = regexp.MustCompile(`^([^:]*):\d+$`)

// Hostname returns the bare host of a URL or of "host:port".
func Hostname(s string) string {
	if a, err := parseAddress(s); err == nil {
		return a.bareHost()
	}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 0 {
			return s[1:end]
		}
	}
	if m := hostPort.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return s
}

// ValidCIDR reports whether s is "address/prefix", IPv4 or IPv6.
func ValidCIDR(s string) bool {
	_, err := netip.ParsePrefix(s)
	return err == nil
}

// blockedAddress says why a customer's connection may not use an address, or "".
func blockedAddress(ip netip.Addr) string {
	switch {
	case ip.IsLoopback():
		return "loopback address"
	case ip.IsUnspecified() || thisNetwork.Contains(ip):
		return "unspecified address"
	case ip.Is4() && ip.IsLinkLocalUnicast():
		return "link-local address (cloud metadata range)"
	case ip.IsLinkLocalUnicast():
		return "link-local address"
	case ip == metadataIPv6:
		return "cloud metadata address"
	}
	return ""
}

var hasScheme = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)

// TenantURLRefusal says why a customer tenant may not use baseURL for a
// connection, or "" when it may. The server opens that URL itself, so it must
// not lead to this machine or to a cloud metadata service. Private ranges are
// allowed, because clusters live there. lookup may be nil.
//
// Node accepts any scheme here. Go refuses all but http and https.
func TenantURLRefusal(ctx context.Context, baseURL string, lookup func(context.Context, string) ([]string, error)) string {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	text := strings.TrimSpace(baseURL)
	full := text
	if !hasScheme.MatchString(text) {
		full = "https://" + text
	}
	a, err := parseAddress(full)
	if err != nil {
		return fmt.Sprintf(`Connection address "%s" is not a valid URL`, text)
	}
	host := a.bareHost()
	refuse := func(why string) string {
		return fmt.Sprintf(`Connection address "%s" is not allowed: %s`, host, why)
	}
	switch {
	case host == "localhost" || strings.HasSuffix(host, ".localhost"):
		return refuse("loopback address")
	case host == "metadata" || host == "metadata.google.internal":
		return refuse("cloud metadata address")
	}
	if ip, ok := parseIP(host); ok {
		host = ip.String()
		if why := blockedAddress(ip); why != "" {
			return refuse(why)
		}
		return ""
	}
	found, err := lookup(ctx, host)
	if err != nil || len(found) == 0 {
		return fmt.Sprintf(`Connection address "%s" does not resolve from this server`, host)
	}
	for _, s := range found {
		ip, ok := parseIP(s)
		if !ok {
			return refuse("it resolves to something that is not an address")
		}
		if why := blockedAddress(ip); why != "" {
			return refuse(fmt.Sprintf("it resolves to %s, a %s", s, why))
		}
	}
	return ""
}
