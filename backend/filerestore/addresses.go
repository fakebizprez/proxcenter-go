package filerestore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// A super admin of the provider reaches all of the infrastructure anyway and may
// restore to any SSH host. Anyone else is held to the addresses the guest itself
// reports. A tenant is root in its guest and can make it report anything, so an
// address of the infrastructure is refused as well: otherwise the server could
// be used to look around in the management network.

const notTheGuest = "SSH host must be one of the guest's addresses"

// address reads an IP address. One of IPv4 written as IPv6 is that IPv4 address,
// because it leads to the same host.
func address(s string) (netip.Addr, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]")
	s, _, _ = strings.Cut(s, "%")
	a, err := netip.ParseAddr(s)
	return a.Unmap(), err == nil
}

// long writes an address with all its groups, as Node does.
func long(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	b, groups := a.As16(), make([]string, 8)
	for i := range groups {
		groups[i] = fmt.Sprintf("%x", int(b[2*i])<<8|int(b[2*i+1]))
	}
	return strings.Join(groups, ":")
}

var prefixEnd = regexp.MustCompile(`/\d+$`)

// addressesOf asks for the addresses of a guest, without those that never lead
// to it from here.
func addressesOf(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, g guest) ([]netip.Addr, error) {
	path := g.path() + "/interfaces"
	if g.Type == "qemu" {
		path = g.path() + "/agent/network-get-interfaces"
	}
	answer, err := ask(ctx, p, conn, proxmox.Request{Path: path, Timeout: 15 * time.Second})
	if err != nil {
		return nil, err
	}
	var found []netip.Addr
	add := func(v any) {
		s, _ := v.(string)
		a, ok := address(prefixEnd.ReplaceAllString(s, ""))
		if ok && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !slices.Contains(found, a) {
			found = append(found, a)
		}
	}
	if g.Type != "qemu" {
		for _, i := range objects(answer) {
			add(i["inet"])
			add(i["inet6"])
		}
		return found, nil
	}
	if o, ok := answer.(row); ok {
		answer = o["result"]
	}
	for _, i := range objects(answer) {
		for _, a := range objects(i["ip-addresses"]) {
			add(a["ip-address"])
		}
	}
	return found, nil
}

// checkHost refuses an SSH host the caller may not reach, and returns the address
// to connect to. The refusal is the same for a strange host and for one of the
// infrastructure, so it gives nothing away.
func (a *area) checkHost(c *api.Call, conn proxmox.Connection, g guest, host string) (string, error) {
	refuse := func(message string, addresses []netip.Addr) (string, error) {
		shown := []string{}
		for _, a := range addresses {
			shown = append(shown, long(a))
		}
		return "", &api.Refusal{Status: http.StatusBadRequest, Body: row{"error": message, "addresses": shown}}
	}
	own, err := addressesOf(c.Context(), c.Proxmox, conn, g)
	if err != nil {
		infra, unknown := c.Infra()
		if unknown != nil {
			return "", unknown
		}
		why := []rune(hide(infra.Kind == tenant.IaaS, err).Error())
		return refuse(notTheGuest+" (they could not be resolved: "+string(why[:min(200, len(why))])+")", nil)
	}
	at, ok := address(host)
	if !ok || !slices.Contains(own, at) {
		return refuse(notTheGuest, own)
	}
	ours, err := a.infrastructure(c, at)
	if err != nil {
		return "", err
	}
	if ours[at] {
		c.Log.Warn("a guest reports an address of the infrastructure as its own: SSH to it is refused", "vmid", g.VMID, "address", at)
		return refuse(notTheGuest, slices.DeleteFunc(own, func(a netip.Addr) bool { return ours[a] }))
	}
	return at.String(), nil
}

// infrastructure lists the addresses of every connection and node, and of the
// server itself. When wanted is known without asking for names, no name is
// looked up. A name that cannot be looked up now refuses the request, because it
// could be the one that matters.
func (a *area) infrastructure(c *api.Call, wanted netip.Addr) (map[netip.Addr]bool, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT "baseUrl", true FROM "Connection" UNION ALL SELECT ip, false FROM "ManagedHost" WHERE ip IS NOT NULL
		UNION ALL SELECT "sshAddress", false FROM "ManagedHost" WHERE "sshAddress" IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []string
	addURL := func(s string) {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
		}
	}
	for rows.Next() {
		var host string
		var isURL bool
		if err := rows.Scan(&host, &isURL); err != nil {
			return nil, err
		}
		if isURL {
			addURL(host)
		} else {
			hosts = append(hosts, host)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	addURL(c.Getenv("ORCHESTRATOR_URL"))
	addURL(c.Getenv("DATABASE_URL"))
	mine, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, m := range mine {
		hosts = append(hosts, prefixEnd.ReplaceAllString(m.String(), ""))
	}
	known, names := map[netip.Addr]bool{}, map[string]bool{}
	for _, h := range hosts {
		if at, ok := address(h); ok {
			known[at] = true
		} else {
			names[strings.ToLower(h)] = true
		}
	}
	if known[wanted] {
		return known, nil
	}
	ctx, cancel := context.WithTimeout(c.Context(), 3*time.Second)
	defer cancel()
	type found struct {
		addresses []string
		err       error
	}
	answers := make(chan found, len(names))
	for name := range names {
		go func() {
			addresses, err := a.lookup(ctx, name)
			answers <- found{addresses, err}
		}()
	}
	for range names {
		f := <-answers
		var no *net.DNSError
		if f.err != nil && !(errors.As(f.err, &no) && no.IsNotFound) {
			c.Log.Error("cannot look up a host of the infrastructure", "error", f.err)
			return nil, api.Refuse(http.StatusServiceUnavailable, "The SSH host cannot be checked now, try again later")
		}
		for _, s := range f.addresses {
			if at, ok := address(s); ok {
				known[at] = true
			}
		}
	}
	return known, nil
}

type row = map[string]any

// objects returns the objects of a list.
func objects(v any) []row {
	list, _ := v.([]any)
	out := []row{}
	for _, item := range list {
		if o, ok := item.(row); ok {
			out = append(out, o)
		}
	}
	return out
}

func (g guest) path() string {
	return "/nodes/" + proxmox.Escape(g.Node) + "/" + g.Type + "/" + loose.Text(float64(g.VMID))
}

// ask sends a request to Proxmox VE and decodes the answer.
func ask(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, r proxmox.Request) (v any, err error) {
	raw, err := p.PVE(ctx, conn, r)
	return decode(raw, err)
}
