package balancers

import (
	"errors"
	"fmt"
	"net/netip"
)

// setup is everything the file of HAProxy is built from. Both machines of a balancer
// run the same one.
type setup struct {
	Public    netip.Addr
	Network   netip.Prefix // of the tenant. No target is outside of it
	Size      string
	Listeners []listener
	// Certificates has the SHA-256 of the file of each certificate, by its identifier.
	Certificates map[string]string
}

// Where things are in a machine. Only root can open the folder. The lines below repeat
// these names, because a line is made of constants.
const (
	secretFolder = "/etc/haproxy/pxc"
	haproxyFile  = "/etc/haproxy/haproxy.cfg"
	aliveFile    = "/etc/keepalived/keepalived.conf"
)

// haproxy writes the file, and returns the SHA-256 of all of it but the line that
// tells this SHA-256. HAProxy shows that line, so the server knows what runs.
func (s setup) haproxy() (text, sum string, err error) {
	size, known := sizeOf(s.Size)
	if !known {
		return "", "", fmt.Errorf("there is no size %q", s.Size)
	}
	if err := fitTogether(s.Listeners); err != nil {
		return "", "", err
	}
	if twice(s.Listeners, func(l listener) string { return l.ID }) {
		return "", "", errors.New("two listeners have the same identifier")
	}
	var head, rest lines
	head.add("global")
	rest.add("    user haproxy")
	rest.add("    group haproxy")
	rest.add("    chroot /var/lib/haproxy")
	rest.add("    log /dev/log local0 notice")
	rest.add("    stats socket /run/haproxy/admin.sock mode 600 level admin expose-fd listeners")
	rest.add("    stats timeout 10s")
	rest.add("    server-state-file /etc/haproxy/pxc/state")
	rest.add("    hard-stop-after 30m")
	rest.add("    maxconn %s", number(size.Connections))
	rest.add("    crt-base /etc/haproxy/pxc")
	rest.add("    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets")
	rest.add("    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305")
	rest.add("    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")
	rest.add("")
	rest.add("defaults")
	rest.add("    log global")
	rest.add("    option dontlognull")
	rest.add("    option redispatch")
	rest.add("    timeout connect 5s")
	rest.add("    timeout http-request 10s")
	rest.add("    timeout http-keep-alive 10s")
	rest.add("    load-server-state-from-file global")
	for i := range s.Listeners {
		s.front(&rest, &s.Listeners[i])
		if !s.Listeners[i].Redirect {
			s.back(&rest, &s.Listeners[i])
		}
	}
	sum = sumOf(head.text.String() + rest.text.String())
	head.add("    description pxc-%s", digest(sum))
	if err := errors.Join(head.err, rest.err); err != nil {
		return "", "", err
	}
	return head.text.String() + rest.text.String(), sum, nil
}

// front writes what clients meet.
func (s setup) front(out *lines, l *listener) {
	id, at := identity(l.ID), socket{s.Public, l.Port}
	out.add("")
	out.add("frontend in-%s", id)
	if l.speaksHTTP() {
		out.add("    mode http")
	} else {
		out.add("    mode tcp")
	}
	if l.Protocol == endsTLS {
		form, values := fixed("    bind %s ssl alpn h2,http/1.1"), []value{at}
		for _, c := range l.Certificates {
			form += " crt %s.pem"
			values = append(values, digest(s.Certificates[c]))
		}
		out.add(form, values...)
	} else {
		out.add("    bind %s", at)
	}
	if l.Limit > 0 {
		out.add("    maxconn %s", number(l.Limit))
	}
	for _, from := range l.Sources {
		out.add("    acl allowed src %s", network(from))
	}
	out.add("    tcp-request connection reject unless allowed")
	out.add("    timeout client %ss", number(l.IdleSeconds))
	if l.speaksHTTP() {
		// A name with an underscore could pass for one of those below at a target.
		out.add("    option http-restrict-req-hdr-names delete")
	}
	if l.Redirect {
		out.add("    http-request redirect prefix https://%%[req.hdr(host),host_only] code 307")
		return
	}
	if l.speaksHTTP() {
		out.add("    http-request del-header Forwarded")
		out.add("    http-request del-header X-Real-IP")
		out.add("    http-request set-header X-Forwarded-For %%[src]")
		if l.Protocol == endsTLS {
			out.add("    http-request set-header X-Forwarded-Proto https")
		} else {
			out.add("    http-request set-header X-Forwarded-Proto http")
		}
	}
	out.add("    default_backend to-%s", id)
}

// back writes the targets.
func (s setup) back(out *lines, l *listener) {
	out.add("")
	out.add("backend to-%s", identity(l.ID))
	if l.speaksHTTP() {
		out.add("    mode http")
		out.add("    timeout tunnel %ss", number(l.IdleSeconds))
	} else {
		out.add("    mode tcp")
	}
	out.add("    timeout server %ss", number(l.IdleSeconds))
	switch l.Method {
	case leastBusy:
		out.add("    balance leastconn")
	case bySource:
		out.add("    balance source")
		out.add("    hash-type consistent")
	default:
		out.add("    balance roundrobin")
	}
	host := l.Check.Host
	if l.Check.Type == asks {
		out.add("    option httpchk")
		if host == "" {
			out.add("    http-check send meth GET uri %s", location(l.Check.Path))
		} else {
			out.add("    http-check send meth GET uri %s ver HTTP/1.1 hdr Host %s", location(l.Check.Path), hostname(host))
		}
		out.add("    http-check expect status 200-399")
	}
	if twice(l.Targets, func(t target) int { return t.ID }) && out.err == nil {
		out.err = errors.New("two targets of a listener have the same number")
	}
	for _, t := range l.Targets {
		if (t.ID < 1 || !s.Network.Contains(t.Address)) && out.err == nil {
			out.err = fmt.Errorf("a balancer cannot have the target %d at %s", t.ID, t.Address)
		}
		form := fixed("    server t%s %s id %s weight %s check inter %ss fall %s rise %s")
		values := []value{number(t.ID), socket{t.Address, t.Port}, number(t.ID), number(t.Weight), number(l.Check.Every), number(l.Check.Fall), number(l.Check.Rise)}
		if l.Protocol == passthrough {
			form += " check-ssl verify none"
			if host != "" {
				form += " check-sni %s"
				values = append(values, hostname(host))
			}
		}
		if l.ProxyProtocol {
			form += " send-proxy-v2"
		}
		out.add(form, values...)
	}
}

// place is where one machine of a balancer stands, for keepalived.
type place struct {
	Own, Peer       netip.Addr // the two private addresses
	Inside, Outside string     // the names of the cards on the network of the tenant and on the public one
	Public          netip.Prefix
	Gateway         netip.Addr // of the public network
}

// keepalived writes the file. Its messages go straight to the other machine, and
// never to a group, because guests of the tenant may use VRRP as well.
func (p place) keepalived() (string, error) {
	if p.Own == p.Peer || p.Inside == p.Outside || !p.Public.Contains(p.Gateway) || p.Public.Addr() == p.Gateway {
		return "", errors.New("a machine of a balancer needs another one as its peer, two cards, and a gateway in the public network")
	}
	var out lines
	out.add("global_defs {")
	out.add("    router_id pxc")
	out.add("    enable_script_security")
	out.add("    script_user root")
	out.add("    vrrp_check_unicast_src")
	out.add("    vrrp_garp_master_refresh 60")
	out.add("}")
	out.add("")
	out.add("vrrp_script haproxy {")
	out.add(`    script "/usr/bin/pkill -0 -x haproxy"`)
	out.add("    interval 2")
	out.add("    timeout 2")
	out.add("    fall 2")
	out.add("    rise 2")
	out.add("}")
	out.add("")
	out.add("vrrp_instance balancer {")
	out.add("    state BACKUP")
	out.add("    nopreempt")
	out.add("    interface %s", card(p.Inside))
	out.add("    virtual_router_id 51")
	out.add("    priority 100")
	out.add("    advert_int 1")
	out.add("    unicast_src_ip %s", address(p.Own))
	out.add("    unicast_peer {")
	out.add("        %s", address(p.Peer))
	out.add("    }")
	out.add("    track_interface {")
	out.add("        %s", card(p.Outside))
	out.add("    }")
	out.add("    virtual_ipaddress {")
	out.add("        %s dev %s", network(p.Public), card(p.Outside))
	out.add("    }")
	out.add("    virtual_routes {")
	out.add("        0.0.0.0/0 via %s dev %s", address(p.Gateway), card(p.Outside))
	out.add("    }")
	out.add("    track_script {")
	out.add("        haproxy")
	out.add("    }")
	out.add("}")
	if out.err != nil {
		return "", out.err
	}
	return out.text.String(), nil
}
