package balancers

import "net/netip"

// The identifiers of the examples. The first two also name their certificates.
const (
	firstExample  = "11111111-2222-3333-4444-555555555501"
	secondExample = "11111111-2222-3333-4444-555555555502"
	thirdExample  = "11111111-2222-3333-4444-555555555503"
)

// examplePlace is where a machine of the examples stands.
var examplePlace = place{Own: netip.MustParseAddr("10.0.0.5"), Peer: netip.MustParseAddr("10.0.0.6"), Inside: "ens18", Outside: "ens19",
	Public: netip.MustParsePrefix("203.0.113.20/24"), Gateway: netip.MustParseAddr("203.0.113.1")}

// kinds has one configuration of every kind that this program writes. The programs of a new
// template read all of them before a balancer is made from it, and so do those of Ubuntu in
// a test. certificates are the SHA-256 of two files, by the first two identifiers.
func kinds(certificates map[string]string) map[string]setup {
	at := func(id int, address string, port, weight int) target {
		return target{ID: id, Address: netip.MustParseAddr(address), Port: port, Weight: weight}
	}
	from := func(networks ...string) (out []netip.Prefix) {
		for _, n := range networks {
			out = append(out, netip.MustParsePrefix(n))
		}
		return out
	}
	const everybody = "0.0.0.0/0"
	tcp := listener{portSettings: portSettings{ID: firstExample, Port: 5432, Protocol: plainTCP, Sources: from("198.51.100.0/24", "192.0.2.7/32"), Limit: 200, IdleSeconds: 3600, Method: bySource, ProxyProtocol: true,
		Check: check{Type: connects, Every: 5, Fall: 3, Rise: 2}}, Next: 8, Targets: []target{at(3, "10.0.0.11", 5432, 1), at(7, "10.0.0.12", 5433, 10)}}
	pass := listener{portSettings: portSettings{ID: secondExample, Port: 443, Protocol: passthrough, Sources: from(everybody), IdleSeconds: 60, Method: leastBusy,
		Check: check{Type: asks, Path: "/health?full=1", Host: "www.example.test", Every: 2, Fall: 1, Rise: 1}}, Next: 2, Targets: []target{at(1, "10.0.0.11", 8443, 1)}}
	web := listener{portSettings: portSettings{ID: firstExample, Port: 80, Protocol: plainHTTP, Sources: from(everybody), IdleSeconds: 60, Method: inTurn,
		Check: check{Type: asks, Path: "/", Every: 60, Fall: 10, Rise: 10}}, Next: 2, Targets: []target{at(1, "10.0.0.11", 8080, 100)}}
	secure, redirect, silent, nobody := web, web, pass, tcp
	secure.ID, secure.Port, secure.Protocol, secure.Certificates = thirdExample, 443, endsTLS, []string{firstExample, secondExample}
	redirect.Redirect, redirect.Targets = true, nil
	silent.Port, silent.Check = 8443, check{Type: connects, Every: 5, Fall: 3, Rise: 2}
	nobody.ID, nobody.Port, nobody.Targets = thirdExample, 25, nil

	out := map[string]setup{}
	for name, one := range map[string]struct {
		size string
		all  []listener
	}{
		"tcp":         {"small", []listener{tcp}},
		"passthrough": {"medium", []listener{pass}},
		"tls-check":   {"medium", []listener{silent}},
		"http":        {"small", []listener{web}},
		"https":       {"large", []listener{secure, redirect}},
		"no-targets":  {"small", []listener{nobody}},
		"empty":       {"small", nil},
	} {
		out[name] = setup{Public: examplePlace.Public.Addr(), Network: netip.MustParsePrefix("10.0.0.0/24"), Size: one.size, Listeners: one.all, Certificates: certificates}
	}
	return out
}
