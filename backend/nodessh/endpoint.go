package nodessh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const defaultPort = 22

// Target is where to connect. Port 0 means the port is not known: the node's
// own port applies when the host tells which node it is, or the connection's.
type Target struct {
	Host string
	Port int
}

func (t Target) String() string {
	switch {
	case !validPort(t.Port):
		return t.Host
	case strings.Contains(t.Host, ":"):
		return fmt.Sprintf("[%s]:%d", t.Host, t.Port)
	}
	return fmt.Sprintf("%s:%d", t.Host, t.Port)
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

// firstPort returns the first valid port, or 22.
func firstPort(ports ...int) int {
	for _, p := range ports {
		if validPort(p) {
			return p
		}
	}
	return defaultPort
}

var (
	ipv4Shape     = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){3}$`)
	ipv6Shape     = regexp.MustCompile(`^[0-9A-Fa-f:]+(?:\.[0-9]{1,3}){0,3}$`)
	hostnameShape = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)
	hostPort      = regexp.MustCompile(`^([^:]*):[0-9]+$`)
	vmbrName      = regexp.MustCompile(`^vmbr[0-9]+$`)
)

// ValidAddress reports whether an SSH address set by a user is a bare IP
// address or host name, with no scheme, path, user or port.
func ValidAddress(address string) bool {
	host := trim(address)
	if ipv4Shape.MatchString(host) {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is4()
	}
	if strings.Contains(host, ":") {
		groups := strings.Count(host, ":") + 1
		return ipv6Shape.MatchString(host) && !strings.Contains(host, ":::") && strings.Count(host, "::") <= 1 && groups >= 3 && groups <= 8
	}
	return len(host) <= 253 && hostnameShape.MatchString(host)
}

// Interface is a network interface of a node, as Proxmox lists it.
type Interface struct {
	Name     string `json:"iface"`
	Type     string `json:"type"`
	Address  string `json:"address"`
	Gateway  string `json:"gateway"`
	Gateway6 string `json:"gateway6"`
}

// Networks asks Proxmox for the interfaces of a node (/nodes/{node}/network).
type Networks interface {
	NodeNetworks(ctx context.Context, connectionID, node string) ([]Interface, error)
}

// Connection is what the resolver needs to know about a connection.
type Connection struct {
	ID          string
	BaseURL     string
	BehindProxy bool
	SSHPort     int // 0 to read it from the database
}

// Endpoint is where a node answers SSH. Source is "override" for an address set
// by a user, or "proxmox".
type Endpoint struct {
	Target
	Source string
}

// Resolver finds the SSH address of a node.
type Resolver struct {
	DB       *pgxpool.Pool
	Networks Networks
	// LookupIPv4 resolves a node name. The system resolver is used when nil.
	LookupIPv4 func(ctx context.Context, name string) ([]string, error)
}

type managedHost struct {
	ip, address string
	port        int
}

// host returns the stored row of a node, or nil. Node takes a failed read for
// no row. That loses the address and port a user set, and behind one public
// address the port is all that tells two nodes apart, so here it is an error.
func (r *Resolver) host(ctx context.Context, connectionID, node string) (*managedHost, error) {
	if connectionID == "" {
		return nil, nil
	}
	var h managedHost
	err := r.DB.QueryRow(ctx, `SELECT coalesce(ip, ''), coalesce("sshAddress", ''), coalesce("sshPort", 0) FROM "ManagedHost"
		WHERE "connectionId" = $1 AND node = $2`, connectionID, node).Scan(&h.ip, &h.address, &h.port)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the SSH settings of a node: %w", err)
	}
	return &h, nil
}

// Endpoint returns the SSH address and port of a node. What the user set for
// the node wins over what Proxmox reports.
func (r *Resolver) Endpoint(ctx context.Context, c Connection, node string) (Endpoint, error) {
	h, err := r.host(ctx, c.ID, node)
	if err != nil {
		return Endpoint{}, err
	}
	if !validPort(c.SSHPort) && c.ID != "" {
		err := r.DB.QueryRow(ctx, `SELECT "sshPort" FROM "Connection" WHERE id = $1`, c.ID).Scan(&c.SSHPort)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return Endpoint{}, fmt.Errorf("read the SSH port of a connection: %w", err)
		}
	}
	port := firstPort(c.SSHPort)
	if h != nil {
		port = firstPort(h.port, c.SSHPort)
		if address := trim(h.address); address != "" {
			return Endpoint{Target{address, port}, "override"}, nil
		}
	}
	address, err := r.reported(ctx, c, node, h)
	if err != nil {
		return Endpoint{}, err
	}
	return Endpoint{Target{address, port}, "proxmox"}, nil
}

// reported finds the address without the user's setting: the stored one, the
// management interface, DNS, the address of the connection, then the name.
//
// A private address is replaced by that of the connection when the connection
// has a public address and exactly this one node. VerifyTarget must then check
// the host before anything destructive.
func (r *Resolver) reported(ctx context.Context, c Connection, node string, h *managedHost) (string, error) {
	connHost := hostOf(c.BaseURL)
	usable := connHost != "" && !c.BehindProxy
	single := false
	if usable && !isPrivate(connHost) && h != nil {
		var count int
		err := r.DB.QueryRow(ctx, `SELECT count(*) FROM "ManagedHost" WHERE "connectionId" = $1`, c.ID).Scan(&count)
		single = err == nil && count == 1
	}
	pick := func(ip string) string {
		if single && isPrivate(ip) {
			return connHost
		}
		return ip
	}

	if h != nil && h.ip != "" {
		return pick(h.ip), nil
	}
	if r.Networks != nil {
		if list, err := r.Networks.NodeNetworks(ctx, c.ID, node); err == nil {
			if ip := managementIP(list); ip != "" {
				return pick(ip), nil
			}
		}
	}
	// Only a real node name may be looked up or become a host.
	name, invalidName := NodeName(node)
	if invalidName == nil {
		lookup := r.LookupIPv4
		if lookup == nil {
			lookup = lookupIPv4
		}
		if ips, err := lookup(ctx, name); err == nil && len(ips) > 0 && ips[0] != "" {
			return pick(ips[0]), nil
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if usable {
		return connHost, nil
	}
	return name, invalidName
}

func lookupIPv4(ctx context.Context, name string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", name)
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out, err
}

// managementIP picks the interface with a gateway, then vmbr0, then any
// bridge, then the first one with an address.
func managementIP(list []Interface) string {
	for _, match := range []func(Interface) bool{
		func(i Interface) bool { return i.Gateway != "" || i.Gateway6 != "" },
		func(i Interface) bool { return i.Name == "vmbr0" },
		func(i Interface) bool {
			return i.Type == "bridge" || i.Type == "OVSBridge" || vmbrName.MatchString(i.Name)
		},
		func(Interface) bool { return true },
	} {
		for _, i := range list {
			if i.Address != "" && !strings.HasPrefix(i.Address, "127.") && match(i) {
				return i.Address
			}
		}
	}
	return ""
}

// targetPort returns the port for a target. A host without a port takes the
// port of the nodes it matches, when they all agree.
func targetPort(ctx context.Context, db *pgxpool.Pool, connectionID string, t Target, connPort int) (int, error) {
	host := trim(t.Host)
	if validPort(t.Port) || host == "" {
		return firstPort(t.Port, connPort), nil
	}
	var port int
	err := db.QueryRow(ctx, `SELECT coalesce(min("sshPort"), 0) FROM "ManagedHost"
		WHERE "connectionId" = $1 AND ("sshAddress" = $2 OR ("sshAddress" IS NULL AND ip = $2))
		HAVING count(DISTINCT coalesce("sshPort", 0)) = 1`, connectionID, host).Scan(&port)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		// Node falls back to the connection's port, which can be another node's.
		return 0, fmt.Errorf("read node SSH port: %w", err)
	}
	return firstPort(port, connPort), nil
}

// hostOf returns the host of a URL or of a bare "host[:port]".
func hostOf(address string) string {
	if h := urlHost(address); h != "" {
		return h
	}
	h := trim(address)
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 0 {
			return h[1:end]
		}
	}
	if m := hostPort.FindStringSubmatch(h); m != nil {
		return m[1]
	}
	return h
}

// isPrivate reports whether host is an IP address that cannot be reached over
// the internet. A name is not.
func isPrivate(host string) bool {
	h := strings.TrimSuffix(strings.TrimPrefix(trim(host), "["), "]")
	h, _, _ = strings.Cut(h, "%")
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		shared := b[0] == 100 && b[1]&0xc0 == 64 // 100.64.0.0/10, for carriers
		return b[0] == 0 || shared || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsPrivate()
}

// What an error says when the node did not answer at all.
var noAnswer = []string{
	"etimedout", "ehostunreach", "enetunreach", "econnrefused", "enotfound", "eai_again",
	"timed out while waiting for handshake", "ssh connection timeout", "i/o timeout",
	"no route to host", "network is unreachable", "connection refused",
}

// TargetError explains a failed SSH call to a node. When a node at a private
// address did not answer, it points to the address setting.
func TargetError(node string, t Target, reason string) string {
	cause := trim(reason)
	silent := cause == ""
	for _, marker := range noAnswer {
		silent = silent || strings.Contains(strings.ToLower(cause), marker)
	}
	if silent && isPrivate(t.Host) {
		why := ""
		if cause != "" {
			why = " (" + cause + ")"
		}
		return fmt.Sprintf("Could not reach node '%s' at %s over SSH%s. That looks like a private address, not reachable from ProxCenter (e.g. the node is behind NAT). Set an SSH address override for this node to the address you reach it on.", node, t, why)
	}
	if cause != "" {
		return cause
	}
	return fmt.Sprintf("Failed to reach node '%s' at %s over SSH.", node, t)
}

// WrongTargetError means a node could not be reached, or is another machine.
// Status is the HTTP status to answer with.
type WrongTargetError struct {
	Status  int
	Message string
}

func (e *WrongTargetError) Error() string { return e.Message }

// VerifyTarget checks which machine answers before a destructive command. It
// asks only when the target is the address of the connection, because the
// resolver may have put that in place of a private one.
func (r *Runner) VerifyTarget(ctx context.Context, c Connection, node string, t Target) error {
	if host := hostOf(c.BaseURL); host == "" || t.Host != host {
		return nil
	}
	probe, err := r.Run(ctx, c.ID, t, Command{Op: OpTest, Line: ShortHostnameCommand})
	if err != nil {
		return err
	}
	if !probe.Success {
		return &WrongTargetError{502, TargetError(node, t, probe.Error)}
	}
	short := func(name string) string {
		name, _, _ = strings.Cut(strings.ToLower(trim(name)), ".")
		return name
	}
	switch remote := short(probe.Output); remote {
	case "":
		return &WrongTargetError{409, fmt.Sprintf("Refusing the operation: could not read a hostname from the address resolved for node '%s' (%s), so its identity cannot be confirmed. Set a per-node SSH address override to the correct host.", node, t)}
	case short(node):
		return nil
	default:
		return &WrongTargetError{409, fmt.Sprintf("Refusing the operation: the address resolved for node '%s' (%s) reports hostname '%s'. This does not look like that node. Set a per-node SSH address override to the correct host.", node, t, remote)}
	}
}
