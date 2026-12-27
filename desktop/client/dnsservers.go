package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// DNSServer is a PowerDNS server on which virtual datacenters have their domains, see
// docs/tenant-dns.md.
type DNSServer struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name"`
	Address     string   `json:"apiUrl"` // of its API
	HasKey      bool     `json:"hasKey"`
	ServerID    string   `json:"serverId"` // in the paths of the API, nearly always localhost
	CA          string   `json:"ca"`       // certificates in PEM, or "" for those everybody knows
	NameServers []string `json:"nameServers"`
	Kind        string   `json:"kind"` // Native or Master
	Start       struct {
		Contact string `json:"contact"`
		Refresh int    `json:"refresh"`
		Retry   int    `json:"retry"`
		Expire  int    `json:"expire"`
		Minimum int    `json:"minimum"`
	} `json:"soa"`
	Keep struct {
		Least int `json:"least"`
		Most  int `json:"most"`
	} `json:"ttl"` // how long others may remember a record, in seconds
	Parents  []string `json:"parents"`  // tenants get names right below them without a proof
	Reserved []string `json:"reserved"` // nobody gets these
	// ReverseZones are those of the provider in which tenants can name their addresses, such as
	// 113.0.203.in-addr.arpa. nil keeps them as they are.
	ReverseZones []string   `json:"reverseZones"`
	HoldDays     int        `json:"holdDays"` // for a name below a parent domain that was given back
	Paused       bool       `json:"paused"`   // nothing is written to it
	Looked       *time.Time `json:"lookedAt"`
	Problem      string     `json:"problem"`
	Grants       []DNSGrant `json:"grants"` // only when one server is read
}

// DNSGrant lets a virtual datacenter have domains on a server.
type DNSGrant struct {
	VDC        string   `json:"vdcId"`
	VDCName    string   `json:"vdcName"`
	Tenant     string   `json:"tenantId"`
	TenantName string   `json:"tenantName"`
	Most       int      `json:"most"`
	Used       int      `json:"used"`
	Parents    []string `json:"parents"`
}

// DNSCheck is one thing that the test of a server looked at.
type DNSCheck struct {
	ID    string `json:"id"`
	State string `json:"state"` // ok, warn or error
	Text  string `json:"text"`
}

// DNSZone is a domain on a server, or one that a datacenter has there. ID is "" for
// one that nobody has here.
type DNSZone struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	VDC        string   `json:"vdcId"`
	VDCName    string   `json:"vdcName"`
	TenantName string   `json:"tenantName"`
	State      string   `json:"state"` // waiting, making, active or removing
	Basis      string   `json:"basis"` // proof, parent or provider
	OnServer   bool     `json:"onServer"`
	Account    string   `json:"account"` // the mark it has on the server
	Problems   []string `json:"problems"`
}

// HeldName is a name that was given back, and that only its last tenant gets.
type HeldName struct {
	Name       string    `json:"name"`
	TenantName string    `json:"tenantName"` // "" when it was deleted
	VDCName    string    `json:"vdcName"`
	Until      time.Time `json:"until"`
}

// DNSZones are all domains of a server. Problem says why the server itself was not
// read. Then only what ProxCenter knows is there.
type DNSZones struct {
	Zones   []DNSZone  `json:"zones"`
	Held    []HeldName `json:"held"`
	Problem string     `json:"problem"`
}

const dnsServers = "/api/v1/admin/dns-servers"

func (s DNSServer) path() string { return dnsServers + "/" + url.PathEscape(s.ID) }

// DNSServers lists the servers.
func (c *Client) DNSServers(ctx context.Context) ([]DNSServer, error) {
	a, err := Get[struct {
		Servers []DNSServer `json:"servers"`
	}](ctx, c, dnsServers)
	return a.Servers, err
}

// DNSServer reads one with the datacenters that may use it.
func (c *Client) DNSServer(ctx context.Context, id string) (DNSServer, error) {
	return Get[DNSServer](ctx, c, DNSServer{ID: id}.path())
}

// SaveDNSServer adds a server, or changes the one with its id. key is the one of its
// API, or "" to keep it. o is for a new one.
func (c *Client) SaveDNSServer(ctx context.Context, o *Once, s DNSServer, key string) error {
	body := struct {
		DNSServer
		Key string `json:"apiKey,omitempty"`
	}{s, key}
	if s.ID == "" {
		_, err := SendOnce[struct{}](ctx, c, o, "the DNS server “"+s.Name+"”", dnsServers, body)
		return err
	}
	return c.tell(ctx, http.MethodPut, s.path(), body)
}

// DeleteDNSServer forgets a server. The server refuses while it has domains of
// tenants.
func (c *Client) DeleteDNSServer(ctx context.Context, s DNSServer) error {
	return c.tell(ctx, http.MethodDelete, s.path(), nil)
}

// TestDNSServer asks its API, and its name servers for one of its domains.
func (c *Client) TestDNSServer(ctx context.Context, s DNSServer) (version string, checks []DNSCheck, err error) {
	a, err := Send[struct {
		Version string     `json:"version"`
		Checks  []DNSCheck `json:"checks"`
	}](ctx, c, http.MethodPost, s.path()+"/test", nil)
	return a.Version, a.Checks, err
}

func (s DNSServer) grant(vdc string) string { return s.path() + "/grants/" + url.PathEscape(vdc) }

// GrantDNS lets a datacenter have some domains on a server, also right below the
// parent domains that are named.
func (c *Client) GrantDNS(ctx context.Context, s DNSServer, g DNSGrant) error {
	return c.tell(ctx, http.MethodPut, s.grant(g.VDC), map[string]any{"most": g.Most, "parents": append([]string{}, g.Parents...)})
}

// RevokeDNS takes that away again. The server refuses while it has domains there.
func (c *Client) RevokeDNS(ctx context.Context, s DNSServer, vdc string) error {
	return c.tell(ctx, http.MethodDelete, s.grant(vdc), nil)
}

// DNSZones reads all domains of a server.
func (c *Client) DNSZones(ctx context.Context, s DNSServer) (DNSZones, error) {
	return Get[DNSZones](ctx, c, s.path()+"/zones")
}

// VouchForZone gives a datacenter a domain without a proof, also one that is on the
// server already. The reason goes into the audit log.
func (c *Client) VouchForZone(ctx context.Context, o *Once, s DNSServer, name, vdc, reason string) error {
	_, err := SendOnce[struct{}](ctx, c, o, "the domain "+name, s.path()+"/zones", map[string]string{"name": name, "vdcId": vdc, "reason": reason})
	return err
}

// DeleteZoneOf deletes the domain of a datacenter with all its records. One that has
// another mark on the server stays there, and only what ProxCenter knows of it goes.
func (c *Client) DeleteZoneOf(ctx context.Context, z DNSZone) error {
	return c.tell(ctx, http.MethodDelete, asking("/api/v1/vdcs/"+url.PathEscape(z.VDC)+"/dns/zones/"+url.PathEscape(z.ID), "name", z.Name), nil)
}

// EndHold lets everybody have a name again that is held.
func (c *Client) EndHold(ctx context.Context, s DNSServer, name string) error {
	return c.tell(ctx, http.MethodDelete, s.path()+"/held/"+url.PathEscape(name), nil)
}
