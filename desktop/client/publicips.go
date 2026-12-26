package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// PublicPool is a range of public addresses that virtual datacenters can take, see
// docs/public-addresses.md.
type PublicPool struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Cluster   string   `json:"connectionId"`
	Network   string   `json:"network"` // a bridge or a VNet
	VLAN      *int     `json:"vlan"`
	CIDR      string   `json:"cidr"`
	Gateway   string   `json:"gateway"`
	First     string   `json:"first"`
	Last      string   `json:"last"`
	Reserved  []string `json:"reserved"`  // nobody gets these
	DNS       []string `json:"dns"`       // for guests that have none
	RestHours int      `json:"restHours"` // after an address was given back

	Used      int        `json:"used"` // also those that rest
	Free      int        `json:"free"`
	MissingOn []string   `json:"missingOn"` // nodes without its network
	Looked    *time.Time `json:"lookedAt"`  // the last look that saw everything
	Problem   string     `json:"problem"`   // why the one after it did not
	Paused    bool       `json:"paused"`    // nobody can take an address, because nobody knows which are free
	Updated   time.Time  `json:"updatedAt"` // the last change by a person

	// Only when one pool is read.
	Grants []PublicGrant `json:"grants"`
	Found  []PublicInUse `json:"found"`  // addresses in use that nobody took
	Strays []PublicInUse `json:"strays"` // cards on its network that nobody got here
}

// PublicGrant lets a virtual datacenter take addresses of a pool.
type PublicGrant struct {
	VDC        string `json:"vdcId"`
	VDCName    string `json:"vdcName"`
	TenantName string `json:"tenantName"`
	Most       int    `json:"most"`
	Used       int    `json:"used"`
}

// PublicInUse is what a look at the cluster found on the network of a pool. Address is ""
// for a card that should not be there.
type PublicInUse struct {
	Address string `json:"address"`
	Kind    string `json:"type"` // node, qemu or lxc
	Node    string `json:"node"`
	VMID    int    `json:"vmid"`
	Name    string `json:"name"`
	Card    string `json:"card"`
}

// PublicTenure is a time in which a virtual datacenter had an address. The names are
// those of then.
type PublicTenure struct {
	ID          string     `json:"id"`
	Address     string     `json:"address"`
	PoolName    string     `json:"poolName"`
	VDC         string     `json:"vdcId"`
	VDCName     string     `json:"vdcName"`
	TenantName  string     `json:"tenantName"`
	Holder      string     `json:"holder"` // the kind of thing that has it, such as balancer, or ""
	Note        string     `json:"note"`
	State       string     `json:"state"` // held, attaching, attached, detaching, resting or over
	TakenAt     time.Time  `json:"takenAt"`
	TakenBy     string     `json:"takenBy"`
	GivenBackAt *time.Time `json:"givenBackAt"`
	GivenBackBy string     `json:"givenBackBy"`
	Rests       *time.Time `json:"restsUntil"`
	Cards       []struct { // where it was seen last. A balancer can have it on two machines
		Kind     string   `json:"type"`
		Node     string   `json:"node"`
		VMID     int      `json:"vmid"`
		Card     string   `json:"card"`
		Name     string   `json:"name"`
		State    string   `json:"state"`
		Problems []string `json:"problems"`
	} `json:"cards"`
}

// PublicAddress is an address as its virtual datacenter sees it.
type PublicAddress struct {
	Address string `json:"address"`
	State   string `json:"state"`
	Guest   string `json:"guest"` // its name, or ""
	On      *struct {
		Kind string `json:"type"`
		Node string `json:"node"`
		VMID int    `json:"vmid"`
		Card string `json:"card"`
	} `json:"on"`
	Holder   string   `json:"holder"` // the name of what has it, such as a balancer, or ""
	Problems []string `json:"problems"`
}

const (
	publicPools = "/api/v1/admin/public-ip-pools"
	looksFor    = 5 * time.Minute // at all guests of a cluster
)

func (p PublicPool) path() string { return publicPools + "/" + url.PathEscape(p.ID) }

func (p PublicPool) grant(vdc string) string { return p.path() + "/grants/" + url.PathEscape(vdc) }

// PublicPools lists the pools.
func (c *Client) PublicPools(ctx context.Context) ([]PublicPool, error) {
	return read[[]PublicPool](ctx, c, publicPools)
}

// PublicPool reads one with who may use it and what the last look found.
func (c *Client) PublicPool(ctx context.Context, id string) (PublicPool, error) {
	return read[PublicPool](ctx, c, PublicPool{ID: id}.path())
}

// SavePublicPool adds a pool, or changes the one with its id. The server looks at the
// cluster then. o is for a new one. It refuses a change when somebody else changed the pool
// since it was read, see PublicPoolChanged.
func (c *Client) SavePublicPool(ctx context.Context, o *Once, p PublicPool) error {
	body := map[string]any{"name": p.Name, "connectionId": p.Cluster, "network": p.Network, "vlan": p.VLAN, "cidr": p.CIDR, "gateway": p.Gateway, "first": p.First, "last": p.Last,
		"reserved": append([]string{}, p.Reserved...), "dns": append([]string{}, p.DNS...), "restHours": p.RestHours}
	if p.ID == "" {
		_, err := SendOnce[struct{}](ctx, c, o, "the pool “"+p.Name+"”", publicPools, body)
		return err
	}
	body["updatedAt"] = p.Updated
	_, err := sendWithin[struct{}](ctx, c, looksFor, http.MethodPut, p.path(), body)
	return err
}

// PublicPoolChanged reports whether a pool was not saved because somebody else changed it.
func PublicPoolChanged(err error) bool {
	var no *Error
	return errors.As(err, &no) && no.Code == "CHANGED"
}

// DeletePublicPool deletes a pool. The server refuses while somebody has an address of it.
func (c *Client) DeletePublicPool(ctx context.Context, p PublicPool) error {
	return c.tell(ctx, http.MethodDelete, p.path(), nil)
}

// LookAtPublicPool looks at the cluster now. The pool says what was found, or why the look
// did not see everything.
func (c *Client) LookAtPublicPool(ctx context.Context, p PublicPool) error {
	_, err := sendWithin[struct{}](ctx, c, looksFor, http.MethodPost, p.path()+"/look", nil)
	return err
}

// GrantPublic lets a datacenter have some addresses of a pool.
func (c *Client) GrantPublic(ctx context.Context, p PublicPool, vdc string, most int) error {
	return c.tell(ctx, http.MethodPut, p.grant(vdc), map[string]int{"most": most})
}

// RevokePublic takes that away again. The server refuses while the datacenter has
// addresses of the pool.
func (c *Client) RevokePublic(ctx context.Context, p PublicPool, vdc string) error {
	return c.tell(ctx, http.MethodDelete, p.grant(vdc), nil)
}

// PublicHolders says who has the addresses of a pool now. more is as for PublicHistory.
func (c *Client) PublicHolders(ctx context.Context, p PublicPool) (all []PublicTenure, more bool, err error) {
	return c.PublicHistory(ctx, p, "", nil)
}

// PublicHistory says who had an address, the last one first and also in other pools. With
// a time it says who had it then, and without an address who had those of the pool then.
// The server tells a thousand at most, and more says that there are others.
func (c *Client) PublicHistory(ctx context.Context, p PublicPool, address string, at *time.Time) (all []PublicTenure, more bool, err error) {
	moment := ""
	if at != nil {
		moment = at.UTC().Format(time.RFC3339)
	}
	a, err := Get[struct {
		Data []PublicTenure
		More bool
	}](ctx, c, asking(p.path()+"/addresses", "ip", address, "at", moment))
	return a.Data, a.More, err
}

// PublicAddress reads an address that a datacenter has, with its guest and its problems.
func (c *Client) PublicAddress(ctx context.Context, vdc, id string) (PublicAddress, error) {
	return read[PublicAddress](ctx, c, "/api/v1/vdcs/"+url.PathEscape(vdc)+"/public-ips/"+url.PathEscape(id))
}

// SettlePublic says that no guest has an address any more, where nobody can prove it.
// address is what the user has typed. The server refuses while a guest surely has it.
func (c *Client) SettlePublic(ctx context.Context, p PublicPool, t PublicTenure, address string) error {
	return c.tell(ctx, http.MethodPost, p.path()+"/addresses/"+url.PathEscape(t.ID)+"/settle", map[string]string{"address": address})
}
