package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// Walls is how a guest is held to its own addresses, and whether it may open
// connections. Changes and Wakes are about an order, or about switching the first
// protection on when nobody ordered anything.
type Walls struct {
	Own struct {
		On    bool           `json:"on"`
		Extra []ExtraAddress `json:"extra"`
	} `json:"spoofing"`
	Outbound struct {
		Blocked bool         `json:"blocked"`
		Typed   []string     `json:"dns"`     // name servers, or nil for those of the guest
		Servers []string     `json:"servers"` // it may ask these now
		Allowed []AllowedWay `json:"allowed"`
		Others  int          `json:"others"` // rules of people that also let something out
	} `json:"outbound"`
	State    string     `json:"state"` // one of those below
	Problems []string   `json:"problems"`
	Cards    []WallCard `json:"cards"`
	Changes  []string   `json:"changes"` // what would be done
	Wakes    []string   `json:"wakes"`   // what else would take effect
	Seen     string     `json:"seen"`    // stands for both
	// MayChange and MayOpen say whether the user may switch the first protection on
	// and off.
	MayChange bool `json:"mayChange"`
	MayOpen   bool `json:"mayOpen"`
}

// The states of a guest.
const (
	WallHeld    = "held"
	WallWide    = "wide" // it may use every address that nobody has
	WallNone    = "open"
	WallWaiting = "waiting"
	WallPaused  = "paused"
	WallChanged = "changed" // by hand in Proxmox
)

// WallCard is a network card with what it may send from.
type WallCard struct {
	Card     string        `json:"card"`
	Network  string        `json:"network"`
	How      string        `json:"how"` // held, wide, open or stopped
	Uses     []WallAddress `json:"uses"`
	Refused  []WallAddress `json:"refused"` // that somebody wants and that do not count
	Filtered bool          `json:"filtered"`
}

// WallAddress is an address with where it comes from, or why it does not count.
type WallAddress struct {
	Address string `json:"address"`
	Why     string `json:"why"`
}

// ExtraAddress is one that a card may use besides its own.
type ExtraAddress struct {
	Card    string `json:"card"`
	Address string `json:"address"`
	Note    string `json:"note"`
}

// AllowedWay is where a guest may go although its outbound traffic is blocked.
type AllowedWay struct {
	To    string `json:"to"`
	Proto string `json:"proto"` // tcp, udp, icmp or "" for all
	Ports string `json:"ports"`
	Note  string `json:"note"`
}

// WallOrder is what somebody wants of the walls of a guest. A part that is nil
// stays as it is.
type WallOrder struct {
	Own      *OwnOrder      `json:"spoofing,omitempty"`
	Outbound *OutboundOrder `json:"outbound,omitempty"`
}

// OwnOrder is about the first protection.
type OwnOrder struct {
	On    *bool           `json:"on,omitempty"`
	Extra *[]ExtraAddress `json:"extra,omitempty"` // the whole list
}

// OutboundOrder is about the second one. Servers is nil for those of the guest, and
// empty for none.
type OutboundOrder struct {
	Blocked bool         `json:"blocked"`
	Servers []string     `json:"dns"`
	Allowed []AllowedWay `json:"allowed"`
}

// WallsChanged refuses an order, because more would be done than somebody has seen.
// It has what would be done now.
type WallsChanged struct{ Walls }

func (*WallsChanged) Error() string {
	return "Something has changed since you looked, so nothing was done. Look at it again."
}

// whole says that nothing is allowed when nobody named anything. Without it the list
// would stay as it was.
func (o WallOrder) whole() WallOrder {
	if o.Outbound != nil {
		out := *o.Outbound
		out.Allowed = append([]AllowedWay{}, out.Allowed...)
		o.Outbound = &out
	}
	return o
}

func (r Ref) walls() string { return r.path() + "/walls" }

// Walls reads how a guest is.
func (c *Client) Walls(ctx context.Context, r Ref) (Walls, error) {
	return read[Walls](ctx, c, r.walls())
}

// LookAtWalls asks what an order would do, and changes nothing.
func (c *Client) LookAtWalls(ctx context.Context, r Ref, o WallOrder) (Walls, error) {
	a, err := Send[data[Walls]](ctx, c, http.MethodPut, r.walls(), struct {
		WallOrder
		Look bool `json:"look"`
	}{o.whole(), true})
	return a.Data, err
}

// SetWalls does what somebody has seen in a look, whose Seen this is. If it would do
// anything else by now, it does nothing, and the error is a *WallsChanged.
func (c *Client) SetWalls(ctx context.Context, r Ref, o WallOrder, seen string) (Walls, error) {
	a, err := Send[data[Walls]](ctx, c, http.MethodPut, r.walls(), struct {
		WallOrder
		Seen string `json:"seen"`
	}{o.whole(), seen})
	var no *Error
	if errors.As(err, &no) && no.Code == lookFirst {
		var now data[Walls]
		if json.Unmarshal(no.Body, &now) == nil && now.Data.Seen != "" {
			return now.Data, &WallsChanged{now.Data}
		}
	}
	return a.Data, err
}

const lookFirst = "LOOK_FIRST"

// WalledGuest is a guest in the list of a virtual datacenter.
type WalledGuest struct {
	VMID     int      `json:"vmid"`
	Kind     string   `json:"type"`
	Name     string   `json:"name"`
	Node     string   `json:"node"`
	Status   string   `json:"status"`
	State    string   `json:"state"`
	Own      bool     `json:"spoofing"`
	Blocked  bool     `json:"blocked"`
	Problems []string `json:"problems"`
	Changes  []string `json:"changes"` // that wait while walls rest
	Unseen   bool     `json:"unseen"`  // nobody knows yet what waits, so it rests on
}

// VDCWalls are the walls of the guests of a virtual datacenter, as the server saw
// them last.
type VDCWalls struct {
	Automatic bool          `json:"automatic"` // new guests are held by themselves
	Guests    []WalledGuest `json:"guests"`
	Seen      string        `json:"seen"` // stands for what waits
}

// Resting counts the guests whose walls rest since an import of the configuration.
func (v VDCWalls) Resting() (n int) {
	for _, g := range v.Guests {
		if g.State == WallPaused {
			n++
		}
	}
	return n
}

// Unseen counts those of them that the server has not looked at yet.
func (v VDCWalls) Unseen() (n int) {
	for _, g := range v.Guests {
		if g.Unseen {
			n++
		}
	}
	return n
}

func (v VDC) walls() string { return vdcs + "/" + url.PathEscape(v.ID) + "/walls" }

// VDCWalls reads the list of a virtual datacenter.
func (c *Client) VDCWalls(ctx context.Context, v VDC) (VDCWalls, error) {
	return read[VDCWalls](ctx, c, v.walls())
}

// HoldNew decides whether new guests of a virtual datacenter are held by themselves.
func (c *Client) HoldNew(ctx context.Context, v VDC, on bool) error {
	return c.tell(ctx, http.MethodPut, v.walls(), map[string]any{"automatic": on})
}

// ResumeWalls lets walls go on after an import. seen is that of the list somebody
// has looked at. With another one the server refuses.
func (c *Client) ResumeWalls(ctx context.Context, v VDC, seen string) error {
	return c.tell(ctx, http.MethodPut, v.walls(), map[string]any{"resume": true, "seen": seen})
}
