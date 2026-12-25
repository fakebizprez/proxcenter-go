package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ZoneCluster is a cluster whose zones the user may see.
type ZoneCluster struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	MayChange bool   `json:"mayChange"`
	Zones     int    `json:"zones"`
}

// The states of a zone.
const (
	ZoneOff      = "off"
	ZoneWatched  = "watched"
	ZoneEnforced = "enforced"
)

// GuestZone is some guests, and what may come in to them.
type GuestZone struct {
	ID      string       `json:"id"`
	Tag     string       `json:"tag"` // its name in Proxmox
	Name    string       `json:"name"`
	Note    string       `json:"note"`
	Mode    string       `json:"mode"`
	Applied string       `json:"applied"` // the mode that the last run gave it
	Since   *time.Time   `json:"watchedSince"`
	Made    bool         `json:"made"` // something of it may be in Proxmox
	Rules   []ZoneRule   `json:"rules"`
	Guests  []ZoneMember `json:"guests"`
}

// ZoneRule lets something in.
type ZoneRule struct {
	ID     string `json:"id"`
	Source string `json:"source"`         // zone, net or any
	Zone   string `json:"zone,omitempty"` // the id of a zone, or self in a new one
	Net    string `json:"net,omitempty"`
	Proto  string `json:"proto,omitempty"` // tcp, udp, icmp or "" for all
	Ports  string `json:"ports,omitempty"`
	Note   string `json:"note,omitempty"`
}

// ZoneMember is a guest in a zone.
type ZoneMember struct {
	VMID  int      `json:"vmid"`
	Kind  string   `json:"kind"`
	Name  string   `json:"name"`
	Typed []string `json:"typed"`
	Found []struct {
		IP   string `json:"ip"`
		From string `json:"from"` // typed, config, given or guest
		Old  bool   `json:"old"`
	} `json:"found"`
	Gone bool `json:"gone"`
}

// ZoneBook is all that is set for a cluster.
type ZoneBook struct {
	Zones   []GuestZone `json:"zones"`
	Looked  *time.Time  `json:"lookedAt"` // at the addresses
	Problem string      `json:"lookProblem"`
	Run     *ZoneRun    `json:"run"` // the last one
}

// ZonePlan is every change that brings a cluster to what is set.
type ZonePlan struct {
	Steps    []ZoneStep  `json:"steps"`
	Print    string      `json:"print"`
	Problems []string    `json:"problems"`
	Warnings []string    `json:"warnings"`
	Offers   []ZoneOffer `json:"offers"`
	Outside  bool        `json:"outside"` // somebody changed something in Proxmox
	Settles  bool        `json:"settles"` // applying it is of use
}

// ZoneOffer is a guest whose firewall may be switched on.
type ZoneOffer struct {
	VMID   int      `json:"vmid"`
	Name   string   `json:"name"`
	Zone   string   `json:"zone"`
	Notes  []string `json:"notes"`
	Chosen bool     `json:"chosen"`
}

// ZoneRun is one time that a plan was applied. Steps are only there when it is
// read alone.
type ZoneRun struct {
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`   // apply or clear
	Status   string     `json:"status"` // running, waiting, interrupted, done or ended
	Stopping bool       `json:"stopping"`
	By       *string    `json:"by"`
	Created  time.Time  `json:"createdAt"`
	Finished *time.Time `json:"finishedAt"`
	Error    *string    `json:"error"`
	Steps    []ZoneStep `json:"steps"`
}

// Stands reports whether the run waits for a person.
func (r ZoneRun) Stands() bool { return r.Status == "waiting" || r.Status == "interrupted" }

// ZoneStep is one thing that a run does, with every change of it.
type ZoneStep struct {
	Position int      `json:"position"`
	Title    string   `json:"title"`
	Changes  []string `json:"changes"`
	Status   string   `json:"status"`
	Note     string   `json:"note"`
	Error    *string  `json:"error"`
}

// ZoneStranger is traffic that no line of a zone allows.
type ZoneStranger struct {
	VMID       int       `json:"vmid"`
	Name       string    `json:"name"`
	Zone       string    `json:"zone"`
	From       string    `json:"from"`
	FromGuest  string    `json:"fromGuest"`
	FromZone   string    `json:"fromZone"`
	Proto      string    `json:"proto"`
	Port       int       `json:"port"`
	LetThrough bool      `json:"letThrough"`
	Seen       int       `json:"seen"`
	Last       time.Time `json:"last"`
}

// ZoneRefusals is what the logs of the nodes say.
type ZoneRefusals struct {
	Rows    []ZoneStranger `json:"rows"`
	Missing []struct {
		Node    string `json:"node"`
		Message string `json:"message"`
	} `json:"missing"`
	Cut bool `json:"cut"`
}

func zonesOf(cluster string, more ...string) string {
	path := "/api/v1/zones/" + url.PathEscape(cluster)
	for _, part := range more {
		path += "/" + url.PathEscape(part)
	}
	return path
}

// ZoneClusters lists the clusters whose zones the user may see.
func (c *Client) ZoneClusters(ctx context.Context) ([]ZoneCluster, error) {
	return read[[]ZoneCluster](ctx, c, "/api/v1/zones")
}

// Zones reads the zones of a cluster.
func (c *Client) Zones(ctx context.Context, cluster string) (ZoneBook, error) {
	return read[ZoneBook](ctx, c, zonesOf(cluster))
}

// SaveGuestZone makes or changes a zone. Nothing in Proxmox changes.
func (c *Client) SaveGuestZone(ctx context.Context, cluster string, z GuestZone) error {
	method, path := http.MethodPost, zonesOf(cluster)
	if z.ID != "" {
		method, path = http.MethodPut, zonesOf(cluster, "list", z.ID)
	}
	guests := []map[string]any{}
	for _, g := range z.Guests {
		guests = append(guests, map[string]any{"vmid": g.VMID, "typed": append([]string{}, g.Typed...)})
	}
	_, err := Send[struct{}](ctx, c, method, path, map[string]any{"name": z.Name, "note": z.Note, "mode": z.Mode, "guests": guests, "rules": append([]ZoneRule{}, z.Rules...)})
	return err
}

// DeleteGuestZone deletes a zone that is not in Proxmox any more.
func (c *Client) DeleteGuestZone(ctx context.Context, cluster, zone string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, zonesOf(cluster, "list", zone), nil)
	return err
}

// ZoneChanges compares a cluster with its zones. on are the guests whose
// firewall is switched on. clear is for taking everything away.
func (c *Client) ZoneChanges(ctx context.Context, cluster string, on []int, clear bool) (ZonePlan, error) {
	q := url.Values{}
	if clear {
		q.Set("clear", "1")
	}
	if len(on) > 0 {
		var list []string
		for _, n := range on {
			list = append(list, strconv.Itoa(n))
		}
		q.Set("switch", strings.Join(list, ","))
	}
	return read[ZonePlan](ctx, c, zonesOf(cluster, "plan")+"?"+q.Encode())
}

// ApplyZones starts a run of the plan with this print, and returns its id.
func (c *Client) ApplyZones(ctx context.Context, cluster, print string, on []int, clear bool) (string, error) {
	a, err := Send[data[struct {
		ID string `json:"id"`
	}]](ctx, c, http.MethodPost, zonesOf(cluster, "runs"), map[string]any{"print": print, "switch": append([]int{}, on...), "clear": clear})
	return a.Data.ID, err
}

// ZoneRun reads a run with its steps.
func (c *Client) ZoneRun(ctx context.Context, cluster, run string) (ZoneRun, error) {
	return read[ZoneRun](ctx, c, zonesOf(cluster, "runs", run))
}

// TellZoneRun tells a run what to do: continue, stop or end.
func (c *Client) TellZoneRun(ctx context.Context, cluster, run, what string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, zonesOf(cluster, "runs", run, what), nil)
	return err
}

// ZoneRefused reads what nothing allowed in the last hours.
func (c *Client) ZoneRefused(ctx context.Context, cluster string, hours int) (ZoneRefusals, error) {
	return read[ZoneRefusals](ctx, c, zonesOf(cluster, "refused")+"?hours="+strconv.Itoa(hours))
}
