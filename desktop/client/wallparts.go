package client

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// What the rules of a cluster can name: groups of rules, sets of addresses and
// aliases of one address.

func wallPart(part, cluster string) string {
	return "/api/v1/firewall/" + part + "/" + url.PathEscape(cluster)
}

// Group is a security group: rules that several firewalls share.
type Group struct {
	Name    string `json:"group"`
	Comment string `json:"comment"`
	Rules   []Rule `json:"rules"`
}

// Groups lists the security groups of a cluster.
func (c *Client) Groups(ctx context.Context, cluster string) ([]Group, error) {
	return Get[[]Group](ctx, c, wallPart("groups", cluster))
}

func (c *Client) AddGroup(ctx context.Context, cluster, name, comment string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, wallPart("groups", cluster), map[string]string{"group": name, "comment": comment})
	return err
}

// DeleteGroup deletes a group. Proxmox keeps one that has rules, so these go
// first, from the last to the first. It stops when somebody changed them.
func (c *Client) DeleteGroup(ctx context.Context, cluster string, g Group) error {
	w := Wall{Cluster: cluster, Group: g.Name}
	for left := len(g.Rules); left > 0; left-- {
		now, err := c.Rules(ctx, w) // each deletion gives a new digest
		if err != nil {
			return err
		}
		if len(now) != left || !same(now[left-1], g.Rules[left-1]) {
			return &Error{Status: http.StatusConflict, Message: "The rules of this group were changed meanwhile. Look at them again."}
		}
		if err := c.DeleteRule(ctx, w, now[left-1]); err != nil {
			return err
		}
	}
	_, err := Send[struct{}](ctx, c, http.MethodDelete, wallPart("groups", cluster)+"/"+url.PathEscape(g.Name), nil)
	return err
}

func same(a, b Rule) bool { a.Digest, b.Digest = "", ""; return a == b }

// GroupUser is a guest that uses a group.
type GroupUser struct {
	Kind string `json:"type"`
	VMID string `json:"vmid"`
	Node string `json:"node"`
	Name string `json:"name"`
}

// GroupUsers tells which guests use each group. complete is false while the
// server still reads the guests, or could not read all of them.
func (c *Client) GroupUsers(ctx context.Context, cluster string) (users map[string][]GroupUser, complete bool, err error) {
	v, err := Get[struct {
		Groups    map[string][]GroupUser `json:"groups"`
		Partial   bool                   `json:"partial"`
		Computing bool                   `json:"computing"`
	}](ctx, c, wallPart("group-usage", cluster)+"?all=1")
	return v.Groups, err == nil && !v.Partial && !v.Computing, err
}

// IPSet is a set of addresses, which rules name as +name.
type IPSet struct {
	Name    string    `json:"name"`
	Comment string    `json:"comment"`
	Entries []IPEntry `json:"members"`
}

// IPEntry is an address or a network in a set. Not leaves it out of a larger
// network in the same set.
type IPEntry struct {
	CIDR    string `json:"cidr"`
	Not     Loose  `json:"nomatch"`
	Comment string `json:"comment"`
}

func (c *Client) IPSets(ctx context.Context, cluster string) ([]IPSet, error) {
	return Get[[]IPSet](ctx, c, wallPart("ipsets", cluster))
}

func (c *Client) AddIPSet(ctx context.Context, cluster, name, comment string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, wallPart("ipsets", cluster), map[string]string{"name": name, "comment": comment})
	return err
}

// CommentIPSet changes the comment of a set.
func (c *Client) CommentIPSet(ctx context.Context, cluster, name, comment string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, wallPart("ipsets", cluster)+"/"+url.PathEscape(name), map[string]string{"comment": comment})
	return err
}

// DeleteIPSet deletes a set, after its entries, because Proxmox keeps one that
// has some. An entry that was added meanwhile therefore saves the set.
func (c *Client) DeleteIPSet(ctx context.Context, cluster string, s IPSet) error {
	for _, e := range s.Entries {
		if err := c.DeleteIPEntry(ctx, cluster, s.Name, e.CIDR); err != nil {
			return err
		}
	}
	_, err := Send[struct{}](ctx, c, http.MethodDelete, wallPart("ipsets", cluster)+"/"+url.PathEscape(s.Name), nil)
	return err
}

func (c *Client) AddIPEntry(ctx context.Context, cluster, set string, e IPEntry) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, wallPart("ipsets", cluster)+"/"+url.PathEscape(set)+"/entries", map[string]any{"cidr": e.CIDR, "comment": e.Comment, "nomatch": e.Not == "1"})
	return err
}

func (c *Client) DeleteIPEntry(ctx context.Context, cluster, set, cidr string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, wallPart("ipsets", cluster)+"/"+url.PathEscape(set)+"/entries/"+url.PathEscape(cidr), nil)
	return err
}

// Alias is a name for an address or a network.
type Alias struct {
	Name    string `json:"name"`
	CIDR    string `json:"cidr"`
	Comment string `json:"comment"`
}

func (c *Client) Aliases(ctx context.Context, cluster string) ([]Alias, error) {
	return Get[[]Alias](ctx, c, wallPart("aliases", cluster))
}

// SaveAlias makes an alias, or changes one that is there.
func (c *Client) SaveAlias(ctx context.Context, cluster string, v Alias, there bool) error {
	method, path := http.MethodPost, wallPart("aliases", cluster)
	if there {
		method, path = http.MethodPut, path+"/"+url.PathEscape(v.Name)
	}
	_, err := Send[struct{}](ctx, c, method, path, v)
	return err
}

func (c *Client) DeleteAlias(ctx context.Context, cluster, name string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, wallPart("aliases", cluster)+"/"+url.PathEscape(name), nil)
	return err
}

// Filtered tells whether a guest is behind its firewall. That needs the
// firewall of the guest and that of a network card. Nil means that nobody can
// tell.
type Filtered struct {
	Kind    string `json:"type"`
	Node    string `json:"node"`
	VMID    string `json:"vmid"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	All     *bool  `json:"enabled"`
	Options *bool  `json:"optionsEnabled"`
	Cards   *bool  `json:"nicFirewall"`
}

// Ref names the guest.
func (f Filtered) Ref(cluster string) Ref {
	n, _ := strconv.Atoi(f.VMID)
	return Ref{cluster, f.Kind, f.Node, n}
}

// FilteredGuests lists the guests of a cluster. busy is true while the server
// still reads them.
func (c *Client) FilteredGuests(ctx context.Context, cluster string, again bool) (all []Filtered, busy bool, err error) {
	path := wallPart("coverage", cluster)
	if again {
		path += "?refresh=1"
	}
	v, err := Get[struct {
		Guests    []Filtered `json:"guests"`
		Computing bool       `json:"computing"`
	}](ctx, c, path)
	return v.Guests, v.Computing, err
}

// Packet is a line of the log of a firewall.
type Packet struct {
	ID       string `json:"id"`
	Node     string `json:"node"`
	At       int64  `json:"ts"` // in milliseconds
	Way      string `json:"direction"`
	Action   string `json:"action"`
	Policy   bool   `json:"policy"` // no rule decided
	Group    string `json:"group"`
	VMID     *int   `json:"vmid"`
	Source   string `json:"src"`
	Dest     string `json:"dst"`
	Proto    string `json:"proto"`
	FromPort *int   `json:"sport"`
	ToPort   *int   `json:"dport"`
	Raw      string `json:"raw"`
}

// Time is when it was written.
func (p Packet) Time() time.Time { return time.UnixMilli(p.At) }

// Packets reads the log of a firewall, the newest line first. gaps says what
// could not be read.
func (c *Client) Packets(ctx context.Context, w Wall, since time.Duration) (all []Packet, gaps []string, err error) {
	q := url.Values{"scope": {"cluster"}, "window": {strconv.Itoa(int(since.Seconds()))}}
	switch {
	case w.Group != "":
		q.Set("scope", "group")
		q.Set("group", w.Group)
	case w.Guest != nil:
		q.Set("scope", "vm")
		q.Set("node", w.Guest.Node)
		q.Set("vmType", w.Guest.Kind)
		q.Set("vmid", strconv.Itoa(w.Guest.VMID))
	case w.Node != "":
		q.Set("scope", "node")
		q.Set("node", w.Node)
	}
	v, err := Get[struct {
		Rows     []Packet `json:"rows"`
		Warnings []struct {
			Node    string `json:"node"`
			Message string `json:"message"`
		} `json:"warnings"`
		Cut bool `json:"truncated"`
	}](ctx, c, wallPart("logs", w.Cluster)+"?"+q.Encode())
	for _, m := range v.Warnings {
		gaps = append(gaps, m.Node+": "+m.Message)
	}
	if v.Cut {
		gaps = append(gaps, "Older lines are left out.")
	}
	return v.Rows, slices.Compact(gaps), err
}
