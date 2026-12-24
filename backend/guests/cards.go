package guests

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Cards is what the firewall needs to know of the network cards of a guest.
type Cards struct {
	Count    int
	Firewall bool  // at least one card has firewall=1
	VLANs    []int // in order, each once
}

var (
	cardFirewall = regexp.MustCompile(`(?:^|,)firewall=1(?:,|$)`)
	cardTag      = regexp.MustCompile(`(?:^|,)tag=([0-9]+)`)
)

func firewallCards(config object) Cards {
	cards := Cards{VLANs: []int{}}
	for key, v := range config {
		if !networkCard.MatchString(key) {
			continue
		}
		cards.Count++
		line, _ := v.(string)
		cards.Firewall = cards.Firewall || cardFirewall.MatchString(line)
		if m := cardTag.FindStringSubmatch(line); m != nil {
			if tag, err := strconv.Atoi(m[1]); err == nil && !slices.Contains(cards.VLANs, tag) {
				cards.VLANs = append(cards.VLANs, tag)
			}
		}
	}
	slices.Sort(cards.VLANs)
	return cards
}

// Copies are the copies of guest configurations the list of guests keeps of one
// cluster, for an area that needs the network cards.
type Copies struct {
	fleet *fleet
	conn  proxmox.Connection
}

// CopiesOf returns the copies of a cluster.
func CopiesOf(k *api.Kit, conn proxmox.Connection) Copies {
	return Copies{inventoryOf(k).of(conn), conn}
}

// Cards returns the cards of a guest, however old the copy is, and false when
// there is none.
func (c Copies) Cards(kind, vmid string) (Cards, bool) {
	c.fleet.mu.Lock()
	defer c.fleet.mu.Unlock()
	k, ok := c.fleet.configs[factKey(kind, vmid)]
	return k.facts.Cards, ok
}

// Keep stores a configuration that was just read. maxDisk is the size of the
// first disk as the list of resources has it.
func (c Copies) Keep(kind, vmid string, maxDisk float64, config map[string]any) {
	c.fleet.mu.Lock()
	defer c.fleet.mu.Unlock()
	now := time.Now()
	c.fleet.configs[factKey(kind, vmid)] = kept{facts: factsOf(config, kind), most: maxDisk, read: now, until: now.Add(configFor)}
}

// SetFirewall notes that the firewall of every card was set, and returns false
// when there is no copy to note it in.
func (c Copies) SetFirewall(kind, vmid string, on bool) bool {
	c.fleet.mu.Lock()
	defer c.fleet.mu.Unlock()
	key := factKey(kind, vmid)
	k, ok := c.fleet.configs[key]
	if ok && k.facts.Cards.Count > 0 {
		k.facts.Cards.Firewall = on
		c.fleet.configs[key] = k
	}
	return ok
}

// Reads is a series of reads about single guests. It shares the slots of the
// cluster with the list of guests, and stops when Proxmox is slow or the time
// is up.
type Reads struct {
	Copies
	gate *gate
}

// Reads starts a series in which no read begins after until.
func (c Copies) Reads(until time.Time) Reads { return Reads{c, &gate{until: until}} }

// Do makes one read, once a slot is free.
func (r Reads) Do(ctx context.Context, kind, node, vmid string, read func() error) error {
	return r.fleet.run(ctx, guest{r.conn.ID, kind, node, vmid}, r.gate, read)
}
