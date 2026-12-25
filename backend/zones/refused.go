package zones

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// stranger is traffic that the last rule of a guest logged: nothing allowed it.
type stranger struct {
	VMID   int      `json:"vmid"`
	Name   string   `json:"name"`
	Zone   string   `json:"zone"` // the id of its zone
	From   string   `json:"from"` // the address it came from
	Guest  string   `json:"fromGuest,omitempty"`
	Source string   `json:"fromZone,omitempty"` // the id of the zone that has this address
	Proto  string   `json:"proto"`
	Port   int      `json:"port,omitempty"`
	Let    bool     `json:"letThrough"` // watched, and not refused
	Seen   int      `json:"seen"`       // in the log, which is only a sample
	First  web.Time `json:"first"`
	Last   web.Time `json:"last"`
}

const maxStrangers = 500

// refused reads the logs of the nodes and shows what nothing allows. What a line
// of the zone allows by now is left out.
func refused(r request) error {
	hours := 24
	if text := r.R.URL.Query().Get("hours"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > 7*24 {
			return bad("Choose one hour to seven days")
		}
		hours = n
	}
	b, err := read(r.Context(), r.DB, r.id)
	if err != nil {
		return err
	}
	conn, err := r.PVE(r.id)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(r.Context(), 2*time.Minute)
	defer stop()
	lines, missing, cut, err := firewall.Packets(ctx, r.Call, conn, time.Now().Add(-time.Duration(hours)*time.Hour), firewall.Level(logLevel))
	if err != nil {
		return err
	}
	out := struct {
		Rows    []stranger        `json:"rows"`
		Missing []firewall.Unread `json:"missing"`
		Cut     bool              `json:"cut"`
	}{Rows: b.strangers(lines), Missing: missing, Cut: cut}
	if len(out.Rows) > maxStrangers {
		out.Rows, out.Cut = out.Rows[:maxStrangers], true
	}
	return r.JSON(http.StatusOK, object{"data": out})
}

// strangers sums up the lines, the newest first.
func (b book) strangers(lines []firewall.Packet) []stranger {
	c := settle(b, nil)
	guests, owners := map[int]member{}, map[string]member{}
	for _, m := range b.guests {
		if b.zone(m.Zone) == nil {
			continue
		}
		guests[m.VMID] = m
		for _, ip := range c.of[m.VMID] {
			owners[ip] = m
		}
	}
	sums := map[string]*stranger{}
	for _, l := range lines {
		if l.VMID == nil {
			continue
		}
		m, in := guests[*l.VMID]
		if !in || toAll(l.Target, c.of[m.VMID]) {
			continue
		}
		s := stranger{VMID: m.VMID, Name: m.Name, Zone: m.Zone, From: l.Source, Proto: strings.ToLower(l.Protocol), Let: l.Action == "ACCEPT"}
		if ip, err := netip.ParseAddr(s.From); err == nil {
			s.From = ip.String()
		}
		if strings.Contains(s.Proto, "icmp") {
			s.Proto = "icmp"
		}
		if l.TargetPort != nil {
			s.Port = *l.TargetPort
		}
		if from, known := owners[s.From]; known {
			s.Guest, s.Source = from.called(), from.Zone
		}
		if b.zone(m.Zone).allows(s) {
			continue
		}
		at := web.Time{Time: time.UnixMilli(l.Time)}
		key := fmt.Sprint(s.VMID, s.From, s.Proto, s.Port, s.Let)
		sum := sums[key]
		if sum == nil {
			s.First, s.Last = at, at
			sum = &s
			sums[key] = sum
		}
		sum.Seen++
		if at.Before(sum.First.Time) {
			sum.First = at
		}
		if at.After(sum.Last.Time) {
			sum.Last = at
		}
	}
	out := []stranger{}
	for _, s := range sums {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(x, y stranger) int {
		return cmp.Or(y.Last.Compare(x.Last.Time), cmp.Compare(x.VMID, y.VMID), cmp.Compare(x.From, y.From), cmp.Compare(x.Port, y.Port))
	})
	return out
}

// toAll reports whether a packet was for everybody in the network, which nobody
// means when they talk about zones.
func toAll(ip string, own []string) bool {
	at, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return at.IsMulticast() || at.Is4() && at.As4()[3] == 255 && !slices.Contains(own, at.String())
}

// allows reports whether a line of the zone lets something in.
func (z zone) allows(s stranger) bool {
	return slices.ContainsFunc(z.Rules, func(a allowed) bool {
		switch a.Source {
		case "zone":
			if a.Zone != s.Source {
				return false
			}
		case "net":
			p, err := netip.ParsePrefix(a.Net)
			if err != nil {
				one, err := netip.ParseAddr(a.Net)
				if err != nil {
					return false
				}
				p = netip.PrefixFrom(one, one.BitLen())
			}
			if ip, err := netip.ParseAddr(s.From); err != nil || !p.Contains(ip) {
				return false
			}
		}
		if a.Proto == "" {
			return true
		}
		if a.Proto != s.Proto || a.Ports == "" {
			return a.Proto == s.Proto
		}
		for part := range strings.SplitSeq(a.Ports, ",") {
			from, to, ranged := strings.Cut(part, ":")
			low, _ := strconv.Atoi(from)
			high := low
			if ranged {
				high, _ = strconv.Atoi(to)
			}
			if s.Port >= low && s.Port <= high {
				return true
			}
		}
		return false
	})
}
