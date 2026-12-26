package tenantdns

import (
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// vouchZone gives a vDC a name on the word of the provider, in the place of a
// proof. All other rules hold. When the zone is on the server already, it gets our
// mark, and its records stay.
func vouchZone(c *api.Call) error {
	var in struct{ Name, VDCID, Reason string }
	if err := read(c, &in); err != nil {
		return err
	}
	if in.Reason = strings.TrimSpace(in.Reason); in.Reason == "" || utf8.RuneCountInString(in.Reason) > 500 {
		return bad("Say in up to 500 characters why this virtual datacenter gets the name. It goes into the audit log.")
	}
	name, err := ascii(in.Name)
	if err != nil {
		return bad("That is not the name of a domain, such as example.org")
	}
	s, err := serverByID(c.Context(), c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	place, err := vdc.ByID(c.Context(), c.DB, in.VDCID)
	if err != nil {
		return err
	}
	if place.Gone {
		return missing("virtual datacenter")
	}
	d := desk{Call: c, place: place, tells: true}
	p, err := permitOf(c.Context(), c.Kit, c.DB, place.ID)
	if err != nil {
		return err
	}
	if p == nil || p.server.ID != s.ID {
		return conflict("This virtual datacenter does not use this DNS server. Allow it that first.")
	}
	z, existed := d.newZone(p, name, byProvider), true
	mine, err := zones(c.Context(), c.DB, `vdc_id = $1 AND name = $2 AND state = 'active'`, place.ID, name)
	if err != nil {
		return err
	}
	if len(mine) > 0 {
		z, err = mine[0], d.markAgain(p, mine[0])
	} else {
		existed, err = d.make(&z, true)
	}
	if err != nil {
		return err
	}
	// One that was there before was given away with its records.
	d.note("vouch", z, map[string]any{"reason": in.Reason, "existed": existed})
	return d.answer(http.StatusCreated, z.ID)
}

// markAgain gives a zone that was replaced on the server back to its row.
func (d desk) markAgain(p *permit, z zone) error {
	if p.Paused {
		return errPaused
	}
	c, err := p.client(d.Kit)
	if err != nil {
		return err
	}
	defer workshopOf(d.Kit).turn(z.ID)()
	there, err := c.zone(d.Context(), z.Name)
	if err != nil {
		return d.away(p.server, err)
	}
	switch z.compare(there) {
	case "":
		return d.taken(z, "it has this zone already")
	case zoneMissing:
		return d.taken(z, "its zone is not on the server any more. Delete it here first")
	}
	rows, err := zones(d.Context(), d.DB, `true`)
	if err != nil {
		return err
	}
	if why := adoptable(*there, rows); why != "" {
		return d.taken(z, why)
	}
	once.Changed(d.Context())
	if err := c.mark(d.Context(), *there, z.Mark); err != nil {
		if again, looked := c.zone(d.Context(), z.Name); looked != nil || again == nil || again.Account != z.Mark {
			d.Log.Warn("a DNS zone may not have its mark", "name", z.Name, "error", err)
			if maybeDone(err) {
				return errUnsure
			}
			return errAway
		}
	}
	return setProblem(d.Context(), d.Kit, z, "")
}

// adoptable reports whether a zone on the server can get the mark of a row, or
// says why not. rows are all zones that the database knows.
func adoptable(there remote, rows []zone) string {
	switch {
	case isCopy(there):
		return "it is a copy of a zone on another server"
	case there.Account != "" && !strings.HasPrefix(there.Account, markStart):
		return "it is marked as one of the account " + there.Account + ". Empty that field in PowerDNS first, if nobody needs it"
	case slices.ContainsFunc(rows, func(z zone) bool { return z.Mark == there.Account }):
		return "it belongs to a virtual datacenter already"
	}
	return ""
}

// isCopy reports whether a server only fetches a zone from another one.
func isCopy(z remote) bool {
	return z.Kind == "Slave" || z.Kind == "Secondary" || z.Kind == "Consumer"
}
