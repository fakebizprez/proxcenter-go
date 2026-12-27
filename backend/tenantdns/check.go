package tenantdns

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// check is one thing that the test of a server looked at.
type check struct {
	ID    string `json:"id"`
	State string `json:"state"` // ok, warn or error
	Text  string `json:"text"`
}

// testServer asks the API, and then each name server for one of the zones, as
// others would.
func testServer(c *api.Call) error {
	s, err := serverByID(c.Context(), c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	cl, err := s.client(c.Kit)
	if err != nil {
		return err
	}
	checks := []check{}
	add := func(id, state, format string, args ...any) {
		checks = append(checks, check{id, state, fmt.Sprintf(format, args...)})
	}
	version, err := cl.version(c.Context())
	if err != nil {
		add("api", "error", "%s", err)
		return c.JSON(http.StatusOK, map[string]any{"version": "", "checks": checks})
	}
	add("api", "ok", "The API answers, and takes the key")
	there, err := cl.zones(c.Context())
	if err != nil {
		add("zones", "error", "%s", err)
	} else {
		add("zones", "ok", "The server has %d zones", len(there))
		s.askNameServers(c, there, add)
		s.lookForKeys(c.Context(), cl, there, add)
		s.lookForReverse(c.Context(), cl, there, add)
	}
	return c.JSON(http.StatusOK, map[string]any{"version": version, "checks": checks})
}

type adds func(id, state, format string, args ...any)

func (s server) askNameServers(c *api.Call, there []remote, add adds) {
	i := slices.IndexFunc(there, func(z remote) bool { return z.Name != "" })
	if i < 0 {
		add("name-servers", "warn", "There is no zone yet, so the name servers cannot be asked for one")
		return
	}
	names, zone := NamesOf(c.Kit), there[i].Name
	for _, host := range s.NameServers {
		id := "name-server:" + host
		found, err := names.LookupHost(c.Context(), host)
		if err != nil || len(found) == 0 {
			add(id, "error", "%s has no address", host)
			continue
		}
		answers := false
		for _, at := range ordered(found) {
			m, err := names.ask(c.Context(), at, zone, dnsmessage.TypeSOA)
			answers = answers || err == nil && m.Authoritative && len(m.Answers) > 0
		}
		if answers {
			add(id, "ok", "%s answers for %s", host, zone)
		} else {
			add(id, "error", "%s does not answer over TCP for %s, which the server has", host, zone)
		}
	}
}

// lookForKeys warns about a parent domain in a signed zone. Whoever checks
// signatures sees that zone say that nothing is below it.
func (s server) lookForKeys(ctx context.Context, cl *client, there []remote, add adds) {
	for _, p := range s.Parents {
		for _, z := range there {
			if !within(p, z.Name) {
				continue
			}
			full, err := cl.zone(ctx, z.Name)
			switch {
			case err != nil:
				add("parent:"+p, "error", "%s", err)
			case full != nil && full.Signed:
				add("parent:"+p, "warn", "%s is signed. For each zone that is made below %s, add NS records to it, or those who check signatures get no answer", z.Name, p)
			}
		}
	}
}
