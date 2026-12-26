package harness

import (
	"regexp"
	"slices"
	"strings"
)

// What Node does not have: costs, walls, public addresses, load balancers, DNS
// and databases for tenants. backend/seed says who has the permissions, and
// backend/apitoken what the scopes of tokens open.
var (
	ourPermissions = []string{"costs.view", "costs.manage", "vm.walls", "vm.firewall", "publicip.view", "publicip.manage",
		"balancer.view", "balancer.manage", "dns.view", "dns.manage", "database.view", "database.manage"}
	ourViews  = []string{"costs.view", "publicip.view", "balancer.view", "dns.view", "database.view"} // of Tenant Viewer
	ourScopes = []string{"costs:read", "publicips:read", "publicips:write", "balancers:read", "balancers:write", "dns:read", "dns:write",
		"databases:read", "databases:write", "walls:write"}
)

const (
	oursAdded = "Go has permissions and scopes for what Node cannot do, see docs/self-service.md."
	oursEmpty = "Without our permissions the category has nothing in it."
)

// ours takes our names out of the lists at these places in the answer of a step.
// Everything else in the lists is still compared. Each name must be at each
// place, and one of ours that is not named here is a difference. So only a step
// that shows our names has such rules.
func (s Step) ours(names []string, places ...string) Step {
	s.Rewrites = slices.Clone(s.Rewrites)
	for _, place := range places {
		for _, name := range names {
			s.Rewrites = append(s.Rewrites, oursOut(name, place))
		}
		if parent, is := strings.CutSuffix(place, "categories.permissions"); is {
			s.Rewrites = append(s.Rewrites, &Rewrite{Place: parent + "categories", Match: regexp.MustCompile(`"permissions":\[\]`), Drop: true, Why: oursEmpty})
		}
	}
	return s
}

// oursOut drops the name itself, or the permission with its text. Something that
// has a list of permissions, such as a role, is never meant.
func oursOut(name, place string) *Rewrite {
	name = regexp.QuoteMeta(name)
	return &Rewrite{Place: place, Match: regexp.MustCompile(`^(` + name + `|\{[^{}\[\]]*"id":"` + name + `"[^{}\[\]]*\})$`), Drop: true, Why: oursAdded}
}

// oursAbsent keeps our permissions out of a query that compares a table.
func oursAbsent(column string) string {
	return column + ` <> ALL ('{` + strings.Join(ourPermissions, ",") + `}')`
}
