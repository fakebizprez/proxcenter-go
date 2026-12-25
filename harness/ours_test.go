package harness

import (
	"regexp"
	"strings"
)

// What Node does not have: costs, walls, public addresses, load balancers, DNS
// and databases for tenants. backend/seed says who has the permissions, and
// backend/apitoken what the scopes of tokens open.
var (
	ourPermissions = []string{"costs.view", "costs.manage", "vm.walls", "vm.firewall", "publicip.view", "publicip.manage",
		"balancer.view", "balancer.manage", "dns.view", "dns.manage", "database.view", "database.manage"}
	ourScopes = []string{"costs:read", "publicips:read", "publicips:write", "balancers:read", "balancers:write", "dns:read", "dns:write",
		"databases:read", "databases:write", "walls:write"}
)

const (
	oursAdded = "Go has permissions and scopes for what Node cannot do, see docs/self-service.md."
	oursEmpty = "Without our permissions the category has nothing in it."
)

// oursWithout takes our names out of the lists at these places, in every step of
// a scenario. Everything else in the lists is still compared. Each name must
// appear at each place at least once, or it is an error.
func oursWithout(steps []Step, names []string, places ...string) []Step {
	var rules []*Rewrite
	for _, place := range places {
		for _, name := range names {
			name = regexp.QuoteMeta(name)
			// The name itself, or the permission with its text. Something that has a
			// list of permissions, such as a role, is never meant.
			rules = append(rules, &Rewrite{Place: place, Match: regexp.MustCompile(`^(` + name + `|\{[^{}\[\]]*"id":"` + name + `"[^{}\[\]]*\})$`), Drop: true, Why: oursAdded})
		}
		if parent, is := strings.CutSuffix(place, "categories.permissions"); is {
			rules = append(rules, &Rewrite{Place: parent + "categories", Match: regexp.MustCompile(`"permissions":(null|\[\])`), Drop: true, Why: oursEmpty})
		}
	}
	for i := range steps {
		steps[i].Rewrites = append(steps[i].Rewrites, rules...)
	}
	return steps
}

// oursAbsent keeps our permissions out of a query that compares a table.
func oursAbsent(column string) string {
	return column + ` <> ALL ('{` + strings.Join(ourPermissions, ",") + `}')`
}
