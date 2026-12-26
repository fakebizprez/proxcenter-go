package harness

import (
	"maps"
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
	oursNamed = "Go also writes down what the thing is called, as the route has read it. Node has only its id, which says nothing once the thing is gone."
	oursMade  = "The row is about what was made. That of Node is about what it was made in, or has no id."
)

// oursNames explains the rows of the audit log with a name that Node does not write.
// changed are the steps about something that was there, made those that made something
// where Node only says in what.
func oursNames(steps []Step, changed []string, made ...string) []Step {
	for _, name := range changed {
		oursRow(steps, name, "resource_name")
	}
	for _, name := range made {
		oursRow(steps, name, "resource_name", "resource_id", "resource_type")
	}
	return steps
}

// oursRow explains the fields of the row that a step leaves, besides the one in its
// details which says that the name is from the server.
func oursRow(steps []Step, name string, fields ...string) {
	const row = "database.audit_logs.added.0."
	i := slices.IndexFunc(steps, func(s Step) bool { return s.Name == name })
	if i < 0 {
		panic("no step is called " + name)
	}
	why := map[string]string{row + "details.nameFromServer": oursNamed}
	for _, field := range fields {
		if why[row+field] = oursMade; field == "resource_name" {
			why[row+field] = oursNamed
		}
	}
	maps.Copy(why, steps[i].Intended)
	steps[i].Intended = why
}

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
