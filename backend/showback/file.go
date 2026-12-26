package showback

import (
	"cmp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// exportCosts answers with a file that has a line for each day and kind. It is not
// the file of the provider: that one has the list price beside the agreed one, and
// names the cluster and the pool.
func exportCosts(c *api.Call) error {
	p, shown, err := open(c)
	if err != nil {
		return err
	}
	month, _, err := monthAsked(c, shown)
	if err != nil {
		return err
	}
	s, err := statementOf(c.Context(), c.Kit, p, month)
	if err != nil {
		return err
	}
	return vdc.SendCSV(c, "vdc-costs-"+month+".csv", s.table(p.Name))
}

func (s statement) table(name string) string {
	lines := [][]string{{"day", "vdc", "kind", "name", "quantity", "unit", "unit_price", "cost_" + s.currency}}
	number := func(n *float64) string {
		if n == nil {
			return ""
		}
		return decimal(*n)
	}
	entries := slices.Clone(s.entries)
	slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Or(cmp.Compare(a.Day, b.Day), a.row().compare(b.row())) })
	for _, e := range entries {
		lines = append(lines, []string{e.Day, vdc.Harmless(name), e.Kind, vdc.Harmless(e.title()), decimal(e.Quantity), e.Unit, number(e.Price), number(e.Cost)})
	}
	return vdc.WriteCSV(lines, ";", "\n")
}

// title is what people call an entry. A storage without a policy has only its id.
func (e entry) title() string {
	switch {
	case e.State != "":
		return e.Name + ", " + e.State
	case len(e.Policies) > 0:
		return strings.Join(e.Policies, ", ")
	}
	return cmp.Or(e.Name, e.Storage)
}

// compare puts rows in the order in which people see them.
func (r row) compare(other row) int {
	unnamed := func(r row) int { // the storage without a name comes last
		if r.kind == "storage" && r.storage == "" {
			return 1
		}
		return 0
	}
	return cmp.Or(place(r.kind)-place(other.kind), unnamed(r)-unnamed(other), loose.Compare(r.storage, other.storage), loose.Compare(r.name, other.name),
		cmp.Compare(r.kind, other.kind), cmp.Compare(r.state, other.state), cmp.Compare(r.price, other.price))
}
