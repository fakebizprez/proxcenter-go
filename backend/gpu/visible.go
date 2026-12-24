package gpu

import "github.com/fakebizprez/proxcenter-go/backend/api"

// Report is every card a caller may see, with the guests that have one.
type Report = report

// Visible reads the report the GPU page shows. The caller has checked that the
// tenant has such a page.
func Visible(c *api.Call) (Report, error) {
	g, err := c.Grants()
	if err != nil {
		return report{}, err
	}
	list, err := inventories(c, "")
	if err != nil {
		return report{}, err
	}
	return build(list, sight{grants: g}), nil
}
