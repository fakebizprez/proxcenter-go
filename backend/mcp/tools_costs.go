package mcp

func init() {
	add(tool{name: "get_costs", entry: "vdc-costs", foreign: true,
		about: "Show what a virtual datacenter costs in a month: so far, for each kind and day, a forecast, the months before and the budget. A field that is left out is not known. It is not zero.",
		args: []arg{
			{name: "vdc", at: "id", about: "The id of the virtual datacenter, from list_vdcs."},
			{name: "month", optional: true, about: "The month, such as 2026-12. Without it, the one that runs."},
		}})
	without("get_costs shows the same", "vdc-costs-export")
}
