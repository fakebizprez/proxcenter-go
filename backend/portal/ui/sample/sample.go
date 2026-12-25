// Package sample builds pages from the parts in ui, without a server behind
// them: the five that settled the look of the portal, a question before
// something is deleted, and a page with every part in every form it has, also in the color of a provider. They are examples for whoever builds a page. To look at
// them, write them into a folder and open that with any web server:
//
//	go test ./backend/portal/ui/sample -write /tmp/portal
package sample

import (
	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// Pages are all of them by name.
var Pages = map[string]templ.Component{
	"signin": signIn(ui.Brand{}), "overview": overview(), "machines": machines(), "machine": machine(), "question": question(), "delete": remove(),
	"parts": parts(ui.Brand{}), "branded": parts(yellow), "branded-signin": signIn(yellow),
}

// yellow is a provider whose color cannot be read as it is.
var yellow = ui.Brand{Name: "Nordlicht Cloud", Color: "#FFCC00"}

const address = "/portal/"

func post(to string) ui.Post {
	return ui.Post{To: address + to, Hidden: []ui.Value{{Name: "tenant", Value: "acme"}}}
}

func frame(title, here string) ui.Frame { return branded(ui.Brand{}, title, here) }

func branded(brand ui.Brand, title, here string) ui.Frame {
	link := func(word, to string) ui.Link { return ui.Link{Word: word, To: address + to} }
	return ui.Frame{
		Title: title, Brand: brand, Home: address, Here: address + here, Tenant: "Acme GmbH", Account: address + "account", Person: "mira@acme.example",
		Places: ui.Places{Post: post("vdc"), Here: "production", List: []ui.Option{{Value: "production", Word: "Shop production"}, {Value: "staging", Word: "Shop staging"}}},
		Menu: []ui.Group{
			{Links: []ui.Link{link("Overview", "overview")}},
			{Title: "Compute", Links: []ui.Link{link("Machines", "machines"), link("Backups", "backups")}},
			{Title: "Network", Links: []ui.Link{link("Networks", "networks"), link("Public addresses", "public-ips"), link("Load balancers", "balancers"), link("DNS", "dns")}},
			{Title: "Services", Links: []ui.Link{link("Databases", "databases")}},
			{Title: "Account", Links: []ui.Link{link("Costs", "costs"), link("People", "people"), link("Access keys", "keys"), link("Activity", "activity")}},
		},
	}
}

type guest struct {
	name, about string
	is          ui.Kind
	word        string
	addresses   []string
	cores       string
	memory      string
	disk        string
}

var guests = []guest{
	{"web-01", "Shop front", ui.On, "Running", []string{"10.20.0.11", "203.0.113.10"}, "4", "8 GiB", "80 GiB"},
	{"web-02", "Shop front", ui.On, "Running", []string{"10.20.0.12"}, "4", "8 GiB", "80 GiB"},
	{"db-01", "Orders", ui.On, "Running", []string{"10.20.0.21"}, "8", "32 GiB", "600 GiB"},
	{"render-01", "Product images, NVIDIA L4", ui.Busy, "Starting", []string{"10.20.0.31"}, "4", "8 GiB", "200 GiB"},
	{"import-lO1", "Nightly import", ui.Off, "Off", []string{"10.20.0.41"}, "1", "1 GiB", "20 GiB"},
	{"mail-01", "", ui.Wrong, "Locked by a backup", []string{"10.20.1.5"}, "1", "1 GiB", "40 GiB"},
}

func guestRows() (rows []ui.Row) {
	for _, g := range guests {
		act := ui.Button{Word: "Screen", To: address + "machines/" + g.name + "/screen"}
		if g.is == ui.Off {
			act = ui.Button{Word: "Start", Post: post("machines/" + g.name + "/start")}
		}
		rows = append(rows, ui.Row{Of: g.name, Acts: []ui.Button{act}, Cells: []templ.Component{
			ui.Name(address+"machines/"+g.name, g.name, g.about), ui.State(g.is, g.word), ui.Mono(g.addresses...),
			ui.Text(g.cores), ui.Text(g.memory), ui.Text(g.disk),
		}})
	}
	return rows
}

// december has what each day cost, and what the rest of the month will.
func december() (days []ui.Day) {
	for i, value := range []float64{52, 52, 53, 54, 54, 55, 61, 72, 72, 71, 72, 73, 73, 80, 82, 82, 83, 84, 84, 84, 84, 84, 84, 84, 84, 84, 84, 84, 84, 84, 84} {
		days = append(days, ui.Day{Value: value, Expected: i >= 18})
	}
	return days
}
