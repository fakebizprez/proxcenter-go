package portal

import (
	"slices"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

func init() {
	add(area{path: "account", title: "Account", in: everywhere, pages: []page{
		{show: ownAccount},
		{at: "look", send: chooseLook},
	}})
	add(area{path: "tenants", title: "Tenants", in: everywhere, pages: []page{
		{show: askTenant, send: enterTenant, asks: []string{"POST /api/v1/auth/switch-tenant"}},
	}})
}

func ownAccount(v *visit) templ.Component { return accountPage(v) }

// chooseLook keeps the choice in the browser. The server has no use for it.
func chooseLook(v *visit) templ.Component {
	look := ui.Look(v.typed("look"))
	if look != ui.Light && look != ui.Dark {
		look = ""
	}
	v.setCookie(lookCookie, string(look), home, 365*24*time.Hour)
	return v.goTo(address("account"))
}

func askTenant(v *visit) templ.Component { return tenantsPage(v) }

// enterTenant changes the tenant where somebody works, on every device.
func enterTenant(v *visit) templ.Component {
	id := v.typed("enter")
	if _, no := ask[none](v, post("/api/v1/auth/switch-tenant").with(map[string]string{"tenantId": id})); no != nil {
		return v.again(no)
	}
	name := id
	if i := slices.IndexFunc(v.tenants, func(t tenant) bool { return t.ID == id }); i >= 0 {
		name = v.tenants[i].Name
	}
	return v.done(v.typed("to"), "You work in "+name+" now.", "")
}
