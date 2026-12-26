package portal

import (
	"net/http"
	"net/url"
	"slices"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// everyPage are the routes that the frame around a page asks.
var everyPage = []string{
	"GET /api/auth/session", "GET /api/v1/auth/me/tenants", "GET /api/v1/rbac/effective", "GET /api/v1/settings/branding/public",
}

// who is what a page knows about its visitor.
type who struct {
	person person
	tenant tenant // where they work now
	brand  ui.Brand
	line   string // of the provider, for a page without a menu
}

type person struct{ ID, Email, Name string }

// session is what the server says about who is signed in.
type session struct{ User *person }

type tenant struct{ ID, Slug, Name string }

// enter finds out who is there. It returns true when the page ends with what it
// returns.
func (v *visit) enter() (instead templ.Component, stop bool) {
	f := &visit{v.journey, v.area, everyPage}
	var (
		signed session
		mine   struct {
			Data            []tenant
			CurrentTenantID string
		}
		noSession, noTenants *problem
	)
	atOnce(
		func() { signed, noSession = ask[session](f, get("/api/auth/session")) },
		func() {
			mine, noTenants = ask[struct {
				Data            []tenant
				CurrentTenantID string
			}](f, get("/api/v1/auth/me/tenants"))
		},
		func() { v.lookUp() },
	)
	if noSession == nil && signed.User == nil {
		noSession = &problem{kind: asSignIn, status: http.StatusUnauthorized, sure: true}
		v.stop = noSession
	}
	for _, no := range []*problem{noSession, noTenants} {
		if no != nil {
			v.alone = true
			return v.failed(no), true
		}
	}
	v.person = *signed.User
	if i := slices.IndexFunc(mine.Data, func(t tenant) bool { return t.ID == mine.CurrentTenantID }); i >= 0 {
		v.tenant = mine.Data[i]
	}
	return nil, false
}

// lookUp reads how the provider presents the portal. Without an answer it looks
// as it does without settings.
func (v *visit) lookUp() {
	b, no := ask[struct{ AppName, LogoURL, LoginLogoURL, FaviconURL, PrimaryColor, LoginTagline string }](&visit{v.journey, v.area, everyPage}, get("/api/v1/settings/branding/public"))
	if no != nil {
		return
	}
	v.brand = ui.Brand{Name: b.AppName, Logo: b.LogoURL, Icon: b.FaviconURL, Color: b.PrimaryColor}
	v.line = b.LoginTagline
	if v.alone && b.LoginLogoURL != "" {
		v.brand.Logo = b.LoginLogoURL
	}
}

func (v *visit) look() ui.Look { return "" }

func (v *visit) frame() ui.Frame {
	return ui.Frame{Title: v.title, Brand: v.brand, Look: v.look(), Home: home, Here: v.area.address(), Tenant: v.tenant.Name, Account: address("account"), Person: v.person.Email}
}

// back leads to the page above this one.
func (v *visit) back() ui.Link { return ui.Link{Word: v.area.title, To: v.area.address()} }

// leaveFor leads to the sign-in or to the second factor, and from there back.
func (v *visit) leaveFor(no *problem) {
	where := "sign-in"
	if no.kind == asFactor {
		where = "second-factor"
	} else if v.r.Method == http.MethodPost {
		v.note(ui.Note{Kind: ui.Care, Title: "You were signed out.", Text: v.unchanged(no)})
	}
	v.to = address(where)
	if here := v.here(); here != home {
		v.to += "?to=" + url.QueryEscape(here)
	}
}
