package portal

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
)

// The people of a tenant, what they may do there, and who is invited. The routes
// for invitations are in invitations.go.

const (
	peopleRight = "admin.users"
	rolesRight  = "admin.rbac"

	accountsRoute = "GET /api/v1/users"
	accountRoute  = "/api/v1/users/{id}"
	rolesRoute    = "GET /api/v1/rbac/roles"
	givenRoute    = "GET /api/v1/rbac/assignments"
	invitesRoute  = "GET /api/v1/invites"
	oneMember     = "members/{user}"
)

func init() {
	maps.Copy(peopleWords, inviteWords)
	add(area{path: "people", title: "People", menu: account, order: 10, needs: "admin.users.view", in: customers, words: peopleWords,
		lost: "Look what it says under “People” before you try again.", pages: slices.Concat([]page{
			{show: showPeople, asks: []string{accountsRoute, givenRoute, rolesRoute, invitesRoute}},
			{at: "roles/{role}", show: showRole, asks: []string{"GET /api/v1/rbac/roles/{id}"}},

			onMember(page{show: showMember}),
			onMember(page{at: "roles/new", show: askRole, send: giveRole, asks: []string{rolesRoute, "POST /api/v1/rbac/assignments"}}),
			onMember(page{at: "roles/{given}/delete", show: askRoleGone, send: takeRole, asks: []string{"DELETE /api/v1/rbac/assignments/{id}"}}),
			onMember(page{at: "sign-out", show: askOut, send: signOutEverywhere, asks: []string{"DELETE /api/v1/admin/users/{id}/sessions"}}),
			onMember(page{at: "password", show: askTheirPassword, send: setTheirPassword, asks: []string{"PATCH " + accountRoute}}),
			onMember(page{at: "off", show: askOff, send: switchOff, asks: []string{theirKeysRoute, "PATCH " + accountRoute}}),
			onMember(page{at: "on", send: switchOn, asks: []string{"PATCH " + accountRoute}}),
			onMember(page{at: "delete", show: askMemberGone, send: takeOut, asks: []string{theirKeysRoute, "DELETE " + accountRoute}}),
			onMember(page{at: "second-factor/ask", show: askForFactor, send: demandFactor, asks: []string{"POST " + theirFactor + "/require"}}),
			onMember(page{at: "second-factor/free", send: freeFactor, asks: []string{"POST " + theirFactor + "/clear-requirement"}}),
			onMember(page{at: "second-factor/off", show: askTheirFactorOff, send: theirFactorOff, asks: []string{"POST " + theirFactor + "/disable"}}),
		}, invitePages)})
}

const (
	theirKeysRoute = "GET /api/v1/users/{id}/api-tokens"
	theirFactor    = "/api/v1/admin/users/{id}/2fa"
)

// onMember is a page about one person. at is what comes after their address.
func onMember(g page) page {
	g.at = strings.TrimSuffix(oneMember+"/"+g.at, "/")
	g.asks = append([]string{accountsRoute, givenRoute}, g.asks...)
	return g
}

var (
	toPeople      = ui.Link{Word: "People", To: address("people")}
	toInviting    = ui.Link{Word: "Invite somebody", To: address("people", "invites", "new")}
	onlyProvider  = words{say: "Only the provider can do this.", sure: true, kind: asPage}
	notForTenant  = words{field: "role", say: "This role is not there any more, or it is not for your tenant.", do: another, sure: true}
	notAMember    = words{say: "They are not in your tenant any more.", link: toPeople, sure: true, kind: asPage}
	notByOneself  = words{say: "Nobody changes their own roles.", do: "Ask another administrator.", link: toPeople, sure: true, kind: asPage}
	mayNot        = words{say: "Your role does not allow this.", do: "Another administrator can give you the right “Manage roles and permissions” (admin.rbac).", sure: true, kind: asPage}
	noSuchAddress = words{field: "email", say: "Type an address such as ann@example.com, in plain letters.", sure: true}
)

// another is what to do in a form that has a choice.
const another = "Choose another one."

// peopleWords are for the routes of users, roles and assignments, and for those that
// make and send invitations. Many of them have only a sentence.
var peopleWords = map[string]words{
	"User not found": notAMember,
	"The user is not a member of this tenant": notAMember,
	"SHARED_ACCOUNT":       {say: "This account is in other tenants too.", do: "So only its owner and the provider can change it. You can take away its roles here, or take it out of your tenant.", sure: true, kind: asPage},
	"SERVICE_DESK_ACCOUNT": {say: "This is an account of the service desk of the provider.", do: "Only the provider can change it.", sure: true, kind: asPage},
	"Forbidden":            onlyProvider,

	"Admin rights required":                                           mayNot,
	"You cannot change your own roles":                                notByOneself,
	"You cannot revoke your own roles":                                notByOneself,
	"user_id and role_id are required":                                {field: "role", say: "Choose a role.", sure: true},
	"This assignment already exists":                                  {say: "They have this role there already.", sure: true},
	"Assignment not found":                                            {say: "They do not have this role any more.", link: toPeople, sure: true, kind: asPage},
	"SERVICE_DESK_MANAGED":                                            {say: "The provider gave this role.", do: "Only the provider can take it away.", sure: true, kind: asPage},
	"Role not found":                                                  notForTenant,
	"This role can only be assigned in the provider tenant (default)": notForTenant,
	"Only a super admin may grant NIC identity permissions":           {field: "role", say: "This role can change the hardware addresses of machines.", do: "Only the provider can give it.", sure: true},

	"Password must be at least 8 characters":                                               {field: "password", say: "At least 8 characters.", sure: true},
	"This user has permissions you do not hold, so you cannot set their password":          {say: "They may do more than you.", do: "So you cannot set their password. Somebody who may do as much as they can.", sure: true, kind: asPage},
	"The password is managed by the identity provider (OIDC/LDAP) and cannot be set here.": {say: "They sign in elsewhere, so there is no password here.", sure: true, kind: asPage},
	"2FA is not enabled on this user":                                                      {say: "Their second factor is off already.", sure: true, kind: asPage},
}

// member is somebody in the tenant where the visitor works.
type member struct {
	ID, Email, Name string
	Provider        string    `json:"auth_provider"`
	Enabled         bool      `json:"enabled"`
	Factor          bool      `json:"totp_enabled"`
	MustEnroll      bool      `json:"require_2fa_enrollment"`
	LastLogin       time.Time `json:"last_login_at"`
	Sessions        int       `json:"active_session_count"`

	roles []roleOf
}

// called is how others know somebody.
func (m member) called() string { return cmp.Or(m.Name, m.Email) }

// local reports whether they sign in with a password that is kept here.
func (m member) local() bool { return m.Provider == "" || m.Provider == "credentials" }

// at is the address of their page, or of one below it.
func (m member) at(below ...string) string {
	return address(append([]string{"people", "members", m.ID}, below...)...)
}

func (m member) link(word string) ui.Link { return ui.Link{Word: word, To: m.at()} }

// roleOf is a role that somebody has, with where it holds.
type roleOf struct {
	ID        string
	User      struct{ ID string }
	Role      struct{ ID, Name string }
	ManagedBy string     `json:"managed_by"`
	Scope     string     `json:"scope_type"`
	Target    string     `json:"scope_target"`
	Expires   *time.Time `json:"expires_at"`
}

// shown tells a role from what became of it since a page showed it. The provider
// can change one without giving it anew.
func (r roleOf) shown() string { return strings.Join([]string{r.Role.ID, r.Scope, r.Target}, "|") }

func (r roleOf) ended() bool { return over(r.Expires) }

// over reports whether a role has ended. The routes list those too.
func over(end *time.Time) bool { return end != nil && !end.After(time.Now()) }

// from says who decides about a role when it is nobody here, or "".
func (r roleOf) from() string {
	switch {
	case r.ManagedBy != "":
		return "Given by the provider"
	case strings.HasPrefix(r.ID, "oidc_"), strings.HasPrefix(r.ID, "ldap_"):
		return "Comes from their groups, with each sign-in"
	}
	return ""
}

// partWords are for the parts of a tenant where a role can hold. A page never
// names a host.
var partWords = map[string]string{
	authz.ScopeConnection: "one cluster", authz.ScopeNode: "one host", authz.ScopeVM: "one machine", authz.ScopeStorage: "one storage",
	authz.ScopeK8sCluster: "one Kubernetes cluster", authz.ScopeK8sProject: "one Kubernetes project",
}

// partOf says where a role holds, such as "Production". It is empty for the whole
// tenant.
func (v *visit) partOf(scope, target string) string {
	switch scope {
	case authz.ScopeGlobal, authz.ScopeInherit:
		return ""
	case authz.ScopePool:
		is := func(d vdc) bool { return d.Pool == target }
		if i := slices.IndexFunc(v.vdcs, is); i >= 0 {
			return v.vdcs[i].Name
		}
		if i := slices.IndexFunc(v.off, is); i >= 0 { // its roles count again when it is switched on
			return v.off[i].Name + " (switched off)"
		}
		switch {
		case v.noVDCs != nil:
			return "a virtual datacenter that cannot be read now"
		case !v.rights.CanGlobally("vm.view"): // the list has only what they see
			return "a virtual datacenter that you do not see"
		}
		return "a virtual datacenter that is not there any more"
	case authz.ScopeTag:
		return "machines with the tag " + target
	}
	return cmp.Or(partWords[scope], "a part of the tenant")
}

// roleIn is a role with where it holds: "Tenant Viewer in Production".
func (v *visit) roleIn(name, scope, target string) string {
	if part := v.partOf(scope, target); part != "" {
		return name + " in " + part
	}
	return name
}

func (v *visit) holds(r roleOf) string { return v.roleIn(r.Role.Name, r.Scope, r.Target) }

// people are those of the tenant, by their names, with their roles. noRoles is why
// nobody knows the roles.
func (v *visit) people() (all []member, no, noRoles *problem) {
	var (
		found data[[]member]
		given data[[]roleOf]
	)
	atOnce(
		func() { found, no = ask[data[[]member]](v, get("/api/v1/users")) },
		func() { given, noRoles = ask[data[[]roleOf]](v, get("/api/v1/rbac/assignments")) },
	)
	all = found.Data
	for i := range all {
		for _, r := range given.Data {
			if r.User.ID == all[i].ID {
				all[i].roles = append(all[i].roles, r)
			}
		}
		slices.SortStableFunc(all[i].roles, func(a, b roleOf) int { return cmp.Compare(v.holds(a), v.holds(b)) })
	}
	slices.SortStableFunc(all, func(a, b member) int {
		return cmp.Compare(strings.ToLower(a.called()), strings.ToLower(b.called()))
	})
	return all, no, noRoles
}

const peopleOnPage = 50

func showPeople(v *visit) templ.Component {
	var (
		all                             []member
		roles                           data[[]knownRole]
		invited                         invitations
		no, noGiven, noRoles, noInvites *problem
	)
	atOnce(
		func() { all, no, noGiven = v.people() },
		func() {
			if v.may("admin.rbac.view") {
				roles, noRoles = ask[data[[]knownRole]](v, get("/api/v1/rbac/roles"))
			}
		},
		func() { invited, noInvites = ask[invitations](v, get("/api/v1/invites")) },
	)
	if no != nil {
		return v.failed(no)
	}
	q := strings.ToLower(strings.TrimSpace(v.query("q")))
	found := slices.DeleteFunc(slices.Clone(all), func(m member) bool {
		return !strings.Contains(strings.ToLower(m.Name+" "+m.Email), q)
	})
	few, pages := part(v, found, peopleOnPage)
	return peoplePage(v, crowd{few: few, pages: pages, found: len(found), all: len(all), holding: holding(all), noRoles: noGiven, roles: forTenant(roles.Data), noKnown: noRoles, invited: invited, noInvites: noInvites})
}

// holding counts the people who have a role now, by its id. The route counts what was
// given, also twice to one person, and what has ended.
func holding(all []member) map[string]int {
	out := map[string]int{}
	for _, m := range all {
		has := map[string]bool{}
		for _, r := range m.roles {
			has[r.Role.ID] = has[r.Role.ID] || !r.ended()
		}
		for id, now := range has {
			if now {
				out[id]++
			}
		}
	}
	return out
}

// crowd is what the first page of the area has.
type crowd struct {
	few        []member // on this page
	pages      ui.Pages
	found, all int
	holding    map[string]int
	noRoles    *problem // of the people
	roles      []knownRole
	noKnown    *problem
	invited    invitations
	noInvites  *problem
}

func (c crowd) count(where string) string {
	out := strconv.Itoa(c.all) + " people in " + where
	if c.all == 1 {
		out = "1 person in " + where
	}
	if c.found != c.all {
		out = strconv.Itoa(c.found) + " of " + out
	}
	return out
}

// knownRole is a role as the tenant knows it.
type knownRole struct {
	ID, Name, Description string
	Audience              string
	Defaults              json.RawMessage `json:"default_scopes"`
	Permissions           []struct{ Name string }
}

// forTenant leaves out the roles that nobody here can have.
func forTenant(all []knownRole) []knownRole {
	return slices.DeleteFunc(all, func(r knownRole) bool { return !rbac.ForTenants(r.ID) || r.Audience == "service_desk" })
}

// partly reports whether a role names itself where it holds.
func (r knownRole) partly() bool { return len(r.Defaults) > 0 && string(r.Defaults) != "null" }

// mayGive reports whether the visitor holds everything that a role gives. The route
// refuses it otherwise.
func (v *visit) mayGive(r knownRole) bool {
	var gives []string
	for _, p := range r.Permissions {
		gives = append(gives, p.Name)
	}
	return len(v.rights.Missing(gives, authz.RoleScopes(authz.Scope{Type: authz.ScopeInherit}, r.Defaults))) == 0
}

// rolesToGive are the roles that the visitor can give somebody. more says that there
// are others.
func (v *visit) rolesToGive() (list []knownRole, more bool, no *problem) {
	all, no := ask[data[[]knownRole]](v, get("/api/v1/rbac/roles"))
	known := forTenant(all.Data)
	list = slices.DeleteFunc(slices.Clone(known), func(r knownRole) bool { return !v.mayGive(r) })
	return list, len(list) < len(known), no
}

// holder is somebody who has a role.
type holder struct {
	ID      string `json:"user_id"`
	Email   string
	Name    string
	Scope   string     `json:"scope_type"`
	Target  string     `json:"scope_target"`
	Expires *time.Time `json:"expires_at"`
}

func showRole(v *visit) templ.Component {
	r, no := ask[data[struct {
		knownRole
		Users []holder
	}]](v, get("/api/v1/rbac/roles/", v.param("role")))
	if no != nil {
		return v.failed(no)
	}
	v.title = r.Data.Name
	return rolePage(v, r.Data.knownRole, slices.DeleteFunc(r.Data.Users, func(h holder) bool { return over(h.Expires) }))
}

// member finds the person of the address.
func (v *visit) member() (member, *problem) {
	all, no, noRoles := v.people()
	if no == nil {
		no = noRoles
	}
	if no != nil {
		return member{}, no
	}
	i := slices.IndexFunc(all, func(m member) bool { return m.ID == v.param("user") })
	if i < 0 {
		return member{}, &problem{status: http.StatusNotFound, kind: asPage, say: "There is nobody like this in " + v.tenant.Name + ".", link: toPeople}
	}
	return all[i], nil
}

func showMember(v *visit) templ.Component {
	m, no := v.member()
	if no != nil {
		return v.failed(no)
	}
	v.title = m.called()
	return memberPage(v, m)
}

// forMember opens a page that changes somebody else, for who holds a right.
func (v *visit) forMember(title, right string, show func(member) templ.Component) templ.Component {
	m, no := v.member()
	switch {
	case no != nil:
		return v.failed(no)
	case !v.may(right):
		return v.failed(v.lacks(right))
	case m.ID == v.person.ID:
		return v.failed(&problem{status: http.StatusForbidden, kind: asPage, sure: true, say: "This is your own account.", do: "What is yours to change is under “Account”. Another administrator can do the rest.", link: ui.Link{Word: "Account", To: address("account")}})
	}
	v.title = title
	return show(m)
}

// choosesWhere is for a form that asks where a role holds. Without the list the choice
// would be missing, and the role would hold in the whole tenant.
func (v *visit) choosesWhere(show func() templ.Component) templ.Component {
	if v.noVDCs == nil {
		return show()
	}
	no := *v.noVDCs
	no.sure = true // nothing was sent
	return v.failed(&no)
}

// toGive is forMember for the form that gives a role.
func (v *visit) toGive(show func(member) templ.Component) templ.Component {
	return v.forMember("Give a role", rolesRight, func(m member) templ.Component {
		return v.choosesWhere(func() templ.Component { return show(m) })
	})
}

func askRole(v *visit) templ.Component {
	return v.toGive(func(m member) templ.Component {
		roles, more, no := v.rolesToGive()
		if no != nil {
			return v.failed(no)
		}
		return newRolePage(v, m, roles, more)
	})
}

func giveRole(v *visit) templ.Component {
	return v.toGive(func(m member) templ.Component {
		body := map[string]any{"user_id": m.ID, "role_id": v.typed("role")}
		in := ""
		if id := v.typed("where"); id != "" {
			i := slices.IndexFunc(v.vdcs, func(d vdc) bool { return d.ID == id })
			if i < 0 {
				return v.again(wrongField("where", "Choose one from the list."))
			}
			body["scope_type"], body["scope_target"] = authz.ScopePool, v.vdcs[i].Pool
			in = " in " + v.vdcs[i].Name
		}
		if day := strings.TrimSpace(v.typed("until")); day != "" {
			until, err := time.Parse(time.DateOnly, day)
			if err != nil || !until.After(time.Now()) {
				return v.again(wrongField("until", "Choose a day after today, such as "+time.Now().UTC().AddDate(0, 1, 0).Format(time.DateOnly)+"."))
			}
			body["expires_at"] = until.Format(time.RFC3339)
		}
		if _, no := ask[none](v, post("/api/v1/rbac/assignments").with(body)); no != nil {
			return v.again(no)
		}
		return v.done(m.at(), m.called()+" has a new role"+in+".", "It counts at once.")
	})
}

// onRole is forMember for a page about one role that they have.
func (v *visit) onRole(show func(member, roleOf) templ.Component) templ.Component {
	return v.forMember("Take a role away", rolesRight, func(m member) templ.Component {
		i := slices.IndexFunc(m.roles, func(r roleOf) bool { return r.ID == v.param("given") })
		switch {
		case i < 0:
			return v.failed(&problem{status: http.StatusNotFound, kind: asPage, say: m.called() + " does not have this role any more.", link: m.link(m.called())})
		case m.roles[i].ManagedBy != "":
			return v.failed(&problem{status: http.StatusConflict, kind: asPage, sure: true, say: "The provider gave this role.", do: "Only the provider can take it away.", link: m.link(m.called())})
		case v.form != nil && v.typed("was") != m.roles[i].shown():
			return v.failed(&problem{status: http.StatusConflict, kind: asPage, sure: true, say: "Somebody changed this role meanwhile.", do: "Look at it before you go on.", link: m.link(m.called())})
		}
		return show(m, m.roles[i])
	})
}

func askRoleGone(v *visit) templ.Component {
	return v.onRole(func(m member, r roleOf) templ.Component { return roleGonePage(v, m, r) })
}

func takeRole(v *visit) templ.Component {
	return v.onRole(func(m member, r roleOf) templ.Component {
		if _, no := ask[none](v, del("/api/v1/rbac/assignments/", r.ID)); no != nil {
			return v.again(no)
		}
		return v.done(m.at(), m.called()+" does not have the role "+v.holds(r)+" any more.", "")
	})
}

func askOut(v *visit) templ.Component {
	return v.forMember("Sign somebody out", peopleRight, func(m member) templ.Component { return outPage(v, m) })
}

func signOutEverywhere(v *visit) templ.Component {
	return v.forMember("Sign somebody out", peopleRight, func(m member) templ.Component {
		if _, no := ask[none](v, del("/api/v1/admin/users/", m.ID, "/sessions")); no != nil {
			return v.again(no)
		}
		return v.done(m.at(), m.called()+" is signed out everywhere.", "")
	})
}

// onPassword is forMember for an account whose password is kept here.
func (v *visit) onPassword(show func(member) templ.Component) templ.Component {
	return v.forMember("Set a password", peopleRight, func(m member) templ.Component {
		if !m.local() {
			return v.failed(&problem{status: http.StatusConflict, kind: asPage, sure: true, say: m.called() + " signs in elsewhere.", do: "People who sign in elsewhere have no password here.", link: m.link(m.called())})
		}
		return show(m)
	})
}

func askTheirPassword(v *visit) templ.Component {
	return v.onPassword(func(m member) templ.Component { return theirPasswordPage(v, m) })
}

func setTheirPassword(v *visit) templ.Component {
	return v.onPassword(func(m member) templ.Component {
		if v.typed("password") != v.typed("repeat") {
			return v.again(wrongField("repeat", "These two are not the same."))
		}
		if _, no := ask[none](v, patch("/api/v1/users/", m.ID).with(map[string]string{"password": v.typed("password")})); no != nil {
			return v.again(no)
		}
		return v.done(m.at(), m.called()+" has a new password.", "Tell it only to them, and ask them to change it under “Account”. They are signed out everywhere.")
	})
}

// theirKey is a key for the API that somebody made. It goes on working without its
// maker.
type theirKey struct {
	Name   string
	Prefix string `json:"token_prefix"`
}

func (v *visit) keysOf(m member) ([]theirKey, *problem) {
	found, no := ask[data[[]theirKey]](v, get("/api/v1/users/", m.ID, "/api-tokens"))
	return found.Data, no
}

func askOff(v *visit) templ.Component {
	return v.forMember("Switch an account off", peopleRight, func(m member) templ.Component {
		keys, no := v.keysOf(m)
		if no != nil {
			return v.failed(no)
		}
		return offPage(v, m, keys)
	})
}

// withKeys reports whether the keys of somebody go as well.
func (v *visit) withKeys() bool { return v.typed("keys") == "delete" }

func (v *visit) keysGone() string {
	if v.withKeys() {
		return "Their access keys are deleted."
	}
	return ""
}

func switchOff(v *visit) templ.Component {
	return v.forMember("Switch an account off", peopleRight, func(m member) templ.Component {
		body := map[string]any{"enabled": false}
		if v.withKeys() {
			body["deleteApiTokens"] = true
		}
		if _, no := ask[none](v, patch("/api/v1/users/", m.ID).with(body)); no != nil {
			return v.again(no)
		}
		return v.done(m.at(), m.called()+" cannot sign in any more.", v.keysGone())
	})
}

func switchOn(v *visit) templ.Component {
	return v.forMember("Switch an account on", peopleRight, func(m member) templ.Component {
		if _, no := ask[none](v, patch("/api/v1/users/", m.ID).with(map[string]bool{"enabled": true})); no != nil {
			return v.again(no)
		}
		return v.done(m.at(), m.called()+" can sign in again.", "")
	})
}

func askMemberGone(v *visit) templ.Component {
	return v.forMember("Take somebody out", peopleRight, func(m member) templ.Component {
		keys, no := v.keysOf(m)
		if no != nil {
			return v.failed(no)
		}
		return memberGonePage(v, m, keys)
	})
}

// takeOut takes somebody out of the tenant, whose address was typed. The route
// deletes the account when it is in no other one.
func takeOut(v *visit) templ.Component {
	return v.forMember("Take somebody out", peopleRight, func(m member) templ.Component {
		if !v.named(m.Email) {
			return v.page.show(v)
		}
		q := del("/api/v1/users/", m.ID)
		if v.withKeys() {
			q = q.where("deleteApiTokens", "true")
		}
		if _, no := ask[none](v, q); no != nil {
			return v.again(no)
		}
		return v.done(address("people"), m.Email+" is not in "+v.tenant.Name+" any more.", v.keysGone())
	})
}

// forFactor is forMember for the second factor of somebody. The routes let only a
// super admin of the provider at it, who is a guest in this tenant.
func (v *visit) forFactor(title string, show func(member) templ.Component) templ.Component {
	return v.forMember(title, peopleRight, func(m member) templ.Component {
		if !v.guest {
			return v.failed(&problem{status: http.StatusForbidden, kind: asPage, sure: true, say: onlyProvider.say, do: "Ask the provider when somebody lost their phone and their codes.", link: m.link(m.called())})
		}
		return show(m)
	})
}

// changeFactor asks a route about the second factor of somebody.
func (v *visit) changeFactor(route, said, more string) templ.Component {
	return v.forFactor("Second factor", func(m member) templ.Component {
		if _, no := ask[none](v, post("/api/v1/admin/users/", m.ID, "/2fa/"+route)); no != nil {
			return v.again(no)
		}
		return v.done(m.at(), strings.Replace(said, "%", m.called(), 1), more)
	})
}

func askForFactor(v *visit) templ.Component {
	return v.forFactor("Ask for a second factor", func(m member) templ.Component { return factorDemandPage(v, m) })
}

func demandFactor(v *visit) templ.Component {
	return v.changeFactor("require", "% needs a second factor now.", "They set one up when they sign in.")
}

func freeFactor(v *visit) templ.Component {
	return v.changeFactor("clear-requirement", "% needs no second factor any more.", "")
}

func askTheirFactorOff(v *visit) templ.Component {
	return v.forFactor("Take a second factor off", func(m member) templ.Component { return theirFactorOffPage(v, m) })
}

func theirFactorOff(v *visit) templ.Component {
	return v.changeFactor("disable", "The second factor of % is off.", "Their codes for a lost phone are gone too.")
}
