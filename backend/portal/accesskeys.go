package portal

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// A token lets a program in, for a person or for a service account. Its secret is in
// the answer to the form that made it, and never again.
func init() {
	const (
		tokens   = "/api/v1/settings/api-tokens"
		token    = tokens + "/{id}"
		programs = "/api/v1/service-accounts"
		program  = programs + "/{id}"
		ofOne    = program + "/tokens"
	)
	with := func(more ...string) []string { return append([]string{"GET " + program}, more...) }
	add(area{path: "access-keys", title: "Access keys", menu: account, order: 20, needs: "admin.apitokens", in: customers,
		when: func(v *visit) bool { return v.tenant.APISelfService },
		pages: []page{
			{show: accessKeys, asks: []string{"GET " + tokens, "GET " + programs}},
			{at: "tokens/new", show: askToken, send: makeToken, asks: with("GET "+tokens+"/grantable-scopes", "POST "+tokens, "POST "+ofOne)},
			{at: "tokens/{token}", show: oneToken, asks: with("GET " + tokens)},
			{at: "tokens/{token}/renew", show: askRenewal, send: renewToken, asks: with("GET "+tokens, "POST "+token+"/rotate", "POST "+ofOne+"/{tokenId}/rotate")},
			{at: "tokens/{token}/delete", show: askTokenGone, send: deleteToken, asks: with("GET "+tokens, "DELETE "+token, "DELETE "+ofOne+"/{tokenId}")},
			{at: "accounts/new", show: askProgram, send: makeProgram, asks: []string{"POST " + programs}},
			{at: "accounts/{account}", show: oneProgram, asks: with("GET " + ofOne)},
			{at: "accounts/{account}/change", show: askProgramChange, send: changeProgram, asks: with("PATCH " + program)},
			{at: "accounts/{account}/on", send: switchProgram(true), asks: with("PATCH " + program)},
			{at: "accounts/{account}/off", send: switchProgram(false), asks: with("PATCH " + program)},
			{at: "accounts/{account}/roles", show: askProgramRole, send: giveProgramRole, asks: with("GET /api/v1/rbac/roles", "POST /api/v1/rbac/assignments")},
			{at: "accounts/{account}/roles/{assignment}/end", send: endProgramRole, asks: with("DELETE /api/v1/rbac/assignments/{id}")},
			{at: "accounts/{account}/delete", show: askProgramGone, send: deleteProgram, asks: with("DELETE " + program)},
		},
		words: map[string]words{
			"The provider manages this tenant's service accounts and API tokens":            {say: "Your provider makes the access keys of your tenant.", do: "Ask the provider for one, or to let you make them yourself.", sure: true, kind: asPage},
			"You cannot grant a scope you do not hold":                                      {say: "You cannot give away what you may not do yourself.", do: "Choose less.", sure: true},
			"You cannot rotate a token carrying a scope you do not hold":                    {say: "This token may do more than you.", do: "Somebody who may do all of it can give it a new secret.", sure: true},
			"The service account does not hold this scope: grant it a role that does first": {say: "The roles of this service account do not allow all of this.", do: "Choose less, or give it another role first.", sure: true},
			"The service account is disabled":                                               {say: "This service account is switched off.", do: "Switch it on first.", sure: true},
		},
	})
}

// keySentences are what the routes for keys say, by its field.
var keySentences = []reading{
	{like: regexp.MustCompile(`^name is required`), fields: []string{"name"}, say: "Give it a name."},
	{like: regexp.MustCompile(`^name is limited to (\d+)`), fields: []string{"name"}, say: "A name has $1 characters at most."},
	{like: regexp.MustCompile(`^description is limited to (\d+)`), fields: []string{"description"}, say: "This has $1 characters at most."},
	{like: regexp.MustCompile(`^A service account named`), fields: []string{"name"}, say: "There is a service account of this name already."},
	{like: regexp.MustCompile(`^scopes must be`), fields: []string{"read"}, say: "Choose at least one thing that it may do."},
	{like: regexp.MustCompile(`only works on a provider token`), say: "Only the provider can have a token for this."},
}

// apiToken is a token without its secret, which only its maker has seen.
type apiToken struct {
	ID, Name, Description string
	Tenant                string `json:"tenantId"`
	Prefix                string `json:"tokenPrefix"`
	Scopes                []string
	Expires               *time.Time             `json:"expiresAt"`
	Revoked               *time.Time             `json:"revokedAt"`
	Used                  *time.Time             `json:"lastUsedAt"`
	UsedFrom              string                 `json:"lastUsedIp"`
	Limit                 int                    `json:"rateLimitPerMin"`
	WriteLimit            int                    `json:"writeRateLimitPerMin"`
	Maker                 string                 `json:"createdByEmail"`
	Made                  time.Time              `json:"createdAt"`
	Program               string                 `json:"serviceAccountId"`
	ProgramNamed          *struct{ Name string } `json:"serviceAccount"`

	of *serviceAccount // nil for the token of a person, and when nobody could look
}

func (t apiToken) at(more ...string) string {
	return address(append([]string{"access-keys", "tokens", t.ID}, more...)...)
}

const accountOff = "Its account is switched off"

// stopped says why the server refuses a token, or nothing. One of a service account
// that nobody could look at is not known to work either, see state.
func (t apiToken) stopped() string {
	switch {
	case t.Revoked != nil:
		return "Revoked"
	case t.Expires != nil && t.Expires.Before(time.Now()):
		return "Ended"
	case t.of != nil && !t.of.Enabled:
		return accountOff
	}
	return ""
}

// tokens returns the tokens of the tenant. The route answers a super admin with those
// of every tenant, also while they are a guest in one.
func (v *visit) tokens() ([]apiToken, *problem) {
	all, no := ask[data[[]apiToken]](v, get("/api/v1/settings/api-tokens"))
	return slices.DeleteFunc(all.Data, func(t apiToken) bool { return t.Tenant != v.tenant.ID }), no
}

// heldRole is a role that a service account has, by the id of its assignment.
type heldRole struct{ ID, RoleName, ScopeType string }

// serviceAccount is an account that no person signs in with.
type serviceAccount struct {
	ID, Name, Description string
	Enabled               bool
	Made                  time.Time `json:"createdAt"`
	Roles                 []heldRole
	Tokens                int        `json:"tokenCount"`
	Used                  *time.Time `json:"lastUsedAt"`
}

func (a serviceAccount) at(more ...string) string {
	return address(append([]string{"access-keys", "accounts", a.ID}, more...)...)
}

func (a serviceAccount) roleNames() (out []string) {
	for _, r := range a.Roles {
		out = append(out, r.RoleName)
	}
	return out
}

func accessKeys(v *visit) templ.Component {
	var (
		tokens               []apiToken
		programs             data[[]serviceAccount]
		noTokens, noPrograms *problem
	)
	atOnce(
		func() { tokens, noTokens = v.tokens() },
		func() { programs, noPrograms = ask[data[[]serviceAccount]](v, get("/api/v1/service-accounts")) },
	)
	if noTokens != nil && noTokens.status == http.StatusForbidden {
		return v.failed(noTokens)
	}
	for i, t := range tokens {
		if at := slices.IndexFunc(programs.Data, func(a serviceAccount) bool { return a.ID == t.Program }); at >= 0 {
			tokens[i].of = &programs.Data[at]
		}
	}
	return accessKeysPage(v, tokens, noTokens, programs.Data, noPrograms)
}

// scopeWords says what a token may do, in the order of the form. A scope without words
// shows by its name.
var scopeWords = []struct{ id, say, more string }{
	{"vms:read", "Machines", "Their state, size and load."},
	{"nodes:read", "Tasks and firewall rules", "Also what became of something that it started."},
	{"storage:read", "Storages", "How full they are, and what lies there."},
	{"backups:read", "Backups and backup jobs", ""},
	{"vdcs:read", "Virtual datacenters", "Their limits and what is used of them."},
	{"ipam:read", "Networks and their addresses", ""},
	{"alerts:read", "Alerts", ""},
	{"automation:read", "Recommendations", ""},
	{"reports:read", "Reports", ""},
	{"costs:read", "Costs", ""},
	{"publicips:read", "Public addresses", ""},
	{"balancers:read", "Load balancers", ""},
	{"dns:read", "DNS", ""},
	{"databases:read", "Databases", "Without their passwords."},
	{"users:read", "People", ""},
	{"rbac:read", "Roles", ""},
	{"identity:read", "Service accounts and single sign-on", ""},

	{"vms:power", "Start and stop machines", ""},
	{"vms:write", "Make, copy and change machines", ""},
	{"vms:snapshot", "Make and delete snapshots", ""},
	{"vms:migrate", "Move machines", ""},
	{"vms:nic", "Set the hardware address and the VLAN of a network card", ""},
	{"vms:delete", "Delete machines", "With their disks."},
	{"walls:write", "Block and open outbound traffic", ""},
	{"backups:write", "Make backups and change backup jobs", ""},
	{"backups:restore", "Restore backups", ""},
	{"backups:delete", "Delete backups", "What is deleted does not come back."},
	{"storage:write", "Upload and delete images, and change storages", ""},
	{"storage:upload", "Upload images", ""},
	{"storage:config", "Change storages", ""},
	{"storage:delete", "Delete images", ""},
	{"publicips:write", "Take, attach and give back public addresses", ""},
	{"balancers:write", "Change load balancers", ""},
	{"dns:write", "Change DNS", ""},
	{"databases:write", "Change databases", "It also shows their passwords."},

	{"users:write", "Add, change and delete people", ""},
	{"users:create", "Add people", ""},
	{"users:update", "Change people", ""},
	{"users:delete", "Delete people", ""},
	{"rbac:write", "Give and take away roles", ""},
	{"rbac:assign", "Give roles", ""},
	{"rbac:revoke", "Take away roles", ""},
	{"identity:write", "Change service accounts, tokens and single sign-on", ""},
	{"identity:accounts", "Change service accounts", ""},
	{"identity:tokens", "Make and delete tokens", ""},
	{"identity:idp", "Change single sign-on", ""},
}

// sayScope returns the words for a scope.
func sayScope(id string) string {
	for _, w := range scopeWords {
		if w.id == id {
			return w.say
		}
	}
	return id
}

// scopeGroups are the parts of the form, by the names of their fields.
var scopeGroups = []struct{ name, label, hint string }{
	{"read", "It may read", ""},
	{"change", "It may change", ""},
	{"manage", "It may decide who gets in", "With these a program can let others in. Few programs need that."},
}

func groupOf(scope string) string {
	what, does, _ := strings.Cut(scope, ":")
	switch {
	case does == "read":
		return "read"
	case slices.Contains([]string{"users", "rbac", "identity"}, what):
		return "manage"
	}
	return "change"
}

// toChoose are the scopes of a group in the order of the words. Those without words
// come last.
func toChoose(group string, scopes []string) (out []ui.Choice) {
	place := func(id string) int {
		for i, w := range scopeWords {
			if w.id == id {
				return i
			}
		}
		return len(scopeWords)
	}
	sorted := slices.SortedStableFunc(slices.Values(scopes), func(a, b string) int { return cmp.Compare(place(a), place(b)) })
	for _, id := range sorted {
		if groupOf(id) != group {
			continue
		}
		c := ui.Choice{Value: id, Word: sayScope(id), Right: id}
		if i := place(id); i < len(scopeWords) {
			c.Under = scopeWords[i].more
		}
		out = append(out, c)
	}
	return out
}

// lifetimes are how long a token works.
var lifetimes = []ui.Option{{Value: "30", Word: "30 days"}, {Value: "90", Word: "90 days"}, {Value: "365", Word: "A year"}, {Value: "", Word: "Until somebody deletes it"}}

// program returns a service account.
func (v *visit) program(id string) (serviceAccount, *problem) {
	a, no := ask[data[serviceAccount]](v, get("/api/v1/service-accounts/", id))
	return a.Data, no
}

// forProgram is the service account that a new token is for, or "" for one of the
// person.
func (v *visit) forProgram() string {
	if v.form != nil {
		return v.typed("for")
	}
	return v.query("for")
}

func askToken(v *visit) templ.Component {
	v.title = "New token"
	id := v.forProgram()
	may := get("/api/v1/settings/api-tokens/grantable-scopes")
	var (
		of             serviceAccount
		noOne, noScope *problem
		scopes         data[struct{ Grantable []string }]
		work           []func()
	)
	if id != "" {
		may = may.where("serviceAccountId", id)
		work = append(work, func() { of, noOne = v.program(id) })
	}
	atOnce(append(work, func() { scopes, noScope = ask[data[struct{ Grantable []string }]](v, may) })...)
	if no := firstOf(noOne, noScope); no != nil {
		return v.failed(no)
	}
	return newTokenPage(v, of, scopes.Data.Grantable)
}

// issued is a token with its secret.
type issued struct {
	Token  apiToken
	Secret string
}

func makeToken(v *visit) templ.Component {
	wish := map[string]any{"name": v.typed("name"), "description": v.typed("description"), "scopes": append([]string{}, slices.Concat(v.chosen("read"), v.chosen("change"), v.chosen("manage"))...)}
	if days, err := strconv.Atoi(v.typed("days")); err == nil {
		wish["expiresInDays"] = days
	}
	to := post("/api/v1/settings/api-tokens")
	if id := v.forProgram(); id != "" {
		to = post("/api/v1/service-accounts/", id, "/tokens")
	}
	made, no := ask[data[issued]](v, to.with(wish))
	if no != nil {
		return v.again(no.read(keySentences).lost(v.back()))
	}
	v.title = "Keep this secret"
	return secretPage(v, made.Data)
}

// token returns the token that a page is about, also that of a service account.
func (v *visit) token() (apiToken, *problem) {
	list, no := v.tokens()
	if no != nil {
		return apiToken{}, no
	}
	i := slices.IndexFunc(list, func(t apiToken) bool { return t.ID == v.param("token") })
	if i < 0 {
		return apiToken{}, v.gone()
	}
	t := list[i]
	if t.Program != "" {
		if of, no := v.program(t.Program); no == nil {
			t.of = &of
		}
	}
	return t, nil
}

// tokenToRenew is token for a new secret. One that is refused for another reason would
// be refused with it too.
func (v *visit) tokenToRenew() (apiToken, *problem) {
	t, no := v.token()
	if no == nil && t.stopped() != "" {
		no = &problem{status: http.StatusConflict, kind: asPage, say: "A new secret would not help " + t.Name + ".", sure: true, link: ui.Link{Word: t.Name, To: t.at()}}
		if no.do = "It is refused for another reason. Make another token instead."; t.stopped() == accountOff {
			no.do, no.link = accountOff+". Switch that on first.", ui.Link{Word: t.of.Name, To: t.of.at()}
		}
	}
	return t, no
}

func oneToken(v *visit) templ.Component {
	t, no := v.token()
	if no != nil {
		return v.failed(no)
	}
	v.title = t.Name
	return tokenPage(v, t)
}

func askRenewal(v *visit) templ.Component {
	t, no := v.tokenToRenew()
	if no != nil {
		return v.failed(no)
	}
	v.title = "A new secret for " + t.Name
	return renewalPage(v, t)
}

func renewToken(v *visit) templ.Component {
	t, no := v.tokenToRenew()
	if no != nil {
		return v.failed(no)
	}
	to := post("/api/v1/settings/api-tokens/", t.ID, "/rotate")
	if t.Program != "" {
		to = post("/api/v1/service-accounts/", t.Program, "/tokens/", t.ID, "/rotate")
	}
	made, no := ask[data[issued]](v, to)
	if no != nil {
		return v.again(no.lost(v.back()))
	}
	v.title = "Keep this secret"
	return secretPage(v, made.Data)
}

func askTokenGone(v *visit) templ.Component {
	t, no := v.token()
	if no != nil {
		return v.failed(no)
	}
	v.title = "Delete " + t.Name
	return tokenGonePage(v, t)
}

func deleteToken(v *visit) templ.Component {
	t, no := v.token()
	if no != nil {
		return v.failed(no)
	}
	if !v.named(t.Name) {
		return askTokenGone(v)
	}
	to := del("/api/v1/settings/api-tokens/", t.ID)
	if t.Program != "" {
		to = del("/api/v1/service-accounts/", t.Program, "/tokens/", t.ID)
	}
	if _, no := ask[none](v, to); no != nil {
		return v.again(no.lost(v.back()))
	}
	return v.done(v.area.address(), "The token "+t.Name+" is deleted.", "")
}

func askProgram(v *visit) templ.Component {
	if !v.may("admin.apitokens") {
		return v.failed(v.lacks("admin.apitokens"))
	}
	v.title = "New service account"
	return newProgramPage(v)
}

func makeProgram(v *visit) templ.Component {
	made, no := ask[data[serviceAccount]](v, post("/api/v1/service-accounts").with(map[string]string{"name": v.typed("name"), "description": v.typed("description")}))
	if no != nil {
		return v.again(no.read(keySentences).lost(v.back()))
	}
	return v.done(made.Data.at(), "The service account "+made.Data.Name+" is there.", "Give it a role next. Then it can have tokens.")
}

func oneProgram(v *visit) templ.Component {
	var (
		a            serviceAccount
		tokens       data[[]apiToken]
		no, noTokens *problem
	)
	atOnce(
		func() { a, no = v.program(v.param("account")) },
		func() {
			tokens, noTokens = ask[data[[]apiToken]](v, get("/api/v1/service-accounts/", v.param("account"), "/tokens"))
		},
	)
	if no != nil {
		return v.failed(no)
	}
	v.title = a.Name
	for i := range tokens.Data {
		tokens.Data[i].of = &a
	}
	return programPage(v, a, tokens.Data, noTokens)
}

func askProgramChange(v *visit) templ.Component {
	a, no := v.program(v.param("account"))
	if no != nil {
		return v.failed(no)
	}
	v.title = "Change " + a.Name
	return programChangePage(v, a)
}

func changeProgram(v *visit) templ.Component {
	made, no := ask[data[serviceAccount]](v, patch("/api/v1/service-accounts/", v.param("account")).with(map[string]string{"name": v.typed("name"), "description": v.typed("description")}))
	if no != nil {
		return v.again(no.read(keySentences).lost(v.back()))
	}
	return v.done(made.Data.at(), made.Data.Name+" is changed.", "")
}

func switchProgram(on bool) func(*visit) templ.Component {
	return func(v *visit) templ.Component {
		a, no := v.program(v.param("account"))
		if no != nil {
			return v.failed(no)
		}
		if _, no := ask[none](v, patch("/api/v1/service-accounts/", a.ID).called(a.Name).with(map[string]bool{"enabled": on})); no != nil {
			return v.again(no.lost(v.back()))
		}
		if on {
			return v.done(a.at(), a.Name+" is switched on.", "Its tokens work again.")
		}
		return v.done(a.at(), a.Name+" is switched off.", "Its tokens do not work until it is switched on again.")
	}
}

// givenRole is a role that somebody can have.
type givenRole struct {
	ID, Name, Description string
	Permissions           []struct{ Name string }
}

// programAndRoles returns the service account of a page, and the roles that can be given.
func (v *visit) programAndRoles() (serviceAccount, []givenRole, *problem) {
	var (
		a           serviceAccount
		roles       data[[]givenRole]
		no, noRoles *problem
	)
	atOnce(
		func() { a, no = v.program(v.param("account")) },
		func() { roles, noRoles = ask[data[[]givenRole]](v, get("/api/v1/rbac/roles")) },
	)
	// Nobody can give a role that allows more than they may do, so those are left out.
	mine := slices.DeleteFunc(roles.Data, func(r givenRole) bool {
		return slices.ContainsFunc(r.Permissions, func(p struct{ Name string }) bool { return !v.rights.CanGlobally(p.Name) })
	})
	return a, mine, firstOf(no, noRoles)
}

func askProgramRole(v *visit) templ.Component {
	a, roles, no := v.programAndRoles()
	if no != nil {
		return v.failed(no)
	}
	v.title = "A role for " + a.Name
	return programRolePage(v, a, roles)
}

func giveProgramRole(v *visit) templ.Component {
	a, roles, no := v.programAndRoles()
	if no != nil {
		return v.failed(no)
	}
	i := slices.IndexFunc(roles, func(r givenRole) bool { return r.ID == v.typed("role_id") })
	if i < 0 {
		return v.again(wrongAt("role_id", "Choose a role."))
	}
	// A token needs its rights in the whole tenant, so a role for less would be of no
	// use here.
	if _, no := ask[none](v, post("/api/v1/rbac/assignments").with(map[string]string{"user_id": a.ID, "role_id": roles[i].ID, "scope_type": "global"})); no != nil {
		return v.again(no.lost(ui.Link{Word: a.Name, To: a.at()}))
	}
	return v.done(a.at(), a.Name+" is "+roles[i].Name+" now.", "")
}

func endProgramRole(v *visit) templ.Component {
	a, no := v.program(v.param("account"))
	if no != nil {
		return v.failed(no)
	}
	i := slices.IndexFunc(a.Roles, func(r heldRole) bool { return r.ID == v.param("assignment") })
	if i < 0 {
		return v.failed(v.gone())
	}
	if _, no := ask[none](v, del("/api/v1/rbac/assignments/", a.Roles[i].ID)); no != nil {
		return v.again(no.lost(ui.Link{Word: a.Name, To: a.at()}))
	}
	return v.done(a.at(), a.Name+" is not "+a.Roles[i].RoleName+" any more.", "Its tokens can do less within a minute.")
}

func askProgramGone(v *visit) templ.Component {
	a, no := v.program(v.param("account"))
	if no != nil {
		return v.failed(no)
	}
	v.title = "Delete " + a.Name
	return programGonePage(v, a)
}

func deleteProgram(v *visit) templ.Component {
	a, no := v.program(v.param("account"))
	if no != nil {
		return v.failed(no)
	}
	if !v.named(a.Name) {
		return askProgramGone(v)
	}
	if _, no := ask[none](v, del("/api/v1/service-accounts/", a.ID).called(a.Name)); no != nil {
		return v.again(no.lost(v.back()))
	}
	return v.done(v.area.address(), "The service account "+a.Name+" is deleted.", "")
}
