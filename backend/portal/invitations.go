package portal

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// Invitations as those see them who send them. What somebody sees who gets one is
// in invite.go.

var invitePages = []page{
	{at: "invites", show: showInvites, asks: []string{invitesRoute}},
	{at: "invites/new", show: askInvite, send: sendInvite, asks: []string{rolesRoute, "POST /api/v1/invites"}},
	{at: "invites/{invite}/again", show: askInviteAgain, send: sendInviteAgain, asks: []string{invitesRoute, "POST /api/v1/invites/{id}/resend"}},
	{at: "invites/{invite}/revoke", show: askInviteGone, send: revokeInvite, asks: []string{invitesRoute, "DELETE /api/v1/invites/{id}"}},
}

// inviteWords are for the routes that make, send and revoke invitations.
var inviteWords = map[string]words{
	"email: an address such as ann@example.com, in plain letters": noSuchAddress,
	"This address is reserved for service accounts":               {field: "email", say: "This address is for a program and not for a person.", sure: true},
	"You cannot invite yourself":                                  {field: "email", say: "This is your own address.", sure: true},
	"ALREADY_MEMBER":                                              {field: "email", say: "Somebody with this address is in your tenant already.", do: "Give them another role on their own page.", sure: true},
	"NOT_ITS_DOMAIN":                                              notItsDomain,
	"The tenant only lets in addresses of its identity provider":  notItsDomain, // of an invitation that is there already
	"ALREADY_INVITED":                                             {say: "This address has an open invitation already.", do: "Send that one again. Its link of before stops working then.", sure: true, kind: asPage},
	"TOO_MANY_INVITES":                                            {say: "Your tenant has as many open invitations as it can have.", do: "Revoke one that nobody needs first.", sure: true},
	"TOO_OFTEN":                                                   {say: "Too many letters went out in the last hour, to this address or from your tenant.", sure: true},
	"INVITE_ENDED":                                                {say: "This invitation has ended.", do: "If you still want this person in your tenant, invite them anew.", link: toInviting, sure: true, kind: asPage},
	"Invitation not found":                                        {say: "This invitation is not there any more.", link: toPeople, sure: true, kind: asPage},

	"role: the id of a role": {field: "role", say: "Choose a role.", sure: true},
	"PROTECTED_ROLE":         {field: "role", say: "No invitation gives this role.", do: another, sure: true},
	"This role is for one Kubernetes project: name it as the scope": {field: "role", say: "This role is only for one Kubernetes project.", do: "Invite with another one, and add the person to the project in the app.", sure: true},
	"Virtual datacenter not found in this tenant":                   noSuchVDC,
	"Pool not found in this tenant":                                 noSuchVDC, // of an invitation that is there already

	"days: between 1 and 30":                        {field: "days", say: someDays, sure: true},
	"The request body is not what this route takes": {field: "days", say: someDays, sure: true}, // nothing else in the form can be of a wrong kind
}

var (
	noSuchVDC    = words{field: "where", say: "This virtual datacenter is not there any more, or it is switched off.", do: another, sure: true}
	notItsDomain = words{field: "email", say: "Your tenant only lets people in through its identity provider, and that does not know this address.", do: "Use an address of your organization.", sure: true}
)

const someDays = "Type a whole number between 1 and 30."

// invitations are the answer of the route, the open ones first.
type invitations struct {
	Data      []invitation
	Truncated bool
}

// invitation is a link that somebody got to join the tenant.
type invitation struct {
	ID, Email string
	Role      struct{ ID, Name string }
	Scope     struct{ Type, Target string }
	State     string // open, expired, accepted or revoked
	Inviter   string
	ByHand    bool
	Problem   string // why nobody could join with it
	Sent      time.Time
	Expires   time.Time
}

// waits reports whether something can still come of it.
func (i invitation) waits() bool { return i.State == "open" || i.State == "expired" }

const couldNot = "The inviter could not send this any more: " // and why, in the words of a route

// These are about the inviter, or about what the role gives. So a new link mends them,
// when somebody sends it who may.
var (
	mended  = regexp.MustCompile(`^(The inviter has no account in their tenant any more|The role gives something else by now)$`)
	noRight = regexp.MustCompile(`^(Permission denied|You can only grant permissions you hold yourself): `)
)

// trouble is what somebody has to know who waits for an answer.
func (i invitation) trouble() string {
	reason := strings.TrimPrefix(i.Problem, couldNot)
	switch w, known := peopleWords[reason]; {
	case known && w.field != "": // it is about the role, its place or the address
		do, _ := i.wayOn(w.field)
		return strings.TrimSpace(unchosen(w.say+" "+w.do) + " " + do)
	case noRight.MatchString(reason):
		return "The inviter may not do this any more. Send it again."
	case mended.MatchString(reason):
		return sentence(reason) + " Send it again."
	case i.Problem != "":
		return sentence(i.Problem)
	case i.ByHand:
		return "Passed on by hand."
	case i.Sent.IsZero():
		return "No letter went out. Send it again."
	}
	return ""
}

func (i invitation) at(below string) string { return address("people", "invites", i.ID, below) }

// promises is the role that somebody gets.
func (v *visit) promises(i invitation) string {
	return v.roleIn(i.Role.Name, i.Scope.Type, i.Scope.Target)
}

// waiting are those that can still be accepted or sent again.
func (all invitations) waiting() []invitation {
	return slices.DeleteFunc(slices.Clone(all.Data), func(i invitation) bool { return !i.waits() })
}

// mayInvite reports whether the visitor can invite. An invitation gives a role, so
// it takes both rights.
func (v *visit) mayInvite() bool { return v.may(peopleRight) && v.may(rolesRight) }

func showInvites(v *visit) templ.Component {
	all, no := ask[invitations](v, get("/api/v1/invites"))
	if no != nil {
		return v.failed(no)
	}
	v.title = "Invitations"
	few, pages := part(v, all.Data, peopleOnPage)
	return invitesPage(v, few, pages, all.Truncated)
}

// forInviting opens a page that needs both rights.
func (v *visit) forInviting(title string, show func() templ.Component) templ.Component {
	for _, right := range []string{peopleRight, rolesRight} {
		if !v.may(right) {
			return v.failed(v.lacks(right))
		}
	}
	v.title = title
	return show()
}

// toInvite is forInviting for the form that invites somebody.
func (v *visit) toInvite(show func() templ.Component) templ.Component {
	return v.forInviting("Invite somebody", func() templ.Component { return v.choosesWhere(show) })
}

func askInvite(v *visit) templ.Component {
	return v.toInvite(func() templ.Component {
		roles, more, no := v.rolesToGive()
		if no != nil {
			return v.failed(no)
		}
		return newInvitePage(v, roles, more)
	})
}

func sendInvite(v *visit) templ.Component {
	return v.toInvite(func() templ.Component {
		body := map[string]any{"email": v.typed("email"), "role": v.typed("role"), "days": v.number("days")}
		if id := v.typed("where"); id != "" {
			body["vdc"] = id
		}
		out, no := ask[handedOver](v, post("/api/v1/invites").with(body))
		if no != nil {
			if no.id != "" {
				no.link = ui.Link{Word: "Send it again", To: invitation{ID: no.id}.at("again")}
			}
			return v.again(no)
		}
		return v.handOver(out)
	})
}

// handedOver is an invitation that has just been made or sent again. It has the link
// only when no letter went out, and only this once.
type handedOver struct {
	Data    invitation
	Mail    string // sent, off or failed
	Link    string
	Warning string
}

func (v *visit) handOver(out handedOver) templ.Component {
	if out.Link == "" {
		more := "Its link works once, until " + ui.Time(out.Data.Expires).String() + "."
		if out.Warning != "" {
			more = sentence(out.Warning) + " " + more
		}
		return v.done(address("people"), "An invitation is on its way to "+out.Data.Email+".", more)
	}
	if strings.HasPrefix(out.Link, "/") { // the server does not know its own address
		out.Link = v.origin() + out.Link
	}
	v.title = "Pass this link on"
	return linkPage(v, out)
}

// forInvite opens a page about one invitation.
func (v *visit) forInvite(title string, show func(invitation) templ.Component) templ.Component {
	all, no := ask[invitations](v, get("/api/v1/invites"))
	if no != nil {
		return v.failed(no)
	}
	i := slices.IndexFunc(all.Data, func(i invitation) bool { return i.ID == v.param("invite") })
	switch {
	case i < 0:
		return v.failed(&problem{status: http.StatusNotFound, kind: asPage, say: inviteWords["Invitation not found"].say, link: toPeople})
	case !all.Data[i].waits():
		w := inviteWords["INVITE_ENDED"]
		return v.failed(&problem{status: http.StatusConflict, kind: asPage, sure: true, say: w.say, do: w.do, link: w.link})
	}
	v.title = title
	return show(all.Data[i])
}

func askInviteAgain(v *visit) templ.Component {
	return v.forInviting("Send an invitation again", func() templ.Component {
		return v.forInvite("Send an invitation again", func(i invitation) templ.Component {
			if no := i.beyond(v.no); no != nil {
				return v.failed(no)
			}
			return inviteAgainPage(v, i)
		})
	})
}

// beyond is what to say when an invitation was not sent again because of its role, of
// where that holds, or of the address. The page has no field for these, so the way on
// is another invitation. It is nil for anything else.
func (i invitation) beyond(no *problem) *problem {
	if no == nil {
		return nil
	}
	for _, name := range []string{"role", "where", "email"} {
		if no.fields[name] == "" {
			continue
		}
		do, link := i.wayOn(name)
		return &problem{status: no.status, kind: asPage, sure: true, say: unchosen(no.fields[name]), do: do, link: link}
	}
	return nil
}

// unchosen leaves out the advice for a form that has a choice.
func unchosen(text string) string { return strings.TrimSuffix(text, " "+another) }

// wayOn is what to do about an invitation that no new link mends. about is the field
// of the form that made it. One that has expired has nothing to revoke.
func (i invitation) wayOn(about string) (do string, link ui.Link) {
	revoke, anew := ui.Link{Word: "Revoke it", To: i.at("revoke")}, toInviting
	switch over := i.State == "expired"; {
	case about == "email" && over:
		return "", toPeople
	case about == "email":
		return "Revoke the invitation.", revoke
	case over:
		return "Invite them anew.", anew
	}
	return "Revoke the invitation, and invite them anew.", revoke
}

func sendInviteAgain(v *visit) templ.Component {
	return v.forInviting("Send an invitation again", func() templ.Component {
		out, no := ask[handedOver](v, post("/api/v1/invites/", v.param("invite"), "/resend").with(map[string]any{"days": v.number("days")}))
		if no != nil {
			return v.again(no)
		}
		return v.handOver(out)
	})
}

func askInviteGone(v *visit) templ.Component {
	if !v.may(peopleRight) {
		return v.failed(v.lacks(peopleRight))
	}
	return v.forInvite("Revoke an invitation", func(i invitation) templ.Component { return inviteGonePage(v, i) })
}

func revokeInvite(v *visit) templ.Component {
	out, no := ask[data[invitation]](v, del("/api/v1/invites/", v.param("invite")))
	if no != nil {
		return v.again(no)
	}
	return v.done(address("people"), "The invitation of "+out.Data.Email+" is revoked.", "Its link does not work any more.")
}

// inviteState is how an invitation is. What stands in its way comes first.
func inviteState(i invitation) templ.Component {
	switch i.State {
	case "open":
		if i.Problem != "" {
			return ui.State(ui.Wrong, "Does not work")
		}
		return ui.State(ui.Busy, "Open")
	case "expired":
		return ui.State(ui.Care, "Expired")
	case "accepted":
		return ui.State(ui.On, "Accepted")
	}
	return ui.State(ui.Off, "Revoked")
}
