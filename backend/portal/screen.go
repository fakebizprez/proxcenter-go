package portal

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

const (
	screenRight  = "vm.console"
	pictureRoute = "GET " + guestRoute + "/screenshot"
)

var screenPages = []page{
	onMachine(page{at: "screen", show: showStill, send: openScreen, asks: []string{pictureRoute, "POST " + guestRoute + "/console"}}),
	onMachine(page{at: "screen/picture", show: showPicture, asks: []string{pictureRoute}}),
}

var (
	screenScript  = static.Address("screen.js")
	screenLicense = static.Address("novnc/LICENSE.txt")
	screenAuthors = static.Address("novnc/AUTHORS")
)

// pass opens a screen once, within half a minute, for the session that asked.
type pass struct {
	Socket   string `json:"wsUrl"`
	Password string
}

// picture is how the screen of a machine looks right now. It is empty when there is
// none, such as for a container.
func (v *visit) picture(m machine) []byte {
	a, err := v.call(get(m.path("/screenshot")...))
	if err != nil || a.Status != http.StatusOK || a.Header.Get("Content-Type") != "image/jpeg" {
		return nil
	}
	return a.Body
}

// showStill is for who opens the address of the screen, and for a browser without a
// script. A screen itself is opened with a button, because that is written down.
func showStill(v *visit) templ.Component {
	return v.forRight("Screen", screenRight, func(m machine) templ.Component {
		return stillPage(v, m, m.Status == "running" && v.picture(m) != nil)
	})
}

func showPicture(v *visit) templ.Component {
	return v.forRight("Screen", screenRight, func(m machine) templ.Component {
		picture := v.picture(m)
		if picture == nil {
			return v.failed(&problem{status: http.StatusNotFound, kind: asPage, say: "There is no picture of it.", link: m.link(m.Name)})
		}
		return v.gives("image/jpeg", picture)
	})
}

func openScreen(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	made, no := ask[data[pass]](v, post(m.path("/console")...))
	if no != nil {
		return v.again(no)
	}
	v.title, v.sockets = "Screen", true
	return screenPage(v, m, made.Data)
}

// host is what may stand in the policy of a page.
var host = regexp.MustCompile(`^[A-Za-z0-9.\-]+(:[0-9]+)?$|^\[[0-9a-fA-F:.]+\](:[0-9]+)?$`)

// openTo is the policy of a page that opens a socket to this server. 'self' ought
// to be enough, but not every browser counts a socket as that.
func (v *visit) openTo() string {
	scheme := "ws://"
	if v.secure() {
		scheme = "wss://"
	}
	if !host.MatchString(v.r.Host) {
		return policy
	}
	return strings.Replace(policy, "connect-src 'self'", "connect-src 'self' "+scheme+v.r.Host, 1)
}

// screenButton opens the screen from any page about a machine.
func (v *visit) screenButton(m machine) (ui.Button, bool) {
	return ui.Button{Word: "Screen", Post: v.sends(m.page("screen"))}, m.Status == "running" && v.mayTo(m, screenRight)
}
