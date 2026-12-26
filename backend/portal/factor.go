package portal

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/a-h/templ"
	"github.com/skip2/go-qrcode"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// init adds the page for a second factor that is due. Until it is there, the
// routes refuse everything else.
func init() {
	add(area{path: "second-factor", title: "Set up a second factor", open: true, pages: []page{{
		show: askFactor, send: setFactor, asks: []string{"GET /api/auth/session", "POST /api/v1/auth/2fa/enroll/start", "POST /api/v1/auth/2fa/enroll/verify"},
	}}, words: map[string]words{
		"enroll_token_expired": {say: "This took too long.", do: "Take a new key.", sure: true},
		"user_mismatch":        {say: "This page belongs to another account.", do: "Take a new key.", sure: true},
	}})
}

// newFactor is a key that becomes the visitor's once a code made from it was typed.
type newFactor struct {
	Secret  string
	Address string `json:"otpauthUrl"`
	Token   string `json:"enrollToken"`
}

func askFactor(v *visit) templ.Component {
	wanted := within(v.given("to"))
	if v.form != nil { // after a wrong code. The key does not come again.
		return factorPage(v, newFactor{Token: v.typed("token")}, wanted)
	}
	session, no := ask[session](v, get("/api/auth/session"))
	switch {
	case no != nil:
		return v.failed(no)
	case session.User == nil:
		return v.goTo(address("sign-in") + "?to=" + url.QueryEscape(v.here()))
	case !session.User.MustEnroll2FA:
		return v.goTo(address("account"))
	}
	made, no := ask[data[newFactor]](v, post("/api/v1/auth/2fa/enroll/start"))
	if no != nil {
		return v.failed(no)
	}
	return factorPage(v, made.Data, wanted)
}

// drawing is a picture of black squares: how wide it is, and the squares as the
// path of an SVG. The route has it as a data: address, which templ does not write
// into a page.
type drawing struct {
	size    int
	squares string
}

func drawn(text string) (d drawing, err error) {
	code, err := qrcode.New(text, qrcode.Medium)
	if err != nil {
		return d, err
	}
	var path strings.Builder
	rows := code.Bitmap()
	for y, row := range rows {
		for x := 0; x < len(row); x++ {
			from := x
			for x < len(row) && row[x] {
				x++
			}
			if x > from {
				fmt.Fprintf(&path, "M%d %dh%dv1h-%dz", from, y, x-from, x-from)
			}
		}
	}
	return drawing{len(rows), path.String()}, nil
}

func setFactor(v *visit) templ.Component {
	done, no := ask[data[struct{ RecoveryCodes []string }]](v, post("/api/v1/auth/2fa/enroll/verify").with(map[string]string{"enrollToken": v.typed("token"), "code": strings.ReplaceAll(v.typed("code"), " ", "")}))
	if no != nil {
		return v.again(no)
	}
	v.title = "Keep these codes"
	return codesPage(done.Data.RecoveryCodes, within(v.typed("to")))
}

func factorPost(token, wanted string) ui.Post {
	return ui.Post{To: address("second-factor"), Hidden: []ui.Value{{Name: "token", Value: token}, {Name: "to", Value: wanted}}}
}
