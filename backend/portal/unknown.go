package portal

import (
	"net/http"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// init adds the page for every address that no area has. It is for anyone, so that
// a wrong address does not ask somebody to sign in.
func init() {
	nothing := func(v *visit) templ.Component {
		return v.failed(&problem{status: http.StatusNotFound, say: "There is no such page.", do: "Look whether the address is complete.", link: ui.Link{Word: "To the first page", To: home}})
	}
	add(area{path: "{nothing...}", title: "Not found", open: true, pages: []page{{show: nothing, send: nothing}}})
}
