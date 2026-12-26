package portal

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// Some routes only have a sentence where others have a code or name a field. Here an
// area says how a person reads such a sentence, and at which field it belongs.

// reading is one such sentence. $1 in say is the first group of like.
type reading struct {
	like   *regexp.Regexp
	fields []string // as the form calls them. None is for the top of the form.
	say    string
	do     string
}

// read puts a refusal into the words of an area. One that nobody foresaw stays.
func (no *problem) read(list []reading) *problem {
	if no == nil || no.kind != asForm && no.kind != asPage && no.kind != asLost {
		return no
	}
	for _, r := range list {
		m := r.like.FindStringSubmatchIndex(no.said)
		if m == nil {
			continue
		}
		say := string(r.like.ExpandString(nil, r.say, no.said, m))
		if no.kind, no.say, no.do = asForm, say, r.do; len(r.fields) > 0 {
			no.say, no.fields = "", map[string]string{}
			for _, name := range r.fields {
				no.fields[name] = strings.TrimSpace(say + " " + r.do)
			}
		}
		return no
	}
	return no
}

// lost says where to look when nobody knows what became of a change.
func (no *problem) lost(where ui.Link) *problem {
	if no != nil && no.kind == asLost {
		no.do, no.link = strings.Replace(no.do, "Look at the tasks", "Look under “"+where.Word+"”", 1), where
	}
	return no
}

// lacks is the refusal of a form that somebody opens who cannot send it. The route
// decides, but nobody should have to fill in a form to find out.
func (v *visit) lacks(right string) *problem {
	return v.refused(question{method: http.MethodGet}, &api.Answered{Status: http.StatusForbidden, Body: []byte(`{"error":"Permission denied: ` + right + `"}`)})
}

// amount writes a number with the word that fits it: "1 network", "3 networks".
func amount(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}

// listed joins names as a sentence does: "a, b and c".
func listed(names []string) string {
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

// wrongAt is a mistake that the page finds itself, because no route would.
func wrongAt(field, say string) *problem {
	return &problem{status: http.StatusUnprocessableEntity, sure: true, fields: map[string]string{field: say}}
}

// silent stands in the place of what a cluster did not tell, when the route answered all
// the same.
func (v *visit) silent(say string) *problem {
	return &problem{say: say, do: "The cluster does not answer.", link: ui.Link{Word: "Try again", To: v.here()}}
}

// gone is for a thing that is not in the list it would be in.
func (v *visit) gone() *problem {
	return v.refused(question{method: http.MethodGet}, &api.Answered{Status: http.StatusNotFound})
}

func firstOf(all ...*problem) *problem {
	for _, no := range all {
		if no != nil {
			return no
		}
	}
	return nil
}

// offer returns a button for who may use it, and otherwise none.
func offer(may bool, b ui.Button) ui.Button {
	if !may {
		return ui.Button{}
	}
	return b
}

// toMachine is the address of the page of a machine.
func toMachine(connection, kind, number string) string {
	return address("machines", connection, kind, number)
}

// runState is the state of a machine.
func runState(status string) templ.Component {
	switch status {
	case "running":
		return ui.State(ui.On, "Running")
	case "stopped":
		return ui.State(ui.Off, "Off")
	case "paused", "suspended":
		return ui.State(ui.Care, "Paused")
	}
	return ui.Unknown()
}
