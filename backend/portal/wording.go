package portal

import (
	"net/http"
	"regexp"
	"strings"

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

// of words a sentence, if it is this one.
func (r reading) of(text string) (say string, fits bool) {
	m := r.like.FindStringSubmatchIndex(text)
	if m == nil {
		return "", false
	}
	return string(r.like.ExpandString(nil, r.say, text, m)), true
}

// in puts one of several sentences of a code into words. One that nobody foresaw only calls
// things as the portal does.
func (w words) in(text string) (say, do string) {
	for _, r := range w.read {
		if say, fits := r.of(text); fits {
			return say, r.do
		}
	}
	return asMachines(sentence(text)), ""
}

// read puts a refusal into the words of an area. One that nobody foresaw stays.
func (no *problem) read(list []reading) *problem {
	if no == nil || no.kind != asForm && no.kind != asPage && no.kind != asLost {
		return no
	}
	for _, r := range list {
		say, fits := r.of(no.said)
		if !fits {
			continue
		}
		if no.kind, no.say, no.do = asForm, say, r.do; len(r.fields) > 0 {
			no.say, no.do, no.fields = "", "", map[string]string{}
			for _, name := range r.fields {
				no.fields[name] = strings.TrimSpace(say + " " + r.do)
			}
		}
		return no
	}
	return no
}

// lost says where to look when nobody knows what became of a change, and is for one that
// shows elsewhere than area.lost says.
func (no *problem) lost(where ui.Link) *problem {
	if no != nil && no.kind == asLost && !no.keyed {
		no.do, no.link = "Look under “"+where.Word+"” before you try again."+no.askWith(), where
	}
	return no
}

// back gives a refusal without a way out a link to the thing, and one that is only for
// the moment the link that tries again.
func (no *problem) back(v *visit, where ui.Link) *problem {
	switch {
	case no == nil || no.link.To != "":
	case no.kind == asPaused && v.form == nil:
		no.link = ui.Link{Word: "Try again", To: v.here()}
	case no.kind == asPage:
		no.link = where
	}
	return no.lost(where)
}

// listed joins names as a sentence does: "a, b and c".
func listed(names []string) string {
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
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

// offer returns a button for who may use it, and otherwise none.
func offer(may bool, b ui.Button) ui.Button {
	if !may {
		return ui.Button{}
	}
	return b
}

// toMachine is the address of the page of a machine.
func toMachine(connection, kind, number string) string {
	return machine{Connection: connection, Kind: kind, ID: number}.page()
}
