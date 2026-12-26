package portal

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

const (
	againName = "again"
	againLife = 30 * time.Minute
)

// same is a form without fields that sends what was typed once more, with the
// values given here in place of those. What was typed can hold a password, and
// that never comes back in a page. So all of it is sealed.
func (v *visit) same(instead ...ui.Value) ui.Post { return v.sealed(v.form, instead...) }

// sealed is same for other values than those that were typed. A page that has
// settled more than a person typed keeps it there.
func (v *visit) sealed(values url.Values, instead ...ui.Value) ui.Post {
	sealed, err := v.p.seal(againName, map[string]any{"to": v.r.URL.EscapedPath(), "person": v.person.ID, "values": values.Encode()}, againLife)
	if err != nil {
		v.p.log.Error("cannot keep a form", "error", err)
	}
	return v.sends("", append([]ui.Value{{Name: againName, Value: sealed}}, instead...)...)
}

// conceals puts a value into a form that nobody has to see, such as the host where
// a new machine goes. It is only for the person who gets the form.
func (v *visit) conceals(name, value string) ui.Value {
	sealed, err := v.p.seal(name, map[string]any{"person": v.person.ID, "value": value}, againLife)
	if err != nil {
		v.p.log.Error("cannot seal a value of a form", "error", err)
	}
	return ui.Value{Name: name, Value: sealed}
}

// concealed returns such a value from the form that was sent.
func (v *visit) concealed(name string) (string, *problem) {
	claims, err := v.p.unseal(name, v.typed(name))
	value, _ := claims["value"].(string)
	if err != nil || value == "" || claims["person"] != v.person.ID {
		return "", v.tooOld()
	}
	return value, nil
}

func (v *visit) tooOld() *problem {
	return &problem{status: http.StatusBadRequest, say: "This page is too old.", do: "Open the form again and fill it in once more.", sure: true, link: ui.Link{Word: "Open it again", To: v.here()}}
}

// newKey is for a form that makes another thing.
func newKey() ui.Value { return ui.Value{Name: "key", Value: rand.Text()} }

// unpack opens a form that same made.
func (v *visit) unpack() *problem {
	if !v.form.Has(againName) {
		return nil
	}
	claims, err := v.p.unseal(againName, v.form.Get(againName))
	if err != nil || claims["to"] != v.r.URL.EscapedPath() || claims["person"] != v.person.ID {
		return v.tooOld()
	}
	text, _ := claims["values"].(string)
	values, _ := url.ParseQuery(text) // we wrote it
	for _, name := range []string{"key", "seen"} {
		if v.form.Has(name) {
			values.Set(name, v.form.Get(name))
		}
	}
	v.form = values
	return nil
}
