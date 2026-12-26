package portal

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// certificate is one that load balancers can show. No answer has its key, so a page has none
// either.
type certificate struct {
	ID, Name string
	Names    []string
	Ends     time.Time `json:"endsAt"`
	UsedBy   []string
}

func (v *visit) toCertificates() ui.Link {
	return ui.Link{Word: "Certificates", To: address("balancers", v.vdc.ID, "certificates")}
}

func (c certificate) at(v *visit, more ...string) string {
	return address(append([]string{"balancers", v.vdc.ID, "certificates", c.ID}, more...)...)
}

// soon is how long before its end a certificate needs a look. The alert comes later.
const soon = 30 * 24 * time.Hour

func (c certificate) state() templ.Component {
	switch left := time.Until(c.Ends); {
	case left <= 0:
		return ui.State(ui.Wrong, "Ended")
	case left < soon:
		return ui.State(ui.Care, "Ends soon")
	}
	return ui.State(ui.On, "Holds")
}

func (v *visit) certificates() ([]certificate, *problem) {
	all, no := ask[data[[]certificate]](v, get("/api/v1/vdcs/", v.vdc.ID, "/balancer-certificates"))
	return all.Data, no
}

func showCertificates(v *visit) templ.Component {
	all, no := v.certificates()
	if no != nil {
		return v.failed(no)
	}
	v.title = "Certificates"
	return certificatesPage(v, all)
}

// onCertificate finds the certificate that a page is about, for who may change it.
func (v *visit) onCertificate(title string, show func(certificate) templ.Component) templ.Component {
	if !v.may(changeBalancers) {
		return v.failed(v.lacks(changeBalancers))
	}
	all, no := v.certificates()
	if no != nil {
		return v.failed(no)
	}
	i := slices.IndexFunc(all, func(c certificate) bool { return c.ID == v.param("certificate") })
	if i < 0 {
		no := v.gone()
		no.link = v.toCertificates()
		return v.failed(no)
	}
	v.title = title + " " + all[i].Name
	return show(all[i])
}

// The fields of the form, as the route calls them.
const (
	keyField   = "privateKey"
	paperField = "certificate"
	chainField = "chain"
)

// onlyKeyInItsField takes a private key out of every other field, before anything else. So
// none ever comes back in a page. It says in which field one was.
func (v *visit) onlyKeyInItsField() *problem {
	wrong := map[string]string{}
	for name := range v.form {
		if name != keyField && strings.Contains(strings.ToUpper(v.typed(name)), "PRIVATE KEY") {
			v.form.Del(name)
			wrong[name] = "There was a private key in this field, so all of it was taken out. The key goes into its own field, and only the certificate here."
		}
	}
	if len(wrong) == 0 {
		return nil
	}
	return &problem{status: http.StatusUnprocessableEntity, sure: true, fields: wrong}
}

func (v *visit) broughtCertificate() map[string]string {
	return map[string]string{"name": strings.TrimSpace(v.typed("name")), "certificate": v.lines(paperField), "chain": v.lines(chainField), "privateKey": v.lines(keyField)}
}

func askCertificate(v *visit) templ.Component {
	if !v.may(changeBalancers) {
		return v.failed(v.lacks(changeBalancers))
	}
	v.title = "Add a certificate"
	return newCertificatePage(v)
}

func bringCertificate(v *visit) templ.Component {
	if no := v.onlyKeyInItsField(); no != nil {
		return v.again(no)
	}
	made, no := ask[data[certificate]](v, post("/api/v1/vdcs/", v.vdc.ID, "/balancer-certificates").with(v.broughtCertificate()).once())
	if no != nil {
		return v.again(no.lost(v.toCertificates()))
	}
	return v.done(v.toCertificates().To, "The certificate "+made.Data.Name+" is there.", "Choose it for a port with HTTPS.")
}

func askCertificateChange(v *visit) templ.Component {
	return v.onCertificate("Change", func(c certificate) templ.Component { return certificatePage(v, c) })
}

func changeCertificate(v *visit) templ.Component {
	misplaced := v.onlyKeyInItsField()
	return v.onCertificate("Change", func(c certificate) templ.Component {
		if misplaced != nil {
			return v.again(misplaced)
		}
		brings := v.broughtCertificate()
		renewed := strings.TrimSpace(brings["certificate"]+brings["chain"]+brings["privateKey"]) != ""
		if !renewed && brings["name"] == c.Name {
			return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This is how it is already.", sure: true})
		}
		if _, no := ask[none](v, put("/api/v1/vdcs/", v.vdc.ID, "/balancer-certificates/", c.ID).with(brings)); no != nil {
			return v.again(no.lost(v.toCertificates()))
		}
		more := ""
		if renewed && len(c.UsedBy) > 0 {
			more = listed(c.UsedBy) + map[bool]string{true: " gets", false: " get"}[len(c.UsedBy) == 1] + " the new one now. That takes about a minute."
		}
		return v.done(v.toCertificates().To, "The certificate "+brings["name"]+" is changed.", more)
	})
}

func askCertificateGone(v *visit) templ.Component {
	return v.onCertificate("Delete", func(c certificate) templ.Component { return certificateGonePage(v, c) })
}

func deleteCertificate(v *visit) templ.Component {
	return v.onCertificate("Delete", func(c certificate) templ.Component {
		if _, no := ask[none](v, del("/api/v1/vdcs/", v.vdc.ID, "/balancer-certificates/", c.ID)); no != nil {
			return v.again(no.lost(v.toCertificates()))
		}
		return v.done(v.toCertificates().To, "The certificate "+c.Name+" is deleted.", "")
	})
}
