package portal

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/a-h/templ"
)

// The reverse name of a public address, which mail servers look at. It is about DNS, and
// stands with the address, because that is where people look for it. The provider can open
// it without opening DNS for the virtual datacenter. See docs/tenant-dns.md.

const reverseRoute = "/api/v1/vdcs/{id}/dns/reverse/{address}"

func init() {
	const one = "GET " + ipRoute
	add(area{path: "reverse-names", title: "Reverse name", needs: "dns.view", pages: []page{
		{at: "{vdc}/{ip}", show: askReverse, send: changeReverse, asks: []string{one, "GET " + reverseRoute, "PUT " + reverseRoute}},
		{at: "{vdc}/{ip}/delete", show: askReverseGone, send: deleteReverse, asks: []string{one, "GET " + reverseRoute, "DELETE " + reverseRoute}},
	}, words: map[string]words{
		"DNS_NO_REVERSE":   {say: "The provider has not opened names for this address.", do: "Ask the provider for it.", sure: true, kind: asPage},
		"DNS_NOT_POINTING": {sure: true, field: "name"},
		"DNS_NOT_WRITABLE": {say: "This name was not set here.", do: "The provider looks after it.", sure: true, kind: asPage},
		"DNS_REFUSED":      {sure: true},
		"DNS_BUSY":         {say: "Work on this name still goes on.", do: "Look again in two minutes.", sure: true},
		"DNS_PAUSED":       dnsWords["DNS_PAUSED"],
		"DNS_NO_ANSWER":    dnsWords["DNS_NO_ANSWER"],
		"DNS_NOT_SURE":     dnsWords["DNS_NOT_SURE"],
		"LOOK_FIRST":       {say: "Somebody changed this name meanwhile.", do: "Look at the one of now, and send the form once more.", sure: true, kind: asChanged},
	}})
}

// reverse is the name of an address.
type reverse struct {
	Names  []string
	State  string // empty when it was not set here
	Paused bool
	Seen   string
}

func (r reverse) names() string { return strings.Join(r.Names, ", ") }

func (a publicIP) nameRoute(v *visit) []string {
	return []string{"/api/v1/vdcs/", v.vdc.ID, "/dns/reverse/", a.Address}
}

func (a publicIP) nameAt(v *visit, below ...string) string {
	return address(append([]string{"reverse-names", v.vdc.ID, a.ID}, below...)...)
}

// besideTime is how long the page of an address waits for its name.
const besideTime = 2 * time.Second

// reverseOf is the part about its name on the page of an address. There is none where the
// provider has not opened names. The page is about the machine first, so it does not wait for
// a DNS server that is silent, and does not ask it again while the page keeps itself fresh.
func (v *visit) reverseOf(a publicIP) templ.Component {
	if a.isResting() || !v.may("dns.view") || v.live() {
		return nil
	}
	r, no := ask[reverse](v, get(a.nameRoute(v)...).within(besideTime))
	if no != nil && no.code == "DNS_NO_REVERSE" {
		return nil
	}
	return reversePart(v, a, r, no != nil)
}

// addressToName returns the address that a page names, for who may, with its name of now.
func (v *visit) addressToName() (a publicIP, r reverse, no *problem) {
	if a, no = v.publicIP(); no != nil {
		return a, r, no
	}
	if !v.may(changeDNS) {
		return a, r, v.lacks(changeDNS)
	}
	r, no = ask[reverse](v, get(a.nameRoute(v)...))
	return a, r, no.back(v, a.link(v))
}

func askReverse(v *visit) templ.Component {
	a, r, no := v.addressToName()
	if no != nil {
		return v.failed(no)
	}
	v.title = "Name " + a.Address
	return reversePage(v, a, r)
}

var nameSentences = []reading{{like: regexp.MustCompile(`^(".*" is not the whole name of a server.*)$`), fields: []string{"name"}, say: "$1."}}

func changeReverse(v *visit) templ.Component {
	a, no := v.publicIP()
	if no != nil {
		return v.failed(no)
	}
	name := strings.TrimSpace(v.typed("name"))
	if name == "" {
		return v.again(wrongField("name", "Write a name such as mail.example.org."))
	}
	if _, no := ask[reverse](v, put(a.nameRoute(v)...).with(map[string]string{"name": name, "seen": v.typed("seen")})); no != nil {
		return v.again(no.read(nameSentences).back(v, a.link(v)))
	}
	return v.done(a.at(v), a.Address+" is called "+name+" now.", "Others can have the old answer for a while.")
}

func askReverseGone(v *visit) templ.Component {
	a, r, no := v.addressToName()
	if no == nil && r.State == "" {
		no = &problem{status: http.StatusNotFound, kind: asPage, say: "Nobody has named this address here.", link: a.link(v)}
	}
	if no != nil {
		return v.failed(no)
	}
	v.title = "Delete the name of " + a.Address
	return reverseGonePage(v, a, r)
}

func deleteReverse(v *visit) templ.Component {
	a, no := v.publicIP()
	if no != nil {
		return v.failed(no)
	}
	if _, no := ask[none](v, del(a.nameRoute(v)...).where("seen", v.typed("seen"))); no != nil {
		return v.again(no.back(v, a.link(v)))
	}
	return v.done(a.at(v), a.Address+" has no name any more.", "Others can have the old answer for a while.")
}
