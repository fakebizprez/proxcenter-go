package portal

import (
	"cmp"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// lets is a choice of who may connect, as the routes take it.
type lets struct {
	Addresses []string `json:"addresses"`
	Networks  []string `json:"networks"`
	Shared    bool     `json:"shared"`
}

// everyMachine is what "shared" means. It does not keep tenants apart, and nobody may
// choose it without having read that.
const everyMachine = "every machine behind a shared address of the provider, also those of other tenants"

// lets reads the choice from the form.
func (v *visit) lets() lets {
	out := lets{Addresses: []string{}, Networks: []string{}}
	for _, one := range v.chosen("allowed") {
		switch kind, id, _ := strings.Cut(one, ":"); kind {
		case "address":
			out.Addresses = append(out.Addresses, id)
		case "network":
			out.Networks = append(out.Networks, id)
		case "shared":
			out.Shared = true
		}
	}
	return out
}

// values are those of the form for who may connect now.
func (a admitted) values() (out []string) {
	for _, one := range a.Addresses {
		out = append(out, "address:"+one.ID)
	}
	for _, one := range a.Networks {
		out = append(out, "network:"+one.ID)
	}
	if a.Shared {
		out = append(out, "shared")
	}
	slices.Sort(out)
	return out
}

// words name them.
func (a admitted) words() string {
	var out []string
	for _, one := range a.Networks {
		out = append(out, one.Name)
	}
	for _, one := range a.Addresses {
		out = append(out, one.Address)
	}
	if a.Shared {
		out = append(out, everyMachine)
	}
	if out == nil {
		return "nobody"
	}
	return listed(out)
}

// publicAddress is one that the virtual datacenter has.
type publicAddress struct {
	ID, Address, Note string
	Guest             *string
	Rests             *time.Time `json:"restsUntil"` // it was given back
}

func (a publicAddress) about() string {
	out := "Your public address"
	if a.Guest != nil {
		out += " on " + *a.Guest
	}
	if a.Note != "" {
		out += ": " + a.Note
	}
	return sentence(out)
}

// door is the question who may connect, and why not every choice is there.
type door struct {
	networks bool // the platform lets in networks
	pick     ui.Pick
	unread   *problem
}

func (d door) isShut() bool { return len(d.pick.Choices) == 0 }

// mayConnect makes that question, with who may now. What the provider has not opened on
// the platform is no choice.
func (v *visit) mayConnect(o *platformOffer, now admitted) door {
	d := door{networks: o.Allow.Networks, pick: ui.Pick{Name: "allowed", Label: "Who may connect", Many: true, Hint: "Nobody else gets through. You can change this at any time."}}
	chosen := now.values()
	add := func(c ui.Choice) {
		c.Chosen = slices.Contains(chosen, c.Value)
		d.pick.Choices = append(d.pick.Choices, c)
	}
	if o.Allow.Networks {
		for _, n := range v.vdc.Networks {
			if n.Subnet != nil { // a filter could not name one without a range
				add(ui.Choice{Value: "network:" + n.ID, Word: n.Name, Under: "Every machine with an address of this network.", Right: n.Subnet.CIDR})
			}
		}
	}
	var mine []publicAddress
	if o.Allow.Addresses {
		var answer data[struct{ Addresses []publicAddress }]
		answer, d.unread = ask[data[struct{ Addresses []publicAddress }]](v, get("/api/v1/vdcs/", v.vdc.ID, "/public-ips"))
		mine = slices.DeleteFunc(answer.Data.Addresses, func(a publicAddress) bool { return a.Rests != nil })
	}
	for _, a := range now.Addresses { // whatever else is known, the form takes nobody off by itself
		if !slices.ContainsFunc(mine, func(m publicAddress) bool { return m.ID == a.ID }) {
			mine = append(mine, publicAddress{ID: a.ID, Address: a.Address})
		}
	}
	for _, a := range mine {
		add(ui.Choice{Value: "address:" + a.ID, Word: a.Address, Under: a.about()})
	}
	if o.Allow.Shared {
		add(ui.Choice{Value: "shared", Word: "Machines behind a shared address", Under: "That is " + everyMachine + ". Then only the password and the certificate protect the database."})
	}
	return d
}

// aMonth has as many hours as in the prices of docs/tenant-costs.md.
const aMonth = 730

// inAMonth is what something costs in a month, by its price for an hour. It is empty when
// that is not known.
func inAMonth(perHour *float64, currency string) string {
	if perHour == nil {
		return ""
	}
	if n := *perHour * aMonth; n == 0 || n >= .005 {
		return money(n, currency) + " a month"
	}
	return underACent(currency) + " a month"
}

// aGiB is the price of the storage. It can be less than a cent.
func (o platformOffer) aGiB() string {
	if o.StoragePrice == nil {
		return ""
	}
	return price(math.Round(*o.StoragePrice*aMonth*1e6)/1e6, o.Currency) + " a month for each GiB."
}

// left says how much of the limits nothing uses yet.
func (o platformOffer) left() string {
	free := func(of, used int) int { return max(0, of-used) }
	return areLeft([]string{cores(float64(free(o.Limits.VCPUs, o.Used.VCPUs))), sizeWord(float64(free(o.Limits.MemoryMB, o.Used.MemoryMB))) + " of memory",
		strconv.Itoa(free(o.Limits.StorageGB, o.Used.StorageGB)) + " GiB of storage", count(free(o.Limits.Databases, o.Used.Databases), "database")})
}

// limits are those of the platform, as rulers.
func (o platformOffer) limits() ui.Limits {
	share := func(used, of int) float64 { return float64(used) / float64(of) }
	return ui.Limits{
		{Name: "Databases", Used: strconv.Itoa(o.Used.Databases), Of: strconv.Itoa(o.Limits.Databases), Share: share(o.Used.Databases, o.Limits.Databases)},
		{Name: "Processors", Used: strconv.Itoa(o.Used.VCPUs), Of: cores(float64(o.Limits.VCPUs)), Share: share(o.Used.VCPUs, o.Limits.VCPUs)},
		{Name: "Memory", Used: sizeWord(float64(o.Used.MemoryMB)), Of: sizeWord(float64(o.Limits.MemoryMB)), Share: share(o.Used.MemoryMB, o.Limits.MemoryMB)},
		{Name: "Storage", Used: strconv.Itoa(o.Used.StorageGB), Of: strconv.Itoa(o.Limits.StorageGB) + " GiB", Share: share(o.Used.StorageGB, o.Limits.StorageGB)},
	}
}

// sizesToPick are the sizes of a platform. now is the one that is chosen, and times how
// often a database takes it at least.
func (o platformOffer) sizesToPick(now string, times int) ui.Pick {
	p := ui.Pick{Name: "size", Label: "Processors and memory", Required: true}
	if len(o.Sizes) > 0 && !slices.ContainsFunc(o.Sizes, func(s databaseSize) bool { return s.Name == now }) {
		now = o.Sizes[0].Name
	}
	for _, s := range o.Sizes {
		c := ui.Choice{Value: s.Name, Word: s.Name, Under: s.words() + ".", Right: inAMonth(s.Price, o.Currency), Chosen: s.Name == now}
		if o.Used.VCPUs+times*s.VCPUs > o.Limits.VCPUs || o.Used.MemoryMB+times*s.MemoryMB > o.Limits.MemoryMB {
			c.Under += " More than you have left."
		}
		p.Choices = append(p.Choices, c)
	}
	return p
}

// instancesToPick are the numbers of instances that a platform offers, and the one that
// is there now.
func (o platformOffer) instancesToPick(now int) ui.Pick {
	p := ui.Pick{Name: "instances", Label: "Instances", Required: true}
	all := o.Instances
	if now == 0 && len(all) > 0 {
		now = all[0]
	} else if now > 0 && !slices.Contains(all, now) {
		all = slices.Sorted(slices.Values(append(slices.Clone(all), now)))
	}
	for _, n := range all {
		c := ui.Choice{Value: strconv.Itoa(n), Word: count(n, "instance"), Under: "When its server fails, the database stands still until that is back.", Chosen: n == now}
		if n > 1 {
			c.Under = "Each on a server of its own. When one fails, another one takes over, mostly within two minutes. "
			if times := map[int]string{2: "twice", 3: "three times"}[n]; times != "" {
				c.Under += "It takes and costs " + times + " as much."
			} else {
				c.Under += "It takes and costs as much as " + strconv.Itoa(n) + "."
			}
		}
		p.Choices = append(p.Choices, c)
	}
	return p
}

// newest is the versions of a platform, the newest first.
func (o platformOffer) newest() (out []ui.Option) {
	all := slices.Clone(o.Versions)
	slices.SortFunc(all, func(a, b string) int {
		m, _ := strconv.Atoi(a)
		n, _ := strconv.Atoi(b)
		return cmp.Compare(n, m)
	})
	for _, version := range all {
		out = append(out, ui.Option{Value: version, Word: "PostgreSQL " + version})
	}
	return out
}

// notNow is for a platform that lacks something in its cluster.
func notNow(link ui.Link) *problem {
	return &problem{status: http.StatusConflict, kind: asPage, say: "Databases cannot be made here at the moment.", do: "Ask the provider.", sure: true, link: link}
}

// platform is the one for a new database: the one that was chosen, or the first on which
// one can be made.
func (v *visit) platform(all allDatabases) (*platformOffer, *problem) {
	open := all.open()
	switch {
	case len(all.Offers) == 0:
		return nil, lacksDatabases()
	case len(open) == 0:
		return nil, notNow(toDatabases)
	}
	chosen := cmp.Or(v.typed("platform"), v.query("on"))
	return &open[max(0, slices.IndexFunc(open, func(o platformOffer) bool { return o.Platform == chosen }))], nil
}

func askNewDatabase(v *visit) templ.Component {
	if !v.may(changeDatabases) {
		return v.failed(v.lacks(changeDatabases))
	}
	all, no := v.databases()
	if no != nil {
		return v.failed(no)
	}
	o, no := v.platform(all)
	if no != nil {
		return v.failed(no)
	}
	v.title = "New database"
	return newDatabasePage(v, all, *o, v.mayConnect(o, admitted{}))
}

// ordered is what the form for a new database says, for the route.
func (v *visit) ordered(platform string) (map[string]any, *problem) {
	storage, no := v.wholeNumber("storageGb")
	if no != nil {
		return nil, no
	}
	instances, no := v.wholeNumber("instances")
	if no != nil {
		return nil, no
	}
	return map[string]any{"platform": platform, "name": strings.TrimSpace(v.typed("name")), "size": v.typed("size"), "storageGb": storage, "instances": instances, "allowed": v.lets()}, nil
}

// order sends it, and leads to the page of the new one, which follows the work.
func (v *visit) order(body map[string]any) templ.Component {
	made, no := ask[data[database]](v, post("/api/v1/vdcs/", v.vdc.ID, "/databases").with(body).once())
	if no != nil {
		if text, there := no.fields["from"]; there { // the form calls it another way
			delete(no.fields, "from")
			no.fields["at"] = text
		}
		return v.again(no.ofDatabase(v, toDatabases))
	}
	return v.goTo(made.Data.at(v))
}

func makeDatabase(v *visit) templ.Component {
	body, no := v.ordered(v.typed("platform"))
	if no != nil {
		return v.again(no)
	}
	body["version"] = v.typed("version")
	return v.order(body)
}

// window is how far one can go back with a database.
type window struct {
	From, To *time.Time
	Backups  []copyOf
}

// copyOf is one backup in the list of a database.
type copyOf struct {
	At    *time.Time
	State string // running, done or failed
}

func (v *visit) window(d database) (window, *problem) {
	answer, no := ask[data[window]](v, get(d.route(v, "/backups")...))
	return answer.Data, no.back(v, d.link(v))
}

// another is a name for a database beside those that are there: the old one, once that is
// free again.
func (a allDatabases) another(name string) string {
	taken := func(name string) bool {
		return slices.ContainsFunc(a.Databases, func(d database) bool { return !d.isKept() && d.Name == name })
	}
	const longest = 40
	stem := strings.TrimRight(ending.ReplaceAllString(name, ""), "-")
	for n := 2; taken(name); n++ {
		end := "-" + strconv.Itoa(n)
		name = strings.TrimRight(stem[:min(len(stem), longest-len(end))], "-") + end
	}
	return name
}

var ending = regexp.MustCompile(`-\d+$`)

// restorable returns the database whose backup a new one begins with, when that is
// possible.
func (v *visit) restorable() (database, allDatabases, window, *problem) {
	d, all, no := v.databaseToChange()
	if no != nil {
		return d, all, window{}, no
	}
	switch {
	case d.isPurged():
		no = &problem{status: http.StatusConflict, kind: asPage, sure: true, say: "The backups of " + d.Name + " are being deleted.", do: "Nobody can go back to them any more.", link: d.link(v)}
	case d.offer == nil:
		no = lacksDatabases()
	case !d.offer.Ready:
		no = notNow(d.link(v))
	}
	if no != nil {
		return d, all, window{}, no
	}
	w, no := v.window(d)
	if no == nil && w.From == nil {
		known := v.area.words["NOT_PROTECTED"]
		no = &problem{status: http.StatusConflict, kind: known.kind, say: known.say, do: known.do, sure: true, link: d.link(v)}
	}
	return d, all, w, no
}

func askRestoredDatabase(v *visit) templ.Component {
	d, all, w, no := v.restorable()
	if no != nil {
		return v.failed(no)
	}
	v.title = "Go back to a moment of " + d.Name
	return restoredDatabasePage(v, d, all, w, v.mayConnect(d.offer, d.Allowed))
}

// momentForms are how a browser sends a day with a time, and how people type one.
var momentForms = []string{"2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02 15:04", "2006-01-02 15:04:05"}

// moment reads one in UTC.
func (v *visit) moment(name string) (time.Time, *problem) {
	for _, form := range momentForms {
		if at, err := time.Parse(form, strings.TrimSpace(v.typed(name))); err == nil {
			return at, nil
		}
	}
	return time.Time{}, wrongField(name, "Type the day and the time in UTC, such as 2026-12-24 18:30.")
}

func restoreDatabase(v *visit) templ.Component {
	d, _, no := v.databaseToChange()
	if no != nil {
		return v.failed(no)
	}
	body, no := v.ordered(d.Platform)
	if no != nil {
		return v.again(no)
	}
	from := map[string]any{"database": d.ID}
	if v.typed("when") == "moment" {
		at, no := v.moment("at")
		if no != nil {
			return v.again(no)
		}
		from["at"] = at.Format(time.RFC3339)
	}
	body["from"] = from
	return v.order(body)
}
