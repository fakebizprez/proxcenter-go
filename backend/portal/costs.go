package portal

import (
	"cmp"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// What a virtual datacenter costs, as docs/tenant-costs.md describes it. The provider
// decides who sees it. The routes leave out what they do not know, and so a page says
// that it is not known, and why.

const (
	costsRoute  = "GET /api/v1/vdcs/{id}/costs"
	budgetRoute = "PUT /api/v1/vdcs/{id}/costs/budget"
	budgetRight = "costs.manage"
	monthForm   = "2006-01"
	monthName   = "January 2006"
	cardKind    = "card"
)

var toCosts = ui.Link{Word: "Costs", To: address("costs")}

func init() {
	add(area{path: "costs", title: "Costs", menu: account, order: 5, needs: "costs.view", when: func(v *visit) bool { return v.tenant.CostsShown },
		lost: "Look what it says under “Costs” before you try again.", overview: costsOnOverview, pages: []page{
			{show: showCosts, asks: []string{costsRoute}},
			{at: "{vdc}/file", show: costsFile, asks: []string{costsRoute + "/export"}},
			{at: "{vdc}/budget", show: askBudget, send: setBudget, asks: []string{costsRoute, budgetRoute}},
			{at: "{vdc}/budget/off", send: dropBudget, asks: []string{budgetRoute}},
		}, words: map[string]words{
			"COSTS_NOT_SHOWN":              {say: "The provider does not show these costs.", do: "Ask the provider if you need them.", link: ui.Link{Word: "Overview", To: home}, sure: true, kind: asPage},
			"month must be YYYY-MM":        {say: "This is no month.", link: toCosts, sure: true, kind: asPage},
			"This month has not begun yet": {link: toCosts, sure: true, kind: asPage},
			"amount must be a number from 0.01 up, or null for no budget": {field: "amount", say: noAmount, sure: true},
		}})
}

const noAmount = "Type an amount of 0.01 or more, with a point and without a sign for the currency, such as 150 or 1149.50."

// costs is what a virtual datacenter cost in a month. What is nil is not known.
type costs struct {
	Month      string
	Closed     bool
	Incomplete bool      // a part of what was counted is deleted
	Until      time.Time `json:"measuredUntil"`
	Currency   string
	Note       string // of the provider
	Total      *float64
	NoPrice    []string // the kinds that were used and are not in the total
	Lines      []costLine
	Days       []struct {
		Day   string
		Costs map[string]float64
	}
	Forecast *struct {
		Total, PerHour, HoursLeft float64
		Approximate               []string // what makes it rough
	}
	Months []costMonth
	Budget *budget
}

type costLine struct {
	Kind, Name, State string
	Storage           string `json:"storageId"`
	Policies          []string
	Unit              string
	Quantity          float64
	Price, Cost       *float64
	Items             []struct {
		Name     string
		VMID     int
		Quantity float64
		Cost     *float64
	}
}

type costMonth struct {
	Month              string
	Total              *float64
	Currency           string
	Closed, Incomplete bool
}

type budget struct {
	Amount      float64
	Currency    string
	UsedPercent *float64
	Problem     string
}

// costs reads a month, which is the running one without a name.
func (v *visit) costs(month string) (costs, *problem) {
	q := get("/api/v1/vdcs/", v.vdc.ID, "/costs")
	if month != "" {
		q = q.where("month", month)
	}
	answer, no := ask[data[costs]](v, q)
	return answer.Data, no
}

func showCosts(v *visit) templ.Component {
	month := v.query("month")
	if month == time.Now().UTC().Format(monthForm) {
		return v.goTo(toCosts.To)
	}
	c, no := v.costs(month)
	if no != nil {
		return v.failed(no)
	}
	v.title = "Costs in " + monthWord(c.Month)
	return costsPage(v, c, month == "")
}

// costsOnOverview is the part on the first page. What the provider does not show has
// none.
func costsOnOverview(v *visit) templ.Component {
	c, no := v.costs("")
	if no != nil && (no.status == http.StatusNotFound || no.status == http.StatusForbidden) {
		return nil
	}
	return costsPart(c, no)
}

var notInFile = regexp.MustCompile(`[^A-Za-z0-9]+`)

// costsFile hands on the file of the route.
func costsFile(v *visit) templ.Component {
	month := cmp.Or(v.query("month"), time.Now().UTC().Format(monthForm))
	file, no := ask[[]byte](v, get("/api/v1/vdcs/", v.vdc.ID, "/costs/export").where("month", month))
	if no != nil {
		return v.failed(no)
	}
	name := cmp.Or(strings.Trim(notInFile.ReplaceAllString(v.vdc.Name, "-"), "-"), "vdc")
	return v.saves("costs-"+name+"-"+month+".csv", "text/csv; charset=utf-8", file)
}

func askBudget(v *visit) templ.Component {
	if !v.may(budgetRight) {
		return v.failed(v.lacks(budgetRight))
	}
	c, no := v.costs("")
	if no != nil {
		return v.failed(no)
	}
	v.title = "Budget of " + v.vdc.Name
	return budgetPage(v, c)
}

func setBudget(v *visit) templ.Component {
	if strings.TrimSpace(v.typed("amount")) == "" { // the route takes nothing for "no budget"
		return v.again(wrongField("amount", noAmount))
	}
	b, no := v.budget(v.number("amount"))
	if no != nil {
		return v.again(no)
	}
	return v.done(toCosts.To, "The budget of "+v.vdc.Name+" is "+money(b.Amount, b.Currency)+" a month.", v.letters())
}

func dropBudget(v *visit) templ.Component {
	if _, no := v.budget(nil); no != nil {
		return v.again(no)
	}
	return v.done(toCosts.To, v.vdc.Name+" has no budget any more.", "No letter goes out.")
}

func (v *visit) budget(amount any) (budget, *problem) {
	answer, no := ask[data[budget]](v, put("/api/v1/vdcs/", v.vdc.ID, "/costs/budget").with(map[string]any{"amount": amount}))
	return answer.Data, no
}

// letters says what a budget does, and for whom.
func (v *visit) letters() string {
	say := "When 80 percent of a budget are used, and again at 100 percent, a letter goes to everybody in the tenant who may set the budget of every virtual datacenter."
	if v.guest || !v.rights.CanGlobally(budgetRight) {
		say += " You are not one of them."
	}
	return say
}

// monthWord is a month as people write it: "December 2026".
func monthWord(month string) string {
	at, err := time.Parse(monthForm, month)
	if err != nil {
		return month
	}
	return at.Format(monthName)
}

// signs are those that everybody knows. The others stand as they are called.
var signs = map[string]string{"EUR": "€", "USD": "$", "GBP": "£"}

// money writes a sum. A currency stays with its figure.
func money(n float64, currency string) string { return sum(n, 2, 2, currency) }

// price has as many decimals as it needs, because one for an hour can be very small.
func price(n float64, currency string) string { return sum(n, 2, -1, currency) }

func sum(n float64, least, most int, currency string) string {
	sign, ok := signs[currency]
	if !ok {
		sign = currency + "\u00a0"
	}
	text := strconv.FormatFloat(n, 'f', most, 64)
	if _, part, _ := strings.Cut(text, "."); len(part) < least {
		text = strconv.FormatFloat(n, 'f', least, 64)
	}
	return sign + grouped(text)
}

// grouped puts a comma between thousands.
func grouped(number string) string {
	whole, part, point := strings.Cut(number, ".")
	for at := len(whole) - 3; at > 0; at -= 3 {
		whole = whole[:at] + "," + whole[at:]
	}
	if point {
		whole += "." + part
	}
	return whole
}

// amount is how much of something there was: "3,342 core-hours".
func (l costLine) amount(n float64) string {
	what, unit, _ := strings.Cut(l.Unit, "-")
	switch what {
	case "VM":
		what = "machine"
	case "GiB":
	default:
		what = strings.ToLower(what)
	}
	if unit = strings.ToLower(unit); n == 1 {
		unit = strings.TrimSuffix(unit, "s")
	}
	return grouped(strconv.FormatFloat(n, 'f', -1, 64)) + "\u00a0" + what + "-" + unit
}

// kinds are what a virtual datacenter pays for. A meter brings its own name.
var kinds = map[string]string{"vcpu": "Processors", "ram": "Memory", "storage": "Storage", cardKind: "Graphics cards", "vm": "Machines"}

func (l costLine) title() string { return cmp.Or(kinds[l.Kind], l.Name, l.Kind) }

// which tells lines of one kind apart.
func (l costLine) which() string {
	switch {
	case l.Kind == cardKind && l.State == "running":
		return l.Name + ", while the machine runs"
	case l.Kind == cardKind:
		return l.Name + ", while the machine is off"
	case len(l.Policies) > 0:
		return strings.Join(l.Policies, ", ")
	}
	return l.Storage
}

// paid is a cost in a table. One of less than a cent is not nothing.
func paid(cost, price *float64, currency string) templ.Component {
	switch {
	case cost == nil:
		return ui.Unknown()
	case *cost == 0 && price != nil && *price > 0:
		return ui.Text(underACent(currency))
	}
	return ui.Text(money(*cost, currency))
}

func underACent(currency string) string { return "under " + money(.01, currency) }

// unpriced names what has no price, and so is not in the sums. It is empty when they
// have everything, and when nothing at all has a price.
func (c costs) unpriced() string {
	if c.Total == nil {
		return ""
	}
	var names []string
	for _, kind := range c.NoPrice {
		name, partly := kind, false
		for _, l := range c.Lines {
			if l.Kind == kind {
				name = small(l.title())
				partly = partly || l.Cost != nil
			}
		}
		if kind == "vm" {
			name = "the number of machines"
		}
		if partly {
			name = "a part of the " + name
		}
		names = append(names, name)
	}
	return some(names)
}

// small is a title inside of a sentence. Capitals of a short form stay.
func small(title string) string {
	first, size := utf8.DecodeRuneInString(title)
	if second, _ := utf8.DecodeRuneInString(title[size:]); unicode.IsUpper(second) {
		return title
	}
	return string(unicode.ToLower(first)) + title[size:]
}

// noTotal says why nobody knows what it cost.
func (c costs) noTotal(running bool) string {
	switch {
	case len(c.Lines) > 0:
		return "Nothing that was used has a price yet. Only the provider can set one."
	case running:
		return "Nothing was counted yet in this month."
	}
	return "Nothing was counted in this month."
}

// noForecast says why nobody knows what the month will cost.
func (c costs) noForecast() string {
	if c.Total == nil && len(c.Lines) > 0 {
		return "What has no price has no forecast."
	}
	return "Not everything is being counted right now, so nobody knows what the rest of the month will cost."
}

// expected is the forecast in words, and what makes it rough stands beside it.
func (c costs) expected() string {
	if len(c.Forecast.Approximate) > 0 {
		return "about " + money(c.Forecast.Total, c.Currency)
	}
	return money(c.Forecast.Total, c.Currency)
}

// priceless reports whether nobody knows a price for anything that is held now. Then
// what the days to come cost is not known either.
func (c costs) priceless() bool {
	return c.Forecast.PerHour == 0 && slices.Contains(c.Forecast.Approximate, "noPrice")
}

// rate says what the forecast is made of.
func (c costs) rate() string {
	rate := price(c.Forecast.PerHour, c.Currency)
	switch hours := int(math.Round(c.Forecast.HoursLeft)); {
	case c.priceless():
		return "No price is known for what you hold now, or it costs nothing."
	case c.Forecast.PerHour == 0:
		return "Nothing that you hold now costs anything."
	case hours <= 1:
		return "What you hold now costs " + rate + " an hour, and the month is nearly over."
	default:
		return "What you hold now costs " + rate + " an hour, and " + strconv.Itoa(hours) + " hours of the month are left."
	}
}

// rough says why the forecast is no exact figure, or nothing.
func (c costs) rough() string {
	if c.Forecast == nil || len(c.Forecast.Approximate) == 0 {
		return ""
	}
	var all []string
	for _, why := range c.Forecast.Approximate {
		switch why {
		case "cards":
			all = append(all, "a machine with a graphics card pays another price while it is off")
		case "noPrice":
			all = append(all, "not everything has a price")
		}
	}
	if len(all) == 0 { // a reason that came to the route after this page
		return "It is a rough figure."
	}
	return "It is a rough figure, because " + strings.Join(all, ", and ") + "."
}

// lineRows are the lines of a month, and rounded whether they miss their sum.
func (c costs) lineRows() (rows []ui.Row, rounded bool) {
	all := 0.
	for _, l := range c.Lines {
		one := templ.Component(ui.Unknown())
		if l.Price != nil {
			one = ui.Text(price(*l.Price, c.Currency))
		}
		if l.Cost != nil {
			all += *l.Cost
		}
		rows = append(rows, ui.Row{Cells: []templ.Component{ui.Name("", l.title(), l.which()), ui.Text(l.amount(l.Quantity)), one, paid(l.Cost, l.Price, c.Currency)}})
	}
	return rows, c.Total != nil && math.Abs(all-*c.Total) > .005
}

// itemRows are the single things of which the cost is known.
func (c costs) itemRows() (rows []ui.Row) {
	for _, l := range c.Lines {
		for _, i := range l.Items {
			name, under := i.Name, ""
			if number := "Machine " + strconv.Itoa(i.VMID); i.VMID > 0 && name != "" {
				under = number
			} else if i.VMID > 0 {
				name = number
			}
			rows = append(rows, ui.Row{Cells: []templ.Component{ui.Name("", name, under), ui.Text(strings.TrimSpace(l.title() + " " + l.which())), ui.Text(l.amount(i.Quantity)), paid(i.Cost, l.Price, c.Currency)}})
		}
	}
	return rows
}

// monthState says whether a month that is over stays as it is.
func monthState(closed, incomplete bool) templ.Component {
	switch {
	case closed:
		return ui.State(ui.On, "Final")
	case incomplete:
		return ui.State(ui.Care, "A part is missing")
	}
	return ui.State(ui.Off, "Can still change")
}

// whyOpen explains that.
func (c costs) whyOpen() string {
	switch {
	case c.Closed:
		return "It does not change any more, whatever things cost now."
	case c.Incomplete:
		return "It is never closed, so it can change with the prices."
	case c.Total == nil:
		return "It stays open until something of it has a price."
	}
	return "The provider can correct prices in the first days after a month. Then it stays as it is."
}

func (c costs) monthRows() (rows []ui.Row) {
	for _, m := range c.Months {
		to, cost := toCosts.To+"?month="+m.Month, templ.Component(ui.Unknown())
		if m.Month == c.Month {
			to = "" // it is this page
		}
		if m.Total != nil {
			cost = ui.Text(money(*m.Total, m.Currency))
		}
		rows = append(rows, ui.Row{Cells: []templ.Component{ui.Name(to, monthWord(m.Month), ""), monthState(m.Closed, m.Incomplete), cost}})
	}
	return rows
}

// diagram has the cost of each day of the month, and what is expected of those to
// come. top names the highest in words, gaps whether a day before has no bar, and
// late whether there are days to come.
func (c costs) diagram() (g ui.Graph, top string, gaps, late bool) {
	first, err := time.Parse(monthForm, c.Month)
	if err != nil {
		return g, "", false, false
	}
	of := map[string]float64{}
	for _, d := range c.Days {
		if len(d.Costs) == 0 {
			continue // nothing of it had a price
		}
		for _, n := range d.Costs {
			of[d.Day] += n
		}
	}
	last := c.Until.UTC().Format(time.DateOnly) // the day that is being counted
	most, many := 0., false
	g.Label = "Costs for each day of " + first.Format(monthName)
	for at := first; at.Month() == first.Month(); at = at.AddDate(0, 0, 1) {
		day := at.Format(time.DateOnly)
		n, known := of[day]
		n = math.Round(n*100) / 100 // the kinds are added in any order, which changes the last digits
		name := at.Format("2 January")
		switch {
		case known:
			if n > most {
				most, many, top = n, false, "The highest bar is "+name+" with "+money(n, c.Currency)+"."
			} else if n == most {
				many = true
			}
			if c.Forecast != nil && day == last {
				name += ", so far"
			}
			g.Days = append(g.Days, ui.Day{Value: n, Says: name + ": " + money(n, c.Currency)})
		case c.Forecast != nil && day > last && !c.priceless():
			late, n = true, 24*c.Forecast.PerHour
			says := money(n, c.Currency)
			if n > 0 && n < .005 {
				says = underACent(c.Currency)
			}
			g.Days = append(g.Days, ui.Day{Value: n, Expected: true, Says: name + ": " + says + " expected"})
		default:
			gaps = gaps || day <= last || c.Until.IsZero()
			g.Days = append(g.Days, ui.Day{Unknown: true})
		}
	}
	if top != "" && many {
		top = "The highest bars are " + money(most, c.Currency) + "."
	}
	return g, top, gaps && len(of) > 0, late
}

// limit is how much of the budget is used.
func (c costs) limit() ui.Limits {
	l := ui.Limit{Name: "Budget for each month", Of: money(c.Budget.Amount, c.Budget.Currency)}
	if c.Total != nil {
		l.Used, l.Share = money(*c.Total, c.Currency), *c.Total/c.Budget.Amount
	}
	return ui.Limits{l}
}

// rests reports whether the budget is in another currency than the prices are.
func (c costs) rests() bool { return c.Budget.Currency != c.Currency }

// warning says what there is to know about a budget at once, or nothing.
func (c costs) warning() (out ui.Note) {
	const nothingStops = "A budget stops nothing. Your machines go on as before."
	switch b := c.Budget; {
	case b == nil || c.rests():
	case c.Total != nil && *c.Total >= b.Amount:
		return ui.Note{Kind: ui.Care, Title: "The budget is used up.", Text: nothingStops}
	case c.Forecast != nil && c.Forecast.Total > b.Amount:
		return ui.Note{Kind: ui.Care, Title: "The month will probably cost more than the budget.", Text: fmt.Sprintf("Expected are %s, and the budget is %s.", c.expected(), money(b.Amount, b.Currency))}
	}
	return out
}

// problem is why a budget sends no letter, in the words of the route, or nothing.
func (b *budget) problem() (out ui.Note) {
	if b == nil || b.Problem == "" {
		return out
	}
	title, more, _ := strings.Cut(b.Problem, ". ")
	return ui.Note{Kind: ui.Care, Title: strings.TrimSuffix(title, ".") + ".", Text: more}
}
