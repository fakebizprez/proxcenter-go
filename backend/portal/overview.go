package portal

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	tenancy "github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func init() {
	add(area{title: "Overview", menu: first, in: everywhere, pages: []page{{show: overview, usage: true, asks: []string{
		"GET /api/v1/vms", "GET /api/v1/tasks/running", "GET /api/v1/backups/coverage",
	}}}})
	add(area{path: "vdc", title: "Virtual datacenter", in: everywhere, pages: []page{{
		show: func(v *visit) templ.Component { return v.goTo(home) }, send: chooseVDC,
	}}})
}

// overview is the first page. A tenant without virtual datacenters gets a line that
// the app is for the rest.
func overview(v *visit) templ.Component {
	switch {
	case v.tenant.isProvider():
		return providerPage(v)
	case v.tenant.ownsClusters():
		return ownClustersPage(v)
	case v.noVDCs != nil:
		return v.failed(v.noVDCs)
	case v.vdc.ID == "":
		return noVDCPage(v)
	}
	v.title = v.vdc.Name
	var (
		n    news
		more templ.Component
	)
	parts := []func(){
		func() { n.machines, n.partial, n.noMachines = v.list() },
		func() { n.work, n.partWork, n.noWork = v.running() },
	}
	if !v.live() {
		parts = append(parts,
			func() {
				found, no := v.uncovered()
				n.bare, n.noBare = found.names(), no
			},
			func() { more = v.parts(func(a *area) func(*visit) templ.Component { return a.overview }) })
	}
	atOnce(parts...)
	if n.noWork == nil && n.partWork && len(n.work) == 0 {
		n.noWork = v.silent("What runs could not be read.")
	}
	return overviewPage(v, n, more)
}

// news is what the first page says of the open virtual datacenter.
type news struct {
	machines   []machine
	partial    bool
	noMachines *problem
	work       []running
	partWork   bool // more may run than this
	noWork     *problem
	bare       []string // machines that no backup job covers
	noBare     *problem
}

// summary is the line below the name of a virtual datacenter.
func (n news) summary() []templ.Component {
	if n.noMachines != nil || n.partial {
		return nil
	}
	running := 0
	for _, m := range n.machines {
		if m.Status == "running" {
			running++
		}
	}
	return []templ.Component{ui.Text(count(len(n.machines), "machine") + map[bool]string{true: ", none running", false: ", " + strconv.Itoa(running) + " running"}[running == 0])}
}

// mostNews is how many entries of each kind the first page has.
const mostNews = 8

// workRows are what is being done now, each with the machine that it is about.
func (n news) rows() (rows []ui.Row) {
	for _, r := range n.work[:min(len(n.work), mostNews)] {
		name := ui.Name("", "Something else", "")
		if i := slices.IndexFunc(n.machines, func(m machine) bool { return m.Connection == r.Connection && m.ID == r.Entity }); i >= 0 {
			name = ui.Name(n.machines[i].page(), n.machines[i].Name, "")
		}
		rows = append(rows, ui.Row{Cells: []templ.Component{name, ui.Text(deed(r.Type)), ui.State(ui.Busy, "Runs"), ui.Time(r.Start)}})
	}
	return rows
}

// some is listed for names that can be many.
func some(names []string) string {
	const most = 6
	if len(names) > most {
		names = append(slices.Clone(names[:most]), strconv.Itoa(len(names)-most)+" more")
	}
	return listed(names)
}

// old reports whether the usage was counted a while ago, because its cluster did
// not answer since. The route counts it again every 15 seconds.
func (d vdc) old() bool {
	return d.Usage != nil && !d.Usage.LastSyncedAt.IsZero() && time.Since(d.Usage.LastSyncedAt) > 2*time.Minute
}

// chooseVDC opens another virtual datacenter. The routes know the cookie, and one
// that is not theirs opens nothing.
func chooseVDC(v *visit) templ.Component {
	for _, d := range v.vdcs {
		if d.ID == v.typed("vdc") {
			v.setCookie(tenancy.ContextCookie, d.cookie(), "/", 0)
		}
	}
	return v.goTo(v.typed("to"))
}

// limits are what the machines of a virtual datacenter take of what it may have.
func (d vdc) limits() ui.Limits {
	const gib, tib = 1024, 1024 * 1024
	size := func(mb float64, most *float64) (used, of string) {
		unit, word := float64(gib), " GiB"
		if most != nil && *most >= tib || most == nil && mb >= tib {
			unit, word = tib, " TiB"
		}
		switch {
		case most == nil:
			return figure(mb/unit) + word, ""
		case mb > 0 && mb < unit: // not "0 of 4 TiB"
			return sizeWord(mb), figure(*most/unit) + word
		}
		return figure(mb / unit), figure(*most/unit) + word
	}
	count := func(word string) func(float64, *float64) (string, string) {
		return func(n float64, most *float64) (used, of string) {
			if most == nil {
				return figure(n), ""
			}
			return figure(n), strings.TrimSpace(figure(*most) + " " + word)
		}
	}
	var out ui.Limits
	add := func(name string, used func() float64, most *float64, words func(float64, *float64) (string, string)) {
		l := ui.Limit{Name: name}
		if d.Usage == nil {
			if most != nil {
				_, l.Of = words(0, most)
			}
			out = append(out, l)
			return
		}
		n := used()
		l.Used, l.Of = words(n, most)
		if most != nil {
			l.Share = n / *most
		}
		out = append(out, l)
	}
	add("Processors", func() float64 { return d.Usage.UsedVCPUs }, d.Quota.MaxVCPUs, count("cores"))
	add("Memory", func() float64 { return d.Usage.UsedRAMMB }, d.Quota.MaxRAMMB, size)
	add("Storage", func() float64 { return d.Usage.UsedStorageMB }, d.Quota.MaxStorageMB, size)
	add("Machines", func() float64 { return d.Usage.UsedVMs }, d.Quota.MaxVMs, count(""))
	return out
}

// figure writes a number with one decimal at most.
func figure(n float64) string { return strconv.FormatFloat(math.Round(n*10)/10, 'f', -1, 64) }
