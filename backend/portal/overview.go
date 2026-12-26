package portal

import (
	"math"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	tenancy "github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func init() {
	add(area{title: "Overview", menu: first, in: everywhere, pages: []page{{show: overview}}})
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
	return overviewPage(v, v.parts(func(a *area) func(*visit) templ.Component { return a.overview }))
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
