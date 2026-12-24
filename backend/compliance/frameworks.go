package compliance

import (
	_ "embed"
	"encoding/json"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// framework is a security standard, with the checks that say something about
// each of its controls.
type framework struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	Source     string    `json:"sourceUrl"`
	Baseline   string    `json:"baselineLabel"`
	Provenance string    `json:"provenanceNote"`
	Controls   []control `json:"controls"`

	Checks        []crossing `json:"checks"`        // of a Proxmox connection
	ClusterChecks []crossing `json:"clusterChecks"` // of a Kubernetes cluster
}

type control struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Family string `json:"family"`
}

type crossing struct {
	Check    string   `json:"check"`
	Controls []string `json:"controls"`
}

//go:embed frameworks.json
var frameworksFile []byte

// clusterFrameworks are all frameworks. The last one is for Kubernetes alone.
var clusterFrameworks = func() (all []framework) {
	if err := json.Unmarshal(frameworksFile, &all); err != nil {
		panic(err)
	}
	return all
}()

var frameworks = clusterFrameworks[:len(clusterFrameworks)-1]

func findFramework(among []framework, id string) (framework, bool) {
	i := slices.IndexFunc(among, func(f framework) bool { return f.ID == id })
	if i < 0 {
		return framework{}, false
	}
	return among[i], true
}

// assessment is how a set of checks stands against a framework.
type assessment struct {
	Framework   string     `json:"frameworkId"`
	Score       *int       `json:"score"`
	Satisfied   int        `json:"satisfied"`
	Partial     int        `json:"partial"`
	Failed      int        `json:"failed"`
	NotAssessed int        `json:"notAssessed"`
	Assessed    int        `json:"assessedControls"`
	Total       int        `json:"totalControls"`
	Coverage    float64    `json:"coverage"`
	Families    []family   `json:"families"`
	Controls    []assessed `json:"controls"`
}

type family struct {
	Name        string `json:"family"`
	Satisfied   int    `json:"satisfied"`
	Partial     int    `json:"partial"`
	Failed      int    `json:"failed"`
	NotAssessed int    `json:"notAssessed"`
}

type assessed struct {
	control
	Status string        `json:"status"`
	Checks []contributor `json:"checks"`
}

type contributor struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Details string `json:"details,omitempty"`
}

// assess judges every control by the checks that bear on it. An accepted risk
// is a known exception and not compliance, so it counts as what was found.
func assess(checks []check, f framework, crossings []crossing) assessment {
	bearing := map[string][]check{}
	for _, x := range crossings {
		if i := slices.IndexFunc(checks, func(c check) bool { return c.ID == x.Check }); i >= 0 {
			for _, id := range x.Controls {
				bearing[id] = append(bearing[id], checks[i])
			}
		}
	}
	a := assessment{Framework: f.ID, Total: len(f.Controls), Families: []family{}, Controls: []assessed{}}
	for _, k := range f.Controls {
		judged := assessed{control: k, Checks: []contributor{}}
		passed, failed, applicable := 0, 0, 0
		for _, c := range bearing[k.ID] {
			judged.Checks = append(judged.Checks, contributor{c.ID, c.Name, c.Status, c.explained()})
			found := c.Status
			if found == accepted {
				found = c.Raw
			}
			switch found {
			case skip:
				continue
			case pass:
				passed++
			case fail:
				failed++
			}
			applicable++
		}
		i := slices.IndexFunc(a.Families, func(g family) bool { return g.Name == k.Family })
		if i < 0 {
			i = len(a.Families)
			a.Families = append(a.Families, family{Name: k.Family})
		}
		g := &a.Families[i]
		switch applicable {
		case 0:
			judged.Status = "not_assessed"
			a.NotAssessed++
			g.NotAssessed++
		case passed:
			judged.Status = "satisfied"
			a.Satisfied++
			g.Satisfied++
		case failed:
			judged.Status = "failed"
			a.Failed++
			g.Failed++
		default:
			judged.Status = "partial"
			a.Partial++
			g.Partial++
		}
		a.Controls = append(a.Controls, judged)
	}
	a.Assessed = a.Satisfied + a.Partial + a.Failed
	if a.Assessed > 0 {
		s := round(float64(a.Satisfied) / float64(a.Assessed) * 100)
		a.Score = &s
	}
	a.Coverage = float64(a.Assessed) / float64(a.Total)
	slices.SortStableFunc(a.Families, func(x, y family) int { return loose.Compare(x.Name, y.Name) })
	return a
}

// explained is the detail line of a check. Of an accepted risk, it says first
// who accepted it and why.
func (c check) explained() string {
	if c.Acceptance == nil {
		return c.Details
	}
	line := "Accepted by " + c.Acceptance.By + " on " + c.Acceptance.At.UTC().Format("2006-01-02")
	if c.Acceptance.Until != nil {
		line += ", until " + c.Acceptance.Until.UTC().Format("2006-01-02")
	}
	line += ": " + c.Acceptance.Why
	if c.Details != "" {
		line += " (" + c.Details + ")"
	}
	return line
}

// nodeView is what the checks find on one node.
type nodeView struct {
	Node   string      `json:"node"`
	Checks []nodeCheck `json:"checks"`
}

type nodeCheck struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Details  string `json:"details"`
}

// perNodeViews runs the checks for each node alone, without those about the
// whole cluster.
func perNodeViews(e *evidence) []nodeView {
	views := []nodeView{}
	for _, n := range e.nodes {
		name, own := text(n, "node"), *e
		own.nodes = []object{n}
		own.resources = where(e.resources, func(r object) bool { return text(r, "node") == name })
		own.shells = where(e.shells, func(s shellNode) bool { return s.name == name })
		view := nodeView{name, []nodeCheck{}}
		for _, c := range runAll(&own) {
			if c.Category != "cluster" {
				view.Checks = append(view.Checks, nodeCheck{c.ID, c.Name, c.Category, c.Severity, c.Status, c.Details})
			}
		}
		views = append(views, view)
	}
	return views
}
