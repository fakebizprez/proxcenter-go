package reports

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/branding"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/printer"
)

type (
	cell = printer.Cell
	box  = printer.Box
)

func plain(text string) cell         { return cell{Text: text} }
func marked(text, level string) cell { return cell{Text: text, Level: level} }
func boxed(label string, c cell) box { return box{Label: label, Cell: c} }

var lengths = map[string]time.Duration{"day": 24 * time.Hour, "week": 7 * 24 * time.Hour, "month": 30 * 24 * time.Hour}

// draft is a report while it is written.
type draft struct {
	*printer.Sheet
	call  *api.Call
	every string // day, week or month
	now   time.Time
}

type chapter struct {
	id, title string
	write     func(draft) error
}

// parts are what a report can have, in its order.
var parts = []chapter{
	{"clusters", "Clusters", draft.clusters},
	{"availability", "Availability", draft.availability},
	{"load", "Busiest guests", draft.load},
	{"backups", "Backups", draft.backups},
	{"alerts", "Alerts and incidents", draft.alerts},
}

// known checks the names of parts and puts them in order.
func known(names []string) (out []string, err error) {
	for _, n := range names {
		if !slices.ContainsFunc(parts, func(p chapter) bool { return p.id == n }) {
			return nil, bad("Choose what is in the report: clusters, availability, load, backups or alerts")
		}
	}
	for _, p := range parts {
		if slices.Contains(names, p.id) {
			out = append(out, p.id)
		}
	}
	if len(out) == 0 {
		return nil, bad("Choose what is in the report")
	}
	return out, nil
}

// write makes the file of a report. The zone of now is that of its reader.
func write(c *api.Call, title string, wanted []string, every string, now time.Time) (alerts.File, error) {
	looks, err := branding.ForReport(c)
	if err != nil {
		return alerts.File{}, err
	}
	d := draft{call: c, every: every, now: now, Sheet: &printer.Sheet{Color: looks.Color, Logo: looks.Logo, Title: title,
		Meta: fmt.Sprintf("%s to %s", d2(now.Add(-lengths[every])), d2(now)) + " " + now.Format("MST")}}
	for _, p := range parts {
		if !slices.Contains(wanted, p.id) {
			continue
		}
		d.Heading(p.title)
		err := p.write(d)
		switch {
		case err == nil:
		case api.IsRefusal(err):
			d.Text("This part is left out, because the person this report was made for may not see it.")
		case c.Context().Err() != nil:
			return alerts.File{}, context.Cause(c.Context())
		default:
			c.Log.Error("cannot write a part of a report", "part", p.id, "error", err)
			d.Text("This part could not be read.")
		}
	}
	page := d.HTML()
	name := printer.FileName(title + "-" + now.Format(time.DateOnly))
	pdf, err := printer.Print(c.Context(), c.Getenv("PROXCENTER_REPORTING_URL"), page)
	if err == nil {
		return alerts.File{Name: name + ".pdf", Type: "application/pdf", Content: pdf}, nil
	}
	if c.Getenv("PROXCENTER_REPORTING_URL") != "" {
		c.Log.Warn("cannot print a report, so it stays a page", "error", err)
	}
	return alerts.File{Name: name + ".html", Type: "text/html; charset=utf-8", Content: []byte(page)}, nil
}

func d2(t time.Time) string { return t.Format("2006-01-02 15:04") }

func percent(p *float64) string {
	if p == nil {
		return "–"
	}
	digits := 1
	if *p >= 99 && *p < 100 {
		digits = 3
	}
	return strconv.FormatFloat(*p, 'f', digits, 64) + " %"
}

func whole(share float64) string { return fmt.Sprintf("%.0f %%", share*100) }

func long(seconds int64) string {
	m := (seconds + 30) / 60
	switch {
	case seconds == 0:
		return "none"
	case m < 1:
		return "under 1 min"
	case m < 60:
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d h %d min", m/60, m%60)
}

func size(bytes float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	i := 0
	for bytes >= 1024 && i < len(units)-1 {
		bytes, i = bytes/1024, i+1
	}
	return strconv.FormatFloat(bytes, 'f', min(i, 1), 64) + " " + units[i]
}

// level marks a share that is close to full.
func level(share float64) string {
	switch {
	case share >= 0.95:
		return printer.Bad
	case share >= 0.85:
		return printer.Warn
	}
	return ""
}

func part(of, all float64) float64 {
	if all <= 0 {
		return 0
	}
	return of / all
}

func (d draft) clusters() error {
	var v struct {
		Data struct {
			Clusters []struct {
				Name   string `json:"name"`
				Status string `json:"status"`
				Nodes  []struct {
					Name      string  `json:"node"`
					Status    string  `json:"status"`
					CPU       float64 `json:"cpu"`
					Cores     float64 `json:"maxcpu"`
					Memory    float64 `json:"mem"`
					MaxMemory float64 `json:"maxmem"`
					Guests    []struct {
						Status   string `json:"status"`
						Template any    `json:"template"`
					} `json:"guests"`
				} `json:"nodes"`
			} `json:"clusters"`
		} `json:"data"`
	}
	if err := d.call.Read("/api/v1/inventory", &v); err != nil {
		return err
	}
	var rows [][]cell
	nodes, online, guests, running := 0, 0, 0, 0
	for _, c := range v.Data.Clusters {
		if len(c.Nodes) == 0 {
			rows = append(rows, []cell{plain(c.Name), cell{}, marked("does not answer", printer.Bad), cell{}, cell{}, cell{}})
			continue
		}
		for _, n := range c.Nodes {
			nodes++
			all, on := 0, 0
			for _, g := range n.Guests {
				if loose.Truthy(g.Template) {
					continue
				}
				all++
				if g.Status == "running" {
					on++
				}
			}
			guests, running = guests+all, running+on
			state, cpu, memory := marked(n.Status, printer.Bad), plain("–"), plain("–")
			if n.Status == "online" {
				online++
				used := part(n.Memory, n.MaxMemory)
				state, cpu = marked("online", printer.Fine), marked(fmt.Sprintf("%s of %.0f cores", whole(n.CPU), n.Cores), level(n.CPU))
				memory = marked(whole(used)+" of "+size(n.MaxMemory), level(used))
			}
			rows = append(rows, []cell{plain(c.Name), plain(n.Name), state, cpu, memory, plain(fmt.Sprintf("%d of %d", on, all))})
		}
	}
	state := ""
	if online < nodes {
		state = printer.Bad
	}
	d.Boxes(boxed("Clusters", plain(strconv.Itoa(len(v.Data.Clusters)))), boxed("Nodes online", marked(fmt.Sprintf("%d of %d", online, nodes), state)), boxed("Guests running", plain(fmt.Sprintf("%d of %d", running, guests))))
	d.Table("There are no clusters.", []string{"Cluster", "Node", "State", "Processor", "Memory", "Guests running"}, rows)
	d.Note("The numbers are from " + d2(d.now) + ".")
	return nil
}

// periods are the words of the availability routes.
var periods = map[string]string{"day": "24h", "week": "7d", "month": "30d"}

type measured struct {
	Name         string   `json:"name"`
	Down         int64    `json:"down"`
	Outages      int      `json:"outages"`
	Availability *float64 `json:"availability"`
	Coverage     *float64 `json:"coverage"`
}

func (d draft) availability() error {
	var v struct {
		Data []struct {
			Name    string     `json:"name"`
			Cluster *measured  `json:"cluster"`
			Nodes   []measured `json:"nodes"`
		} `json:"data"`
	}
	if err := d.call.Read("/api/v1/availability/overview?period="+periods[d.every], &v); err != nil {
		return err
	}
	var rows [][]cell
	add := func(cluster, name string, m measured) {
		bad := ""
		if m.Down > 0 {
			bad = printer.Warn
		}
		rows = append(rows, []cell{plain(cluster), plain(name), marked(percent(m.Availability), bad), plain(long(m.Down)), plain(strconv.Itoa(m.Outages)), plain(percent(m.Coverage))})
	}
	for _, c := range v.Data {
		if c.Cluster != nil {
			add(c.Name, "The whole cluster", *c.Cluster)
		}
		for _, n := range c.Nodes {
			add(c.Name, n.Name, n)
		}
	}
	d.Table("Nothing was measured yet.", []string{"Cluster", "What", "Up", "Down", "Outages", "Measured"}, rows)

	rows = nil
	for page, total := 1, 1; len(rows) < total; page++ {
		var v struct {
			Data []struct {
				Name    string  `json:"name"`
				Target  float64 `json:"target"`
				Enabled bool    `json:"enabled"`
				Figures struct {
					measured
					Guests int `json:"guests"`
					Below  int `json:"below"`
					Budget struct {
						Left int64 `json:"left"`
					} `json:"budget"`
				} `json:"figures"`
			} `json:"data"`
			Total int `json:"total"`
		}
		if err := d.call.Read("/api/v1/sla/policies?period="+periods[d.every]+"&page="+strconv.Itoa(page), &v); err != nil {
			return err
		}
		if total = v.Total; len(v.Data) == 0 {
			break
		}
		for _, p := range v.Data {
			f := p.Figures
			met := marked("met", printer.Fine)
			switch {
			case !p.Enabled:
				met = plain("not in use")
			case f.Availability == nil:
				met = plain("not measured")
			case f.Budget.Left < 0:
				met = marked("missed", printer.Bad)
			}
			rows = append(rows, []cell{plain(p.Name), plain(strconv.FormatFloat(p.Target, 'f', -1, 64) + " %"), plain(percent(f.Availability)), met, plain(fmt.Sprintf("%d of %d", f.Below, f.Guests))})
		}
	}
	if len(rows) > 0 {
		d.Small("Policies")
		d.Table("", []string{"Policy", "Target", "Reached", "Result", "Guests below"}, rows)
	}
	return nil
}

func (d draft) load() error {
	var v struct {
		Data []struct {
			VMID, Name, Cluster, Node string
			Cores, Used, Peak         float64
			Memory, Network, Disk     float64
			Size                      float64 `json:"memorySize"`
		} `json:"data"`
	}
	if err := d.call.Read("/api/v1/load/top?limit=20&hours="+strconv.Itoa(int(lengths[d.every].Hours())), &v); err != nil {
		return err
	}
	var rows [][]cell
	for _, g := range v.Data {
		used := part(g.Memory, g.Size)
		rows = append(rows, []cell{plain(g.Name + " (" + g.VMID + ")"), plain(g.Cluster), marked(fmt.Sprintf("%.1f of %.0f", g.Used, g.Cores), level(part(g.Used, g.Cores))), plain(whole(g.Peak)), marked(whole(used)+" of "+size(g.Size), level(used)), plain(size(g.Network)), plain(size(g.Disk))})
	}
	d.Table("Nothing was recorded yet.", []string{"Guest", "Cluster", "Cores in use", "Highest", "Memory", "Network", "Disk"}, rows)
	return nil
}

var reasons = map[string]string{"excluded": "A job leaves it out", "other_node": "The job runs on another node", "disabled_job": "Its job is off", "not_selected": "No job selects it", "no_job": "There are no jobs"}

func (d draft) backups() error {
	var v struct {
		Data struct {
			Guests []struct {
				Name    string `json:"name"`
				VMID    string `json:"vmid"`
				Cluster string `json:"connectionName"`
				Node    string `json:"node"`
				Reason  string `json:"reason"`
			} `json:"guests"`
			Summary struct {
				Total     int `json:"total"`
				Covered   int `json:"covered"`
				Uncovered int `json:"uncovered"`
			} `json:"summary"`
			Errors []struct {
				Name string `json:"connectionName"`
			} `json:"errors"`
		} `json:"data"`
	}
	if err := d.call.Read("/api/v1/backups/coverage", &v); err != nil {
		return err
	}
	s := v.Data.Summary
	without := printer.Fine
	if s.Uncovered > 0 {
		without = printer.Bad
	}
	d.Boxes(boxed("Guests", plain(strconv.Itoa(s.Total))), boxed("In a backup job", plain(strconv.Itoa(s.Covered))), boxed("In none", marked(strconv.Itoa(s.Uncovered), without)))
	var rows [][]cell
	for _, g := range v.Data.Guests {
		why := reasons[g.Reason]
		if why == "" {
			why = g.Reason
		}
		rows = append(rows, []cell{plain(g.Name + " (" + g.VMID + ")"), plain(g.Cluster), plain(g.Node), plain(why)})
	}
	d.Table("Every guest is in a backup job.", []string{"Guest", "Cluster", "Node", "Why it is in none"}, rows)
	for _, e := range v.Data.Errors {
		d.Text("The cluster " + e.Name + " did not answer, so its guests are not in these numbers.")
	}
	return nil
}

var severities = map[string]cell{"crit": marked("Critical", printer.Bad), "warn": marked("Warning", printer.Warn), "info": plain("Notice")}

func (d draft) alerts() error {
	var v struct {
		Data []struct {
			Severity string    `json:"severity"`
			Message  string    `json:"message"`
			Status   string    `json:"status"`
			First    time.Time `json:"firstSeenAt"`
		} `json:"data"`
	}
	at := func(t time.Time) cell { return plain(d2(t.In(d.now.Location()))) }
	var rows [][]cell
	for _, status := range []string{"active", "acknowledged"} {
		if err := d.call.Read("/api/v1/alerts?limit=100&status="+url.QueryEscape(status), &v); err != nil {
			return err
		}
		for _, a := range v.Data {
			rows = append(rows, []cell{severities[a.Severity], plain(a.Message), plain(map[string]string{"active": "Open", "acknowledged": "Acknowledged"}[a.Status]), at(a.First)})
		}
		v.Data = nil
	}
	d.Small("Open alerts")
	d.Table("No alerts are open.", []string{"Severity", "Alert", "State", "Since"}, rows)

	var i struct {
		Data []struct {
			Title    string     `json:"title"`
			Severity string     `json:"severity"`
			Started  time.Time  `json:"started"`
			Ended    *time.Time `json:"ended"`
			Cause    string     `json:"cause"`
		} `json:"data"`
	}
	d.Small("Incidents")
	if err := d.call.Read("/api/v1/incidents", &i); api.IsRefusal(err) {
		d.Text("Incidents are left out, because the person this report was made for may not see them.")
		return nil
	} else if err != nil {
		return errors.Join(errors.New("read the incidents"), err)
	}
	rows = nil
	for _, one := range i.Data {
		if one.Ended != nil && one.Ended.Before(d.now.Add(-lengths[d.every])) {
			continue
		}
		state, end := marked("Open", printer.Bad), d.now
		if one.Ended != nil {
			state, end = marked("Solved", printer.Fine), *one.Ended
		}
		rows = append(rows, []cell{severities[one.Severity], plain(one.Title), at(one.Started), plain(long(int64(end.Sub(one.Started).Seconds()))), state, plain(strings.TrimSpace(one.Cause))})
	}
	d.Table("There were no incidents.", []string{"Severity", "Incident", "Began", "Lasted", "State", "Cause"}, rows)
	return nil
}
