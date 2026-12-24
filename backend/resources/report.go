package resources

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/branding"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

var (
	//go:embed report.css
	reportStyle string
	//go:embed report.json
	reportTexts []byte
)

// words are the texts of the report by language and name.
var words = func() (out map[string]map[string]string) {
	if err := json.Unmarshal(reportTexts, &out); err != nil {
		panic(err)
	}
	return out
}()

// report answers with a PDF of the overview.
func (a *area) report(c *api.Call) error {
	v, err := newView(c)
	if err != nil {
		return err
	}
	o, found, err := a.look(c)
	if err != nil {
		return err
	}
	if !found {
		return errUnknown
	}
	looks, err := branding.ForReport(c)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	p := page{Overview: o, words: words[v.locale], looks: looks, made: longDay(now, v.locale)}
	p.scope = o.scopeName(v, p.words["allClusters"])
	pdf, err := printPage(c.Context(), c.Getenv("PROXCENTER_REPORTING_URL"), p.html())
	if err != nil {
		c.Log.Error("cannot make a report", "error", err)
		return api.Refuse(http.StatusServiceUnavailable, err.Error())
	}
	name := fileName("capacity-"+p.scope+"-"+now.Format(time.DateOnly)) + ".pdf"
	c.W.Header().Set("Content-Type", "application/pdf")
	c.W.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = c.W.Write(pdf) // the reader may have left
	return nil
}

const mostPDF = 64 << 20

// printPage asks the program beside the server to make a PDF of a page.
func printPage(ctx context.Context, address, html string) ([]byte, error) {
	if address == "" {
		return nil, errors.New("PDF renderer not configured (PROXCENTER_REPORTING_URL unset)")
	}
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	failed := func() error {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("renderer timed out")
		}
		return errors.New("fetch failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address+"/render", strings.NewReader(html))
	if err != nil {
		return nil, failed()
	}
	req.Header.Set("Content-Type", "text/html")
	res, err := outbound.Do(req)
	if err != nil {
		return nil, failed()
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, mostPDF))
	if res.StatusCode >= 300 {
		why := []rune(string(body[:min(800, len(body))]))
		return nil, fmt.Errorf("renderer returned %d: %s", res.StatusCode, string(why[:min(200, len(why))]))
	}
	if err != nil {
		return nil, failed()
	}
	return body, nil
}

var (
	slashes = regexp.MustCompile(`[/\\]+`)
	quotes  = regexp.MustCompile("[\"'`<>]+")
	dots    = regexp.MustCompile(`\.\.+`)
	spaces  = regexp.MustCompile(`\s+`)
	dashes  = regexp.MustCompile(`-+`)
)

// fileName makes a text safe as the name of a file and in a header.
func fileName(s string) string {
	s = quotes.ReplaceAllString(slashes.ReplaceAllString(dots.ReplaceAllString(s, ""), "-"), "-")
	s = dashes.ReplaceAllString(spaces.ReplaceAllString(s, ""), "-")
	s = strings.TrimSuffix(strings.TrimPrefix(s, "-"), "-")
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= utf8.RuneSelf-1 {
			return -1
		}
		return r
	}, s)
}

// page is the report before it is printed.
type page struct {
	*Overview
	words       map[string]string
	looks       branding.ReportLooks
	scope, made string
}

var escaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")

// word returns a text with its {names} filled in, escaped.
func (p page) word(name string, values ...any) string {
	s := p.words[name]
	for i := 0; i < len(values); i += 2 {
		s = strings.ReplaceAll(s, "{"+values[i].(string)+"}", fmt.Sprint(values[i+1]))
	}
	return escaper.Replace(s)
}

func percent(n float64) string { return number(round(n)) + "%" }

func (l Limits) level(n float64) string {
	switch {
	case n >= l.Critical:
		return "crit"
	case n >= l.Warning:
		return "warn"
	}
	return "ok"
}

// cell is a cell of a table with a percentage.
func (l Limits) cell(n float64) string { return marked(l.level(n), percent(n)) }

func strong(name string) string { return "<strong>" + escaper.Replace(name) + "</strong>" }

func size(bytes float64) string {
	if bytes == 0 {
		return "0 B"
	}
	i := min(5, int(math.Floor(math.Log(bytes)/math.Log(1024))))
	n, _ := strconv.ParseFloat(loose.Fixed(bytes/math.Pow(1024, float64(i)), 1), 64)
	return number(n) + " " + []string{"B", "KB", "MB", "GB", "TB", "PB"}[i]
}

func (p page) days(n *int) string {
	if n == nil {
		return p.word("beyondHorizon")
	}
	return p.word("days", "days", *n)
}

func perCore(vcpu, cores float64) string {
	if cores > 0 {
		return loose.Fixed(vcpu/cores, 1) + ":1"
	}
	return "-"
}

// marked is a cell of a table with a class, plain one without.
func marked(class, text string) string { return `<td class="` + class + `">` + text + "</td>" }
func plain(text string) string         { return "<td>" + text + "</td>" }

func row(cells ...string) string {
	return "\n    <tr>\n      " + strings.Join(cells, "\n      ") + "\n    </tr>"
}

func table(title string, heads []string, rows string) string {
	return "\n  <h2>" + title + "</h2>\n  <table><thead><tr><th>" + strings.Join(heads, "</th><th>") + "</th></tr></thead>\n  <tbody>" + rows + "</tbody></table>\n"
}

// html writes the page. Every text that is not ours is escaped.
func (p page) html() string {
	limits, k := p.Thresholds, p.KPIs
	warnings := forecast(k.figures(), p.Trends, limits)
	score := health(k.figures(), warnings, limits)
	title := p.word("title")
	if p.looks.Name != "" {
		title = escaper.Replace(p.looks.Name) + " · " + title
	}
	color := escaper.Replace(p.looks.Color)

	var cores, vcpu, memory, allocated float64
	for _, c := range p.Clusters {
		cores, vcpu, memory, allocated = cores+c.CPU.Cores, vcpu+c.CPU.VCPU, memory+c.RAM.Total, allocated+c.RAM.Allocated
	}
	kpi := func(label, value, class string) string {
		return `    <div class="kpi ` + class + `"><div class="kpi-label">` + label + `</div><div class="kpi-value">` + value + "</div></div>\n"
	}
	scored, given, storage := "", "-", share(k.Storage.Used, k.Storage.Total)
	if score < 60 {
		scored = "crit"
	} else if score < 80 {
		scored = "warn"
	}
	if memory > 0 {
		given = percent(allocated / memory * 100)
	}

	var b strings.Builder
	b.WriteString("<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>" + title + "</title>\n<style>\n" + strings.ReplaceAll(reportStyle, "BRAND", color) + "</style></head>\n<body>\n  <header>\n")
	b.WriteString("    <div><h1>" + title + `</h1><div class="meta">` + p.word("scope", "scope", p.scope) + " · " + p.word("generated", "date", p.made) + "</div></div>\n    ")
	b.WriteString(`<img src="` + escaper.Replace(p.looks.Logo) + `" alt="">` + "\n  </header>\n\n  <h2>" + p.word("summary") + "</h2>\n  <div class=\"kpis\">\n")
	b.WriteString(kpi(p.word("healthScore"), fmt.Sprintf("%d/100", score), scored) +
		kpi("CPU", percent(k.CPU.Used), limits.CPU.level(k.CPU.Used)) +
		kpi("RAM", percent(k.RAM.Used), limits.RAM.level(k.RAM.Used)) +
		kpi(p.word("storage"), percent(storage), limits.Storage.level(storage)) +
		kpi("vCPU:pCPU", perCore(vcpu, cores), "") +
		kpi(p.word("ramAllocation"), given, "") +
		kpi(p.word("guests"), fmt.Sprintf("%d/%d", k.VMs.Running, k.VMs.Total), "") +
		kpi(p.word("dormant"), fmt.Sprintf("%s GB / %d", number(round(p.Stopped.RAM/gib)), p.Stopped.Count), "") + "  </div>\n")

	var rows strings.Builder
	for _, w := range warnings {
		class := ""
		if w.days != nil && *w.days <= 30 {
			class = "crit"
		}
		rows.WriteString(row(plain(p.word("resource."+w.resource)), plain(percent(w.level)), plain(percent(w.limit)), marked(class, p.days(w.days))))
	}
	b.WriteString(table(p.word("forecast"), []string{p.word("colResource"), p.word("colCurrent"), p.word("colThreshold"), p.word("colRunway")}, rows.String()))

	rows.Reset()
	for _, c := range p.Clusters {
		lost, class, runway := p.word("notApplicable"), "", p.days(nil)
		if w := c.WithoutOne; w.Applicable && *w.OK {
			lost = p.word("n1Ok")
		} else if w.Applicable {
			lost, class = p.word("n1Ko"), "crit"
		}
		if w := soonest(forecast(c.figures(), c.Trends, limits)); w != nil {
			runway = p.days(w.days) + " (" + p.word("resource."+w.resource) + ")"
		}
		rows.WriteString(row(plain(strong(c.Name)), plain(fmt.Sprintf("%d/%d", c.NodesOnline, c.NodesTotal)),
			limits.CPU.cell(c.CPU.Used), limits.RAM.cell(c.RAM.Percent), limits.Storage.cell(c.Storage.Percent),
			plain(loose.Fixed(c.CPU.Ratio, 1)+":1"), marked(class, lost), plain(runway)))
	}
	b.WriteString(table(p.word("clusters"), []string{p.word("colCluster"), p.word("colNodes"), "CPU", "RAM", p.word("storage"), "vCPU:pCPU", "N+1", p.word("colRunway")}, rows.String()))

	rows.Reset()
	for _, s := range p.Pools {
		where := p.word("shared")
		if s.Node != nil {
			where = escaper.Replace(*s.Node)
		}
		rows.WriteString(row(plain(strong(s.Name)), plain(escaper.Replace(s.ConnectionName)), plain(where), limits.Storage.cell(s.Percent), plain(size(s.Used)+" / "+size(s.Total)), plain(p.days(s.Days))))
	}
	b.WriteString(table(p.word("pools"), []string{p.word("colPool"), p.word("colCluster"), p.word("colScope"), p.word("colUsage"), p.word("colCapacity"), p.word("colRunway")}, rows.String()))

	rows.Reset()
	for _, n := range p.Nodes {
		name, cpu, ram := strong(n.Name), percent(n.CPU), percent(n.RAM)
		if !n.Online {
			name, cpu, ram = name+` <span class="crit">(`+p.word("offline")+")</span>", "-", "-"
		}
		rows.WriteString(row(plain(escaper.Replace(n.ConnectionName)), plain(name), marked(limits.CPU.level(n.CPU), cpu), marked(limits.RAM.level(n.RAM), ram), plain(perCore(n.VCPU, n.Cores)), plain(fmt.Sprintf("%d/%d", n.Running, n.Guests))))
	}
	b.WriteString(table(p.word("nodes"), []string{p.word("colCluster"), p.word("colNode"), "CPU", "RAM", "vCPU:pCPU", p.word("guests")}, rows.String()))

	b.WriteString("\n  <p class=\"note\">" + p.word("method", "cpuW", number(limits.CPU.Warning), "cpuC", number(limits.CPU.Critical), "ramW", number(limits.RAM.Warning), "ramC", number(limits.RAM.Critical),
		"stW", number(limits.Storage.Warning), "stC", number(limits.Storage.Critical)) + "</p>\n</body></html>")
	return b.String()
}
