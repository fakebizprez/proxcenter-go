package compliance

import (
	"embed"
	"encoding/base64"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/branding"
	"github.com/fakebizprez/proxcenter-go/backend/printer"
)

var (
	//go:embed report.css
	pageStyle string
	//go:embed logos
	logoFiles embed.FS
)

// Each framework has the mark of who wrote it. The program that prints the
// page loads nothing, so the picture is part of the page.
var logos = func() map[string]string {
	found := map[string]string{}
	for id, file := range map[string]string{"nist-800-53-r5": "nist", "nist-800-171-r3": "nist", "cmmc-l2": "cmmc", "iso-27001-2022": "iso", "cis-controls-v8-1": "cis", "cis-kubernetes": "cis"} {
		data, err := logoFiles.ReadFile("logos/" + file + ".png")
		if err != nil {
			panic(err)
		}
		found[id] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
	}
	return found
}()

// page is a report before it is printed.
type page struct {
	assessment
	framework framework
	looks     branding.ReportLooks
	kind      string // what the target is, such as "Connection"
	target    string // its name
	date      string
	nodes     []nodeView
}

var statusWords = map[string]string{
	"satisfied": "Satisfied", "partial": "Partial", "failed": "Failed", "not_assessed": "Not Assessed",
	pass: "Pass", fail: "Fail", warning: "Warning", skip: "Skip", accepted: "Risk accepted",
}

func badge(status string) string {
	style := "background:#f1f5f9;color:#64748b;border:0.5pt solid #e2e8f0;"
	switch status {
	case "satisfied", pass:
		style = "background:#f0fdf4;color:#16a34a;border:0.5pt solid #bbf7d0;"
	case "partial", warning:
		style = "background:#fffbeb;color:#d97706;border:0.5pt solid #fde68a;"
	case "failed", fail:
		style = "background:#fef2f2;color:#ef4444;border:0.5pt solid #fecaca;"
	}
	return `<span class="badge" style="` + style + `">` + statusWords[status] + `</span>`
}

// grade returns the color of a score and the class of its card.
func grade(score *int) (color, class string) {
	switch {
	case score == nil:
		return "#64748b", "muted"
	case *score >= 80:
		return "#22c55e", "success"
	case *score >= 50:
		return "#f59e0b", "warning"
	}
	return "#ef4444", "error"
}

// inStyle makes a text safe inside a text of a stylesheet, which ends at a
// quote, and inside the style element, which ends at a "<".
func inStyle(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "<", `\3c `).Replace(s)
	return lineEnds.ReplaceAllString(s, " ")
}

var (
	lineEnds = regexp.MustCompile(`[\r\n]+`)
	webLink  = regexp.MustCompile(`^https?://`)
)

// textOn is the color of a text on a color: white while there is enough
// contrast, and black otherwise.
func textOn(color string) string {
	hex := strings.TrimPrefix(color, "#")
	if len(hex) < 6 {
		hex = strings.Repeat(hex[:1], 2) + strings.Repeat(hex[1:2], 2) + strings.Repeat(hex[2:3], 2)
	}
	light := 0.05
	for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
		n, _ := strconv.ParseUint(hex[2*i:2*i+2], 16, 8)
		part := float64(n) / 255
		if part <= 0.03928 {
			part /= 12.92
		} else {
			part = math.Pow((part+0.055)/1.055, 2.4)
		}
		light += weight * part
	}
	if 1.05/light >= 3 {
		return "#fff"
	}
	return "rgba(0, 0, 0, 0.87)"
}

// html writes the page. Every text that is not ours is escaped.
func (p page) html() string {
	escape := printer.Escape
	name := strings.TrimSpace(p.looks.Name)
	if name == "" {
		name = "ProxCenter"
	}
	color, class := grade(p.Score)
	score, width := "No controls assessed yet", "0%"
	if p.Score != nil {
		score = strconv.Itoa(*p.Score) + "%"
		width = score
	}
	style := strings.NewReplacer("{{primary}}", p.looks.Color, "{{on-primary}}", textOn(p.looks.Color), "{{name}}", inStyle(name)).Replace(pageStyle)

	var b strings.Builder
	w := func(format string, values ...any) { fmt.Fprintf(&b, format, values...) }
	w("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>%s - %s Compliance Report</title>\n<style>\n%s</style>\n</head>\n<body>\n", escape(name), escape(p.framework.Name), style)

	title := escape(p.framework.Name) + " " + escape(p.framework.Version)
	if p.framework.Baseline != "" {
		title += " - " + escape(p.framework.Baseline)
	}
	w("\n<div class=\"cover\">\n  <div class=\"cover-header\">\n    <div class=\"cover-app-name\">%s</div>\n    <div class=\"cover-subtitle\">Compliance Assessment Report</div>\n  </div>\n", escape(name))
	w("  <div class=\"cover-body\">\n    <img class=\"cover-logo\" src=\"%s\" alt=\"\">\n", p.looks.Logo)
	w("    <div class=\"cover-framework\"><img class=\"cover-framework-logo\" src=\"%s\" alt=\"\"></div>\n", logos[p.framework.ID])
	w("    <div class=\"cover-title\">%s</div>\n    <div class=\"cover-type\">Compliance Assessment</div>\n    <div class=\"cover-divider\"></div>\n    <div class=\"cover-meta\">\n", title)
	fact := func(label, style, value string) {
		w("      <div class=\"cover-meta-row\">\n        <div class=\"cover-meta-label\">%s</div>\n        <div class=\"cover-meta-value\"%s>%s</div>\n      </div>\n", label, style, value)
	}
	fact(escape(p.kind), "", escape(p.target))
	fact("Generated", "", p.date)
	fact("Score", ` style="color:`+color+`;font-weight:700;"`, score)
	w("    </div>\n  </div>\n</div>\n")

	w("\n<div class=\"section\">\n  <div class=\"section-header\"><h2>Summary</h2></div>\n  \n<div class=\"info-box\">\n")
	w("  <div class=\"info-box-content\">Organizational, physical and personnel controls are outside the scope of automated infrastructure assessment and are omitted from this report.</div>\n</div>\n  \n<div class=\"stat-cards\">\n")
	w("  <div class=\"stat-card %s\">\n    <div class=\"stat-value\">%s</div>\n    <div class=\"stat-label\">Score</div>\n", class, score)
	w("    <div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:%s;background:%s;\"></div></div>\n  </div>\n", width, color)
	for _, card := range []struct {
		class string
		count int
		label string
	}{{"info", p.Assessed, "controls assessed"}, {"success", p.Satisfied, "Satisfied"}, {"warning", p.Partial, "Partial"}, {"error", p.Failed, "Failed"}} {
		w("  <div class=\"stat-card %s\">\n    <div class=\"stat-value\">%d</div>\n    <div class=\"stat-label\">%s</div>\n  </div>\n", card.class, card.count, card.label)
	}
	w("</div>\n  <h3 class=\"sub-header\">By Family</h3>\n  <table>\n    <thead><tr>\n      <th>Family</th><th>Satisfied</th><th>Partial</th><th>Failed</th><th>Score</th>\n    </tr></thead>\n    <tbody>")
	for _, f := range p.Families {
		all := f.Satisfied + f.Partial + f.Failed
		if all == 0 {
			continue
		}
		s := round(float64(f.Satisfied) / float64(all) * 100)
		color, _ := grade(&s)
		w("<tr>\n      <td>%s</td>\n      <td>%d</td>\n      <td>%d</td>\n      <td>%d</td>\n      <td>\n", escape(f.Name), f.Satisfied, f.Partial, f.Failed)
		w("        <div class=\"bar-track\" style=\"margin-top:0;\"><div class=\"bar-fill\" style=\"width:%d%%;background:%s;\"></div></div>\n        <span class=\"text-sm text-muted\">%d%%</span>\n      </td>\n    </tr>", s, color, s)
	}
	w("</tbody>\n  </table>\n</div>\n")

	w("\n<div class=\"section page-break\">\n  <div class=\"section-header\"><h2>Controls</h2></div>\n  <table>\n    <thead><tr>\n      <th>ID</th><th>Control</th><th>Status</th><th>Contributing Checks</th><th>Detail</th>\n    </tr></thead>\n    <tbody>")
	for _, k := range p.Controls {
		if k.Status == "not_assessed" {
			continue
		}
		var names, details []string
		for _, c := range k.Checks {
			names = append(names, escape(c.Name))
			if c.Details != "" {
				details = append(details, statusWords[c.Status]+": "+escape(c.Details))
			}
		}
		detail := `<span style="color:#94a3b8;">-</span>`
		if len(details) > 0 {
			detail = `<span style="font-size:9pt;line-height:1.5;">` + strings.Join(details, "<br>") + "</span>"
		}
		w("<tr>\n      <td>%s</td>\n      <td>%s</td>\n      <td>%s</td>\n      <td>%s</td>\n      <td style=\"font-size:9pt;word-break:break-word;\">%s</td>\n    </tr>", escape(k.ID), escape(k.Title), badge(k.Status), strings.Join(names, ", "), detail)
	}
	w("</tbody>\n  </table>\n</div>\n")

	if len(p.nodes) > 1 {
		w("\n<div class=\"section page-break\">\n  <div class=\"section-header\"><h2>Per-Node Results</h2></div>\n  <p class=\"section-intro\">The following tables show individual check results for each node in the cluster.</p>\n  ")
		for _, n := range p.nodes {
			w("\n<div class=\"no-break\">\n  <div class=\"node-header\">Node: %s</div>\n  <table>\n    <thead><tr>\n      <th>Category</th><th>Check</th><th>Status</th><th>Detail</th>\n    </tr></thead>\n    <tbody>", escape(n.Node))
			for _, c := range slices.SortedStableFunc(slices.Values(n.Checks), func(a, b nodeCheck) int { return strings.Compare(a.Category, b.Category) }) {
				w("<tr>\n          <td>%s</td>\n          <td>%s</td>\n          <td>%s</td>\n          <td>%s</td>\n        </tr>", escape(c.Category), escape(c.Name), badge(c.Status), escape(c.Details))
			}
			w("</tbody>\n  </table>\n</div>")
		}
		w("\n</div>")
	}
	w("\n")

	link := ""
	if webLink.MatchString(p.framework.Source) {
		link = `<div>Framework reference: <a href="` + escape(p.framework.Source) + `">` + escape(p.framework.Source) + "</a></div>"
	}
	if note := escape(p.framework.Provenance); note != "" || link != "" {
		if note != "" && link != "" {
			note += "<br>"
		}
		w("\n<div class=\"section\">\n  <div class=\"section-header\"><h2>Provenance</h2></div>\n  <div class=\"info-box\">\n    <div class=\"info-box-content\">%s%s</div>\n  </div>\n</div>", note, link)
	}
	w("\n</body>\n</html>")
	return b.String()
}
