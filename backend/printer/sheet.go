package printer

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed sheet.css
var sheetStyle string

// Sheet is a report that is written part by part. Every text is escaped.
type Sheet struct {
	// Color and Logo are the looks of the tenant. Color must be a checked one,
	// such as "#E57000", and Logo is a data address or empty.
	Color, Logo string
	Title, Meta string

	body strings.Builder
}

// Levels of a cell or a box.
const (
	Fine = "ok"
	Warn = "warn"
	Bad  = "crit"
)

// Cell is a text with a level, which may be empty.
type Cell struct{ Text, Level string }

func (c Cell) class() string {
	switch c.Level {
	case Fine, Warn, Bad:
		return c.Level
	}
	return ""
}

// Heading starts a part.
func (s *Sheet) Heading(text string) { fmt.Fprintf(&s.body, "<h2>%s</h2>\n", Escape(text)) }

// Small starts a smaller part.
func (s *Sheet) Small(text string) { fmt.Fprintf(&s.body, "<h3>%s</h3>\n", Escape(text)) }

// Text is a paragraph. Its line breaks stay.
func (s *Sheet) Text(text string) { fmt.Fprintf(&s.body, "<p>%s</p>\n", Escape(text)) }

// Note is a paragraph in small letters.
func (s *Sheet) Note(text string) {
	fmt.Fprintf(&s.body, "<p class=\"note\">%s</p>\n", Escape(text))
}

// Box is a number that stands out.
type Box struct {
	Label string
	Cell
}

// Boxes writes numbers beside each other.
func (s *Sheet) Boxes(all ...Box) {
	s.body.WriteString("<div class=\"kpis\">\n")
	for _, b := range all {
		fmt.Fprintf(&s.body, "<div class=\"kpi %s\"><div class=\"kpi-label\">%s</div><div class=\"kpi-value\">%s</div></div>\n", b.class(), Escape(b.Label), Escape(b.Text))
	}
	s.body.WriteString("</div>\n")
}

// Table writes rows, or empty when there are none.
func (s *Sheet) Table(empty string, heads []string, rows [][]Cell) {
	if len(rows) == 0 {
		s.Text(empty)
		return
	}
	s.body.WriteString("<table><thead><tr>")
	for _, h := range heads {
		fmt.Fprintf(&s.body, "<th>%s</th>", Escape(h))
	}
	s.body.WriteString("</tr></thead><tbody>\n")
	for _, row := range rows {
		s.body.WriteString("<tr>")
		for _, c := range row {
			fmt.Fprintf(&s.body, "<td class=\"%s\">%s</td>", c.class(), Escape(c.Text))
		}
		s.body.WriteString("</tr>\n")
	}
	s.body.WriteString("</tbody></table>\n")
}

// HTML is the finished page.
func (s *Sheet) HTML() string {
	logo := ""
	if s.Logo != "" {
		logo = `<img src="` + Escape(s.Logo) + `" alt="">`
	}
	return "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>" + Escape(s.Title) + "</title>\n<style>\n" + strings.ReplaceAll(sheetStyle, "BRAND", Escape(s.Color)) +
		"</style></head>\n<body>\n<header><div><h1>" + Escape(s.Title) + "</h1><div class=\"meta\">" + Escape(s.Meta) + "</div></div>" + logo + "</header>\n" + s.body.String() + "</body></html>"
}
