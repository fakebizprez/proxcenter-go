package syslog

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// source is how this server names itself in a line.
type source struct {
	host    string
	pid     int
	version string
}

// structuredID names the audit fields in RFC 5424. The number is the one
// reserved for documentation, as ProxCenter has none of its own.
const structuredID = "proxcenter@32473"

type fieldPair struct{ name, value string }

// format writes a row of the audit log as one line.
func format(row audit.Row, d destination, from source) string {
	severity := map[string]int{"success": 6, "warning": 4}[row.Status]
	if severity == 0 {
		severity = 3
	}
	priority := d.Facility*8 + severity
	host := token(from.host, 255)
	bsd := fmt.Sprintf("<%d>%s %s", priority, row.Time.UTC().Format("Jan _2 15:04:05"), host)
	switch d.Format {
	case "rfc3164":
		return fmt.Sprintf("%s proxcenter[%d]: %s %s", bsd, from.pid, summary(row), pairs(row, func(v string) string { return strings.ReplaceAll(v, `"`, "'") }))
	case "cef":
		return bsd + " " + cef(row, from)
	}
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace
	return fmt.Sprintf("<%d>1 %s %s proxcenter %d %s [%s %s] %s", priority, row.Time.UTC().Format("2006-01-02T15:04:05.000Z"), host, from.pid,
		token(row.Action, 32), structuredID, pairs(row, escape), summary(row))
}

func pairs(row audit.Row, escape func(string) string) string {
	fields := []fieldPair{
		{"event_id", row.ID}, {"tenant", row.Tenant}, {"user", or(row.Email, "-")}, {"user_id", or(row.UserID, "-")}, {"token_id", or(row.TokenID, "-")},
		{"category", row.Category}, {"action", row.Action}, {"status", row.Status},
	}
	for _, f := range []fieldPair{
		{"resource_type", or(row.ResourceType, "")}, {"resource_id", or(row.ResourceID, "")}, {"resource_name", or(row.ResourceName, "")}, {"ip", address(row)},
		{"user_agent", shorten(or(row.UserAgent, ""), 256)}, {"error", shorten(or(row.Error, ""), 1024)}, {"details", details(row)},
	} {
		if f.value != "" {
			fields = append(fields, f)
		}
	}
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = f.name + `="` + escape(plain(f.value)) + `"`
	}
	return strings.Join(parts, " ")
}

// cef writes the format of ArcSight, which other collectors read too.
func cef(row audit.Row, from source) string {
	header := func(s string) string { return strings.NewReplacer(`\`, `\\`, `|`, `\|`).Replace(plain(s)) }
	severity := map[string]int{"success": 3, "warning": 6}[row.Status]
	if severity == 0 {
		severity = 8
	}
	fields := []fieldPair{{"rt", strconv.FormatInt(row.Time.UnixMilli(), 10)}, {"externalId", row.ID}, {"act", row.Action}, {"cat", row.Category}, {"outcome", row.Status},
		{"suser", actor(row)}, {"dvchost", from.host}}
	add := func(name, value string) {
		if value != "" {
			fields = append(fields, fieldPair{name, value})
		}
	}
	custom := func(n, label, value string) {
		if value != "" {
			fields = append(fields, fieldPair{n + "Label", label}, fieldPair{n, value})
		}
	}
	add("suid", or(row.UserID, ""))
	add("src", address(row))
	add("requestClientApplication", shorten(or(row.UserAgent, ""), 256))
	fields = append(fields, fieldPair{"cs1Label", "tenant"}, fieldPair{"cs1", row.Tenant})
	custom("cs2", "resourceType", or(row.ResourceType, ""))
	custom("cs3", "resourceId", or(row.ResourceID, ""))
	custom("cs4", "resourceName", or(row.ResourceName, ""))
	custom("cs5", "apiTokenId", or(row.TokenID, ""))
	custom("cs6", "details", details(row))
	add("reason", shorten(or(row.Error, ""), 1024))
	add("msg", summary(row))

	escape := strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r\n", `\n`, "\n", `\n`)
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = f.name + "=" + plain(escape.Replace(f.value))
	}
	return fmt.Sprintf("CEF:0|ProxCenter|ProxCenter|%s|%s|%s|%d|%s", header(from.version), header(row.Category+"."+row.Action), header(row.Category+" "+row.Action),
		severity, strings.Join(parts, " "))
}

func or(s *string, missing string) string {
	if s == nil {
		return missing
	}
	return *s
}

func actor(row audit.Row) string {
	switch {
	case or(row.Email, "") != "":
		return *row.Email
	case or(row.UserID, "") != "":
		return *row.UserID
	case or(row.TokenID, "") != "":
		return "token:" + *row.TokenID
	}
	return "anonymous"
}

// summary says what happened in words.
func summary(row audit.Row) string {
	text := actor(row) + " " + row.Action
	for _, part := range []string{or(row.ResourceType, ""), or(row.ResourceID, "")} {
		if part != "" {
			text += " " + part
		}
	}
	if name := or(row.ResourceName, ""); name != "" {
		text += " (" + name + ")"
	}
	if ip := address(row); ip != "" {
		text += " from " + ip
	}
	text += ": " + row.Status
	if message := or(row.Error, ""); message != "" {
		text += " (" + shorten(message, 1024) + ")"
	}
	return plain(text)
}

var mappedIP = regexp.MustCompile(`(?i)^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$`)

// address is where the request came from, or empty when that is not known.
func address(row audit.Row) string {
	ip := or(row.IP, "")
	if m := mappedIP.FindStringSubmatch(ip); m != nil {
		return m[1]
	}
	if ip == "unknown" {
		return ""
	}
	return ip
}

// details is the JSON of a row without its credentials.
func details(row audit.Row) string {
	text := audit.Redact(or(row.Details, "null"))
	if text == "{}" || text == "null" {
		return ""
	}
	return shorten(plain(text), 4096)
}

// token writes text as one word of a header.
func token(s string, limit int) string {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, limit)
	for _, u := range units[:min(limit, len(units))] {
		if u < 0x21 || u > 0x7e {
			u = '_'
		}
		out = append(out, byte(u))
	}
	if len(out) == 0 {
		return "-"
	}
	return string(out)
}

// plain keeps a line one line.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// shorten cuts text to a length in UTF-16 units.
func shorten(s string, limit int) string {
	units := utf16.Encode([]rune(s))
	if len(units) <= limit {
		return s
	}
	return string(utf16.Decode(units[:limit-1])) + "…"
}

// testRow is the row a test sends.
func testRow(d destination, userID, email string, now time.Time) audit.Row {
	kind := "syslog_destination"
	about := fmt.Sprintf(`{"transport":%q,"format":%q,"host":%s,"port":%d}`, d.Transport, d.Format, jsonText(d.Host), d.Port)
	row := audit.Row{ID: "test-" + strconv.FormatInt(now.UnixMilli(), 36), Tenant: "default", UserID: &userID, Email: &email, Action: "test", Category: "settings",
		ResourceType: &kind, ResourceID: &d.ID, ResourceName: &d.Name, Details: &about, Status: "success"}
	row.Time.Time = now
	return row
}
