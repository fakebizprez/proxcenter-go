package tasks

import (
	"regexp"
	"slices"
	"strings"
)

// longestReason is the longest reason shown. The log has the whole text.
const longestReason = 300

var (
	stamp         = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\s+`)
	aborted       = regexp.MustCompile(`(?i)^migration aborted \(duration [^)]*\):\s*`)
	errorLine     = regexp.MustCompile(`^TASK ERROR:\s*(\S.*)$`)
	errorInLine   = regexp.MustCompile(`(?:^|\s)ERROR:\s*(\S.*)$`)
	mentionsError = regexp.MustCompile(`(?i)\b(?:error|failed|failure)\b`)
	// saysNothing are messages that only tell that it failed.
	saysNothing = regexp.MustCompile(`(?i)^(?:migration aborted|migration problems|unknown error|job errors)$|^migration finished with problems`)
	// noError are lines that name an error without being one.
	noError = regexp.MustCompile(`^TASK (?:OK|WARNINGS)|(?i:^aborting phase \d|\b0 errors?\b|\d+(?:\.\d+)?\s*%|\btransferred\b|^WARN(?:ING)?:)`)
)

func cleanLine(s string) string {
	return strings.TrimSpace(aborted.ReplaceAllString(stamp.ReplaceAllString(s, ""), ""))
}

// failureReason finds why a task failed in its log, or "". From the end, an
// error with a cause counts first, then a line that mentions an error, then an
// error that only says that it failed.
func failureReason(log []logLine) string {
	var loose, empty string
	for _, l := range slices.Backward(log) {
		line := cleanLine(l.Text)
		m := errorLine.FindStringSubmatch(line)
		if m == nil {
			m = errorInLine.FindStringSubmatch(line)
		}
		switch {
		case m != nil:
			message := cleanLine(m[1])
			if message != "" && !saysNothing.MatchString(message) {
				return shorten(message)
			}
			if empty == "" {
				empty = message
			}
		case loose == "" && mentionsError.MatchString(line) && !noError.MatchString(line):
			loose = line
		}
	}
	if loose != "" {
		return shorten(loose)
	}
	return shorten(empty)
}

func shorten(s string) string {
	if r := []rune(s); len(r) > longestReason {
		return string(r[:longestReason-1]) + "…"
	}
	return s
}
