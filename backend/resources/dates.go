package resources

import (
	"fmt"
	"net/http"
	"slices"
	"time"
)

// locales are the languages of the interface.
var locales = []string{"fr", "en", "de", "zh-CN", "zh-TW", "ko", "es"}

// localeOf returns the language the caller uses, English when it is unknown.
func localeOf(r *http.Request) string {
	if c, err := r.Cookie("NEXT_LOCALE"); err == nil && slices.Contains(locales, c.Value) {
		return c.Value
	}
	return "en"
}

var shortMonths = map[string][]string{
	"fr": {"janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."},
	"de": {"Jan.", "Feb.", "März", "Apr.", "Mai", "Juni", "Juli", "Aug.", "Sept.", "Okt.", "Nov.", "Dez."},
	"es": {"ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sept", "oct", "nov", "dic"},
}

var longMonths = map[string][]string{
	"fr": {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"},
	"de": {"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"},
	"es": {"enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"},
}

// shortDay words a day without its year, as browsers do.
func shortDay(t time.Time, locale string) string {
	month, day := int(t.Month()), t.Day()
	switch locale {
	case "fr", "es":
		return fmt.Sprintf("%d %s", day, shortMonths[locale][month-1])
	case "de":
		return fmt.Sprintf("%d. %s", day, shortMonths[locale][month-1])
	case "zh-CN", "zh-TW":
		return fmt.Sprintf("%d月%d日", month, day)
	case "ko":
		return fmt.Sprintf("%d월 %d일", month, day)
	}
	return t.Format("Jan 2")
}

// longDay words a day in full.
func longDay(t time.Time, locale string) string {
	year, month, day := t.Year(), int(t.Month()), t.Day()
	switch locale {
	case "fr":
		return fmt.Sprintf("%d %s %d", day, longMonths[locale][month-1], year)
	case "de":
		return fmt.Sprintf("%d. %s %d", day, longMonths[locale][month-1], year)
	case "es":
		return fmt.Sprintf("%d de %s de %d", day, longMonths[locale][month-1], year)
	case "zh-CN", "zh-TW":
		return fmt.Sprintf("%d年%d月%d日", year, month, day)
	case "ko":
		return fmt.Sprintf("%d년 %d월 %d일", year, month, day)
	}
	return t.Format("January 2, 2006")
}
