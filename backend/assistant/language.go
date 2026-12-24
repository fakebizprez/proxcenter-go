package assistant

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // the reader's zone may not be on the machine
)

// languages names the languages of the interface in English: models follow that
// better than a name in the language itself.
var languages = map[string]string{
	"fr": "French", "en": "English", "de": "German", "zh-CN": "Simplified Chinese", "zh-TW": "Traditional Chinese", "ko": "Korean", "es": "Spanish",
}

func answerIn(locale string) string {
	return "LANGUAGE: your entire answer MUST be written in " + languages[locale] + ". This overrides any other language mentioned in this prompt."
}

// languageOf returns the language of a request: the cookie the interface sets,
// then what the browser asks for.
func languageOf(r *http.Request) string {
	if chosen, err := r.Cookie("NEXT_LOCALE"); err == nil && languages[chosen.Value] != "" {
		return chosen.Value
	}
	for entry := range strings.SplitSeq(strings.Join(r.Header.Values("Accept-Language"), ","), ",") {
		tag, _, _ := strings.Cut(entry, ";")
		if tag = lower(tag); tag == "" || tag == "*" {
			continue
		}
		parts := strings.FieldsFunc(tag, func(r rune) bool { return r == '-' || r == '_' })
		if len(parts) == 0 {
			continue
		}
		switch {
		case parts[0] == "zh" && !slices.Contains(parts, "hans") && slices.ContainsFunc(parts, func(p string) bool { return p == "hant" || p == "tw" || p == "hk" || p == "mo" }):
			return "zh-TW"
		case parts[0] == "zh":
			return "zh-CN"
		case languages[parts[0]] != "":
			return parts[0]
		}
	}
	return "en"
}

var zoneName = regexp.MustCompile(`^[A-Za-z0-9_+\-/]{1,64}$`)

// zone returns the time zone a browser named, or nil.
func zone(v any) *time.Location {
	name, _ := v.(string)
	if !zoneName.MatchString(name) || name == "Local" {
		return nil
	}
	at, err := time.LoadLocation(name)
	if err != nil {
		return nil
	}
	return at
}
