package users

import "testing"

func TestDevice(t *testing.T) {
	for agent, want := range map[string]string{
		"":                               "- -",
		"curl/8":                         "- -",
		"X11; Linux Chrome/1 Safari/1":   "Chrome Linux",
		"Windows NT 10 Chrome/1 Edg/1":   "Edge Windows",
		"iPhone like Mac OS X CriOS/1":   "Chrome iOS",
		"Macintosh Version/18 Safari/6":  "Safari macOS",
		"Linux; Android 15 FxiOS/2":      "Firefox Android",
		"Windows Chrome/1 OPR/1 Safari/": "Opera Windows",
	} {
		browser, system := device(agent)
		text := func(s *string) string {
			if s == nil {
				return "-"
			}
			return *s
		}
		if got := text(browser) + " " + text(system); got != want {
			t.Errorf("%q: %s, want %s", agent, got, want)
		}
	}
}
