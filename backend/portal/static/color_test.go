package static

import (
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// looks returns the colors of a stylesheet: in the light look, in the dark one
// that follows the system, and in the dark one that somebody chose.
func looks(t *testing.T, sheet string) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, selector := range []string{`:root`, `:root:not\(\[data-look="light"\]\)`, `:root\[data-look="dark"\]`} {
		block := regexp.MustCompile(`(?s)(?:^|[\s{}])` + selector + `\s*\{(.*?)\}`).FindStringSubmatch(sheet)
		if block == nil {
			t.Fatalf("no colors for %s in %s", selector, sheet)
		}
		colors := map[string]string{}
		for _, m := range regexp.MustCompile(`--([a-z0-9-]+):\s*(#[0-9a-f]{6})\b`).FindAllStringSubmatch(block[1], -1) {
			colors[m[1]] = m[2]
		}
		out = append(out, colors)
	}
	return out
}

func channels(t *testing.T, color string) (c [3]float64) {
	n, err := strconv.ParseUint(strings.TrimPrefix(color, "#"), 16, 32)
	if err != nil || len(color) != 7 {
		t.Fatalf("%q is no color", color)
	}
	return [3]float64{float64(n >> 16), float64(n >> 8 & 255), float64(n & 255)}
}

// ratio is the contrast of WCAG 2, written a second time on purpose.
func ratio(a, b [3]float64) float64 {
	luminance := func(c [3]float64) float64 {
		var sum float64
		for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
			v := c[i] / 255
			if v <= 0.04045 {
				v /= 12.92
			} else {
				v = math.Pow((v+0.055)/1.055, 2.4)
			}
			sum += weight * v
		}
		return sum + 0.05
	}
	la, lb := luminance(a), luminance(b)
	return max(la, lb) / min(la, lb)
}

func over(below, above [3]float64, part float64) (c [3]float64) {
	for i := range c {
		c[i] = below[i]*(1-part) + above[i]*part
	}
	return c
}

func TestBrandContrast(t *testing.T) {
	sheet, err := fs.ReadFile(files, "portal.css")
	if err != nil {
		t.Fatal(err)
	}
	ours := looks(t, string(sheet))
	check := func(name string, brand []map[string]string) {
		for i, look := range []string{"light", "dark", "dark by choice"} {
			color := func(name string) [3]float64 {
				if c, ok := brand[i][name]; ok {
					return channels(t, c)
				}
				return channels(t, ours[i][name])
			}
			enough := func(what string, text, under [3]float64) {
				if r := ratio(text, under); r < 4.5 {
					t.Errorf("%s, %s: %s has a contrast of %.2f", name, look, what, r)
				}
			}
			accent, on := color("accent"), color("on-accent")
			for _, under := range []string{"ground", "sheet", "sunk", "ok-soft", "warn-soft", "bad-soft", "busy-soft"} {
				enough("a link on "+under, accent, color(under))
			}
			enough("a link in a row under the mouse", accent, over(color("ground"), accent, .05))
			enough("the main button", on, accent)
			enough("the main button under the mouse", on, over(accent, [3]float64{}, .12))
			enough("a chosen line", color("ink"), color("accent-soft"))
			enough("the small text of a chosen line", color("ink-2"), color("accent-soft"))
		}
	}
	check("our own color", ours)
	for n := range 1 << 12 {
		name := fmt.Sprintf("%x%[1]x%x%[2]x%x%[3]x", n>>8, n>>4&15, n&15)
		w := httptest.NewRecorder()
		ServeColor(w, httptest.NewRequest("GET", "/", nil), name+".css")
		if w.Code != 200 {
			t.Fatalf("%s: %d", name, w.Code)
		}
		if check(name, looks(t, w.Body.String())); t.Failed() {
			return // one is enough to look at
		}
	}
}

func TestColor(t *testing.T) {
	get := func(file string) *http.Response {
		w := httptest.NewRecorder()
		ServeColor(w, httptest.NewRequest("GET", "/", nil), file)
		return w.Result()
	}
	sheet := func(color string) []map[string]string {
		w := httptest.NewRecorder()
		ServeColor(w, httptest.NewRequest("GET", "/", nil), color+".css")
		return looks(t, w.Body.String())
	}
	if r := get("00ecb2.css"); r.StatusCode != 200 || r.Header.Get("Content-Type") != "text/css; charset=utf-8" || r.Header.Get("Cache-Control") != "public, max-age=86400" {
		t.Errorf("%d %v", r.StatusCode, r.Header)
	}
	for _, file := range []string{"", ".css", "00ecb2", "0ecb2.css", "0000ecb2.css", "00ecbg.css", "00ecb2.css ", " 0ecb2.css", "+0ecb2.css", "00ecb2.css.css", "#00ecb2.css", "00ecb2.CSS", "00ecb2}.css", "0_ecb2.css"} {
		if r := get(file); r.StatusCode != 404 || r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%q: %d %q", file, r.StatusCode, r.Header.Get("Cache-Control"))
		}
	}
	// What can be read stays as the provider chose it.
	if got := sheet("0A6757"); got[0]["accent"] != "#0a6757" || got[1]["accent"] == "#0a6757" {
		t.Errorf("a dark color: %v", got)
	}
	if got := sheet("56c9b1"); got[0]["accent"] == "#56c9b1" || got[1]["accent"] != "#56c9b1" || got[2]["accent"] != "#56c9b1" {
		t.Errorf("a light color: %v", got)
	}
	for color, want := range map[string]string{
		"#00ECB2": "/portal/look/00ecb2.css", "00ecb2": "/portal/look/00ecb2.css",
		"": "", "red": "", "#fff": "", "../../api": "", "#00ecb2/": "",
	} {
		if got := ColorAddress(color); got != want {
			t.Errorf("%q: %q", color, got)
		}
	}
}
