package static

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// ColorFolder is where the colors of providers are served.
const ColorFolder = "/portal/look/"

var (
	colorFile = regexp.MustCompile(`^([0-9a-fA-F]{6})\.css$`)
	colorText = regexp.MustCompile(`^#?([0-9a-fA-F]{6})$`)
)

// ColorAddress returns the address of the stylesheet for the color of a
// provider, such as #00ecb2. It belongs behind the usual one. It is empty when
// the text is no color.
func ColorAddress(color string) string {
	m := colorText.FindStringSubmatch(color)
	if m == nil {
		return ""
	}
	return ColorFolder + strings.ToLower(m[1]) + ".css"
}

// ServeColor answers with the stylesheet for a color. Its name is the color. A
// browser keeps it for a day only, because the next version of the server may
// make something else of the same color.
func ServeColor(w http.ResponseWriter, _ *http.Request, file string) {
	m := colorFile.FindStringSubmatch(file)
	if m == nil {
		missing(w)
		return
	}
	n, _ := strconv.ParseUint(m[1], 16, 32)
	color := rgb{float64(n >> 16), float64(n >> 8 & 255), float64(n & 255)}
	w.Header().Set("Content-Type", types[".css"])
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = io.WriteString(w, ":root {"+light.with(color)+"}\n"+
		"@media (prefers-color-scheme: dark) { :root:not([data-look=\"light\"]) {"+dark.with(color)+"} }\n"+
		":root[data-look=\"dark\"] {"+dark.with(color)+"}\n")
}

type rgb [3]float64

func (c rgb) String() string { return fmt.Sprintf("#%02x%02x%02x", int(c[0]), int(c[1]), int(c[2])) }

// mix returns a color with a part of another one in it.
func (c rgb) mix(other rgb, part float64) rgb {
	for i := range c {
		c[i] = math.Round(c[i]*(1-part) + other[i]*part)
	}
	return c
}

// contrast is how well two colors can be told apart, from 1 to 21, as WCAG 2
// defines it.
func contrast(a, b rgb) float64 {
	x, y := a.light(), b.light()
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

func (c rgb) light() float64 {
	linear := func(v float64) float64 {
		if v /= 255; v > 0.04045 {
			return math.Pow((v+0.055)/1.055, 2.4)
		}
		return v / 12.92
	}
	return 0.2126*linear(c[0]) + 0.7152*linear(c[1]) + 0.0722*linear(c[2])
}

var black, white = rgb{}, rgb{255, 255, 255}

// readable is the contrast that text needs.
const readable = 4.5

// look has what a color has to fit to. The backgrounds are those of portal.css,
// and TestBrandContrast reads them there.
type look struct {
	ground, sheet rgb
	others        []rgb   // backgrounds of rows, buttons and notes
	towards       rgb     // where a color goes until it can be read
	soft          float64 // how much of it is in the background of a chosen line
}

var (
	light = look{
		ground: rgb{0xf1, 0xf2, 0xee}, sheet: rgb{0xfc, 0xfc, 0xfa}, towards: black, soft: .12,
		others: []rgb{{0xe7, 0xe9, 0xe3}, {0xdf, 0xee, 0xe0}, {0xf7, 0xea, 0xd3}, {0xf8, 0xe1, 0xdd}, {0xdf, 0xe8, 0xf5}},
	}
	dark = look{
		ground: rgb{0x12, 0x15, 0x14}, sheet: rgb{0x19, 0x1d, 0x1b}, towards: white, soft: .14,
		others: []rgb{{0x22, 0x27, 0x25}, {0x18, 0x30, 0x1f}, {0x38, 0x2a, 0x12}, {0x3d, 0x1f, 0x1b}, {0x1b, 0x2a, 0x3f}},
	}
)

// with changes a color as little as it needs, and returns it as the variables of
// the stylesheet.
func (l look) with(color rgb) string {
	accent := color
	for part := .01; part < 1 && !l.reads(accent); part += .01 {
		accent = color.mix(l.towards, part)
	}
	return fmt.Sprintf(" --accent: %s; --on-accent: %s; --accent-soft: %s ", accent, l.on(accent), l.sheet.mix(accent, l.soft))
}

func (l look) reads(accent rgb) bool {
	row := l.ground.mix(accent, .05) // under the mouse
	for _, under := range append([]rgb{l.ground, l.sheet, row}, l.others...) {
		if contrast(accent, under) < readable {
			return false
		}
	}
	return true
}

// on is the color of text on the accent: white on a dark one, and nearly black
// with a touch of it on a light one.
func (l look) on(accent rgb) rgb {
	if contrast(white, accent) >= readable {
		return white
	}
	return accent.mix(black, .88)
}
