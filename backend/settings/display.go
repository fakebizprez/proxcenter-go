package settings

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// basemap is where the maps get their tiles.
type basemap struct {
	Provider    string `json:"provider"`
	LightURL    string `json:"lightUrl"`
	DarkURL     string `json:"darkUrl"`
	Attribution string `json:"attribution"` // HTML, see attribution
}

func readBasemap(raw any) basemap {
	row, _ := raw.(map[string]any)
	text := func(key string) string { s, _ := row[key].(string); return schema.Trim(s) }
	m := basemap{"osm", text("lightUrl"), text("darkUrl"), attribution(text("attribution"))}
	if row["provider"] == "custom" {
		m.Provider = "custom"
	}
	return m
}

// js is the class of characters \s stands for in JavaScript.
const js = `\t\n\v\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

var (
	link      = regexp.MustCompile(`(?s)<[aA][` + js + `]([^>]*)>(.*?)</[aA][` + js + `]*>`)
	href      = regexp.MustCompile(`(?:^|[` + js + `])[hH][rR][eE][fF][` + js + `]*=[` + js + `]*(?:"([^"]*)"|'([^']*)'|([^` + js + `"'>]+))`)
	newTab    = regexp.MustCompile(`(?:^|[` + js + `])[tT][aA][rR][gG][eE][tT][` + js + `]*=[` + js + `]*["']?_[bB][lL][aA][nN][kK]\b`)
	webScheme = regexp.MustCompile(`^[hH][tT][tT][pP][sS]?://`)
)

// attribution makes text safe to draw as HTML: a link to a web page stays a
// link, and all other markup becomes text.
func attribution(raw string) string {
	escape := func(s string) string { return strings.ReplaceAll(s, "<", "&lt;") }
	var out strings.Builder
	last := 0
	for _, m := range link.FindAllStringSubmatchIndex(raw, -1) {
		attributes, label := raw[m[2]:m[3]], raw[m[4]:m[5]]
		to, ok := webLink(attributes)
		if !ok {
			continue
		}
		target := ""
		if newTab.MatchString(attributes) {
			target = ` target="_blank" rel="noopener noreferrer"`
		}
		fmt.Fprintf(&out, `%s<a href="%s"%s>%s</a>`, escape(raw[last:m[0]]), strings.ReplaceAll(to, `"`, "&quot;"), target, escape(label))
		last = m[1]
	}
	return out.String() + escape(raw[last:])
}

func webLink(attributes string) (string, bool) {
	m := href.FindStringSubmatch(attributes)
	if m == nil {
		return "", false
	}
	to := schema.Trim(m[1] + m[2] + m[3])
	scheme := webScheme.FindString(to)
	if scheme == "" {
		return "", false
	}
	// Only the host decides whether it is an address at all.
	host, _, _ := strings.Cut(strings.NewReplacer("/", "\n", `\`, "\n", "?", "\n", "#", "\n").Replace(strings.TrimLeft(to[len(scheme):], `/\`)), "\n")
	u, err := url.Parse("http://" + host)
	if err != nil || u.Hostname() == "" || strings.ContainsAny(u.Hostname(), "<>^|") {
		return "", false
	}
	port, err := strconv.Atoi(cmp.Or(u.Port(), "0"))
	return to, err == nil && port <= 65535
}

func getMap(c *api.Call) error {
	saved, _, err := Get(c.Context(), c.DB, "map", c.Caller.Tenant)
	if err != nil {
		return err
	}
	err = c.CanGlobally(Permission)
	var refused *api.Refusal
	if err != nil && !errors.As(err, &refused) {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		data
		CanEdit bool `json:"canEdit"`
	}{data{readBasemap(saved)}, err == nil})
}

func putMap(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	body, _ := Body(c)
	fields, ok := body.(map[string]any)
	if !ok {
		return bad("Expected an object of basemap settings")
	}
	if s, _ := fields["attribution"].(string); Len(s) > 2000 {
		return bad("The attribution is limited to 2000 characters")
	}
	m := readBasemap(fields)
	template := func(s string) bool {
		return strings.Contains(s, "{z}") && strings.Contains(s, "{x}") && strings.Contains(s, "{y}")
	}
	if m.Provider == "custom" {
		if !template(m.LightURL) {
			return bad("The light tile URL must contain {z}, {x} and {y}")
		}
		if m.DarkURL != "" && !template(m.DarkURL) {
			return bad("The dark tile URL must contain {z}, {x} and {y}")
		}
	}
	if err := Set(c.Context(), c.DB, "map", c.Caller.Tenant, m); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{m})
}

// report is the layout of PDF reports.
type report struct {
	PageSize        string  `json:"pageSize"`
	Orientation     string  `json:"orientation"`
	FontFamily      string  `json:"fontFamily"`
	BaseFontSize    float64 `json:"baseFontSize"`
	PrimaryColor    string  `json:"primaryColor"`
	ShowLogo        bool    `json:"showLogo"`
	CoverSubtitle   string  `json:"coverSubtitle"`
	CoverNote       string  `json:"coverNote"`
	HeaderText      string  `json:"headerText"`
	FooterText      string  `json:"footerText"`
	ShowPageNumbers bool    `json:"showPageNumbers"`
	CustomCSS       string  `json:"customCss"`
}

// readReport takes what is usable from a stored or sent layout. An unknown
// choice or a missing text gets its default.
func readReport(raw any) report {
	in, _ := raw.(map[string]any)
	pick := func(key string, choices ...string) string {
		if s, _ := in[key].(string); slices.Contains(choices, s) {
			return s
		}
		return choices[0]
	}
	text := func(key string, limit int, missing string) string {
		s, ok := in[key].(string)
		if !ok {
			return missing
		}
		runes := []rune(schema.Trim(s))
		return string(runes[:min(limit, len(runes))])
	}
	yes := func(key string) bool { v, ok := in[key].(bool); return v || !ok }
	css, _ := in["customCss"].(string)
	r := report{
		PageSize: pick("pageSize", "A4", "Letter"), Orientation: pick("orientation", "portrait", "landscape"), FontFamily: pick("fontFamily", "sans", "serif", "dejavu"),
		BaseFontSize: 10, ShowLogo: yes("showLogo"), CoverSubtitle: text("coverSubtitle", 120, ""), CoverNote: text("coverNote", 600, ""),
		HeaderText: text("headerText", 200, "{app}  |  {report}"), FooterText: text("footerText", 120, "Confidential"), ShowPageNumbers: yes("showPageNumbers"),
		CustomCSS: strings.ReplaceAll(css, "\x00", ""),
	}
	r.PrimaryColor, _ = HexColor(in["primaryColor"])
	if n := number(in["baseFontSize"]); n == 9 || n == 11 {
		r.BaseFontSize = n
	}
	return r
}

// number is Number(v) in JavaScript for the values a font size comes in.
func number(v any) float64 {
	switch v := v.(type) {
	case float64:
		return v
	case string:
		if n, err := strconv.ParseFloat(schema.Trim(v), 64); err == nil {
			return n
		}
	case []any:
		if len(v) == 1 {
			return number(v[0])
		}
	}
	return math.NaN()
}

var hexColor = regexp.MustCompile(`^#?(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)

// HexColor returns a color with its "#", or false for anything else.
func HexColor(v any) (string, bool) {
	s, _ := v.(string)
	s = schema.Trim(s)
	if !hexColor.MatchString(s) {
		return "", false
	}
	return "#" + strings.TrimPrefix(s, "#"), true
}

const maxCSS = 32 << 10

var (
	cssEnd    = regexp.MustCompile(`<[` + js + `]*/[` + js + `]*[sS][tT][yY][lL][eE]`)
	cssImport = regexp.MustCompile(`(?i)@import\b`)
	cssURL    = regexp.MustCompile(`(?i)\b(?:url|image|image-set|src|attr)\([` + js + `]*['"]?[` + js + `]*([^'")` + js + `]*)`)
)

// checkCSS refuses a stylesheet that could leave its place in the page or make
// the renderer fetch something.
func checkCSS(css string) (code, message string) {
	switch {
	case len(css) > maxCSS:
		return "tooLarge", "Custom CSS exceeds 32 KB"
	case strings.Contains(css, `\`):
		return "backslash", "Backslash escapes are not allowed in custom CSS, type the character directly"
	case cssEnd.MatchString(css):
		return "styleClose", "Custom CSS must not contain </style>"
	case cssImport.MatchString(css):
		return "import", "@import is not allowed in custom CSS"
	}
	for _, m := range cssURL.FindAllStringSubmatch(css, -1) {
		if !strings.HasPrefix(strings.ToLower(m[1]), "data:") {
			return "remoteUrl", "url() in custom CSS may only reference data: URIs"
		}
	}
	return "", ""
}

func getReport(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	saved, _, err := Get(c.Context(), c.DB, "reports_template", c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, readReport(saved))
}

func putReport(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	body, _ := Body(c)
	switch body.(type) {
	case map[string]any, []any:
	default:
		return api.Refuse(http.StatusBadRequest, "Invalid request body")
	}
	r := readReport(body)
	if code, message := checkCSS(r.CustomCSS); code != "" {
		return &api.Refusal{Status: http.StatusBadRequest, Body: struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}{message, code}}
	}
	if err := Set(c.Context(), c.DB, "reports_template", c.Caller.Tenant, r); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		success
		report
	}{success{true}, r})
}

// appearance checks the looks a user can choose for themselves. A value it
// does not know is left out.
var appearance = map[string]func(any) (any, bool){
	"mode":               oneOf("light", "dark", "system"),
	"skin":               oneOf("default", "bordered"),
	"semiDark":           func(v any) (any, bool) { _, ok := v.(bool); return v, ok },
	"layout":             oneOf("vertical", "collapsed", "horizontal", "hidden"),
	"navbarContentWidth": oneOf("compact", "wide"),
	"contentWidth":       oneOf("compact", "wide"),
	"footerContentWidth": oneOf("compact", "wide"),
	"primaryColor": func(v any) (any, bool) {
		s, _ := v.(string)
		return v, fullColor.MatchString(s)
	},
	"globalTheme": oneOf("default", "glassmorphism", "neumorphism", "cyberpunk", "minimal", "corporate", "terminal", "rounded", "proxmoxClassic",
		"highContrast", "nord", "dracula", "oneDark"),
	"lightBackground": oneOf("neutral", "pure", "warm", "cool", "sepia", "paper", "mint", "lavender"),
	"density":         oneOf("compact", "comfortable", "spacious"),
	"customBorderRadius": func(v any) (any, bool) {
		if v == nil {
			return nil, true
		}
		return between(0, 24)(v)
	},
	"blurIntensity": between(0, 24),
	"fontSize":      between(12, 18),
	"uiScale":       between(80, 120),
	"refreshInterval": func(v any) (any, bool) {
		n, ok := v.(float64)
		return v, ok && slices.Contains([]float64{0, 5, 10, 30, 60, 300}, n)
	},
	"inventoryTagStyle": oneOf("auto", "full", "circle", "dense", "none"),
}

var fullColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func oneOf(words ...string) func(any) (any, bool) {
	return func(v any) (any, bool) {
		s, ok := v.(string)
		return v, ok && slices.Contains(words, s)
	}
}

func between(low, high float64) func(any) (any, bool) {
	return func(v any) (any, bool) {
		n, ok := v.(float64)
		n = math.Floor(n + 0.5) // as JavaScript rounds
		return n, ok && n >= low && n <= high
	}
}

func readAppearance(raw any) map[string]any {
	in, _ := raw.(map[string]any)
	out := map[string]any{}
	for key, v := range in {
		if check := appearance[key]; check != nil {
			if v, ok := check(v); ok {
				out[key] = v
			}
		}
	}
	return out
}

func loadAppearance(c *api.Call, db Querier, lock string) (map[string]any, bool, error) {
	var raw []byte
	err := db.QueryRow(c.Context(), `SELECT appearance FROM user_preferences WHERE tenant_id = $1 AND user_id = $2`+lock, c.Caller.Tenant, c.Caller.UserID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return map[string]any{}, false, nil
	}
	var v any
	if err == nil {
		err = json.Unmarshal(raw, &v)
	}
	if err != nil {
		return nil, false, fmt.Errorf("read the appearance of a user: %w", err)
	}
	return readAppearance(v), true, nil
}

type stored struct {
	data
	Stored bool `json:"stored"`
}

func getAppearance(c *api.Call) error {
	saved, ok, err := loadAppearance(c, c.DB, "")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, stored{data{saved}, ok})
}

func putAppearance(c *api.Call) error {
	body, _ := Body(c)
	fields, ok := body.(map[string]any)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "Expected an object of appearance settings")
	}
	var merged map[string]any
	err := c.Tx(func(tx pgx.Tx) error {
		var err error
		if merged, _, err = loadAppearance(c, tx, " FOR UPDATE"); err != nil {
			return err
		}
		Spread(merged, readAppearance(fields))
		raw, err := json.Marshal(merged)
		if err != nil {
			return err
		}
		_, err = tx.Exec(c.Context(), `INSERT INTO user_preferences (tenant_id, user_id, appearance, updated_at) VALUES ($1, $2, $3::text::jsonb, $4)
			ON CONFLICT (tenant_id, user_id) DO UPDATE SET appearance = excluded.appearance, updated_at = excluded.updated_at`,
			c.Caller.Tenant, c.Caller.UserID, string(raw), time.Now().UTC().Truncate(time.Millisecond))
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, stored{data{merged}, true})
}

// Len is the length of text in JavaScript, in UTF-16 units.
func Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xffff {
			n++
		}
	}
	return n
}
