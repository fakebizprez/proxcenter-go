package harness

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{
		"settings-tenant": tenantSettings(), "settings-display": displaySettings(), "settings-provider": providerSettings(),
		"branding": branding(), "login-background": loginBackground(), "broadcast": broadcasts(), "settings-paid": paidSettings(),
	} {
		scenarios[name] = steps
	}
}

// licensed holds the scenarios of routes that Node serves only with a license.
// Their Node asks a stand-in that says every feature is paid for and knows
// nothing else.
var licensed = map[string][]Step{
	"settings-ai": aiSettings(), "syslog": syslogSettings(), "platform": platformStatus(),
}

func licensedLab(t *testing.T) *Lab {
	lab := NewLab(t)
	orchestrator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/v1/license/status" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"licensed":true,"expired":false,"edition":"enterprise_plus","features":[],"options":[]}`))
	}))
	t.Cleanup(orchestrator.Close)
	if machine, err := os.Hostname(); err == nil {
		lab.Mask = []string{machine, "<machine>"}
	}
	// Without a way out, asking for a new version does not depend on GitHub.
	lab.Settings = map[string]string{"ORCHESTRATOR_URL": orchestrator.URL, "PROXCENTER_OFFLINE": "true"}
	return lab
}

// Record one with: go test ./harness -run TestLicensedRecord -record syslog
func TestLicensedRecord(t *testing.T) {
	steps, ok := licensed[*record]
	if !ok {
		t.Skip("nothing to record")
	}
	Record(t, *record, steps, Observe(t, licensedLab(t).Start(t, "node", nil), steps))
}

func TestLicensedHarness(t *testing.T) {
	t.Parallel()
	lab := licensedLab(t)
	for name, steps := range licensed {
		t.Run("go matches node in "+name, func(t *testing.T) {
			t.Parallel()
			report(t, Compare(t, name, steps, Observe(t, lab.Start(t, "go", goServer), steps), true))
		})
	}
}

// person is a user with one role in one tenant. All have the password of the
// administrator.
type person struct{ name, tenant, role, scope, target string }

var (
	sysop  = person{"sysop", "default", "role_settings", "global", ""}        // may change settings, and is no super admin
	viewer = person{"viewer", "default", "role_viewer", "global", ""}         // may not
	scoped = person{"scoped", "default", "role_settings", "connection", "c1"} // may, on one connection only
	msp    = person{"msp", "acme", "role_tenant_admin", "global", ""}         // runs a tenant with its own clusters
	iaas   = person{"iaas", "cloud", "role_tenant_admin", "global", ""}       // runs a tenant with virtual datacenters
)

// people sets up the administrator and signs everyone in.
func people(others ...person) []Step {
	steps := []Step{{Name: "first administrator", Method: "POST", Path: "/api/v1/auth/setup", JSON: obj{"email": "admin@example.test", "password": password, "name": "Admin"}, Status: 200}}
	enter := func(name string, before func(testing.TB, *Side)) {
		signs := signIn(name, name+"@example.test")[:2]
		signs[0].Before = before
		steps = append(steps, signs...)
	}
	enter("admin", func(t testing.TB, s *Side) {
		sql(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now()), ('cloud', 'cloud', 'Cloud', 'iaas', now(), now())`)(t, s)
		sql(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('role_settings', 'Settings', false, now(), now())`)(t, s)
		sql(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('role_settings', 'admin.settings')`)(t, s)
		for _, p := range others {
			sql(`INSERT INTO users (id, tenant_id, email, password, name, role, created_at, updated_at) SELECT 'user-' || $1::text, $2::text, $1::text || '@example.test', password, $1::text, 'viewer', now(), now() FROM users WHERE email = 'admin@example.test'`, p.name, p.tenant)(t, s)
			sql(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('user-' || $1::text, $2::text, true, now())`, p.name, p.tenant)(t, s)
			sql(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('grant-' || $1::text, 'user-' || $1::text, $2::text, $3::text, nullif($4::text, ''), $5::text, now())`, p.name, p.role, p.scope, p.target, p.tenant)(t, s)
		}
	})
	for _, p := range others {
		enter(p.name, nil)
	}
	return steps
}

func get(name, as, path string, status int) Step {
	return Step{Name: name, As: as, Method: "GET", Path: path, Status: status}
}

func send(name, as, method, path string, body any, status int) Step {
	return Step{Name: name, As: as, Method: method, Path: path, JSON: body, Status: status}
}

func raw(name, as, method, path, body string, status int) Step {
	return Step{Name: name, As: as, Method: method, Path: path, Raw: body, Status: status}
}

func (s Step) means(place, reason string) Step {
	intended := map[string]string{place: reason}
	for k, v := range s.Intended {
		intended[k] = v
	}
	s.Intended = intended
	return s
}

func (s Step) after(f func(testing.TB, *Side)) Step { s.Before = f; return s }

func lost(s Step) Step { s.Name, s.NoDatabase = s.Name+", database lost", true; return s }

// hidden marks an error whose text Go keeps to itself.
func hidden(s Step) Step {
	return s.means("body.error", "Node shows the text of its own database or JSON library. Go says less.")
}

// hiddenWrite also covers the audit row, which holds the same text.
func hiddenWrite(s Step) Step {
	return hidden(s).means("database.audit_logs.added.0.error_message", "Follows from the answer.")
}

// bare marks a failure outside the part of Node's route that words errors.
func bare(s Step) Step {
	const why = "Node sends an empty answer when the check of the caller fails. Go says that the server failed."
	return s.means("body", why).means("headers.Content-Type", why)
}

// sessionless marks a route for which Node never looks at the session itself.
func sessionless(s Step) Step {
	const why = "Node only reads the cookie, so a revoked session still gets an answer. Go checks the session."
	return s.means("status", why).means("body", why)
}

const unsure = "Node keeps the failure to itself and shows no banner. Go cannot tell who asks without the database, and says so."

// refusals asks for a route without the right to it.
func refusals(method, path string, body any, who ...string) []Step {
	steps := []Step{send(method+" "+path+" as a visitor", "", method, path, body, 401)}
	for _, name := range who {
		steps = append(steps, send(method+" "+path+" as "+name, name, method, path, body, 403))
	}
	return steps
}

func join(parts ...[]Step) []Step {
	var out []Step
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

const settingsPath = "/api/v1/settings/"

func tenantSettings() []Step {
	const green, thresholds = settingsPath + "green", settingsPath + "alerts/thresholds"
	return join(people(sysop, viewer, scoped, msp),
		refusals("GET", green, nil, "viewer", "scoped"),
		refusals("PUT", green, obj{"pue": 1.2}, "viewer", "scoped"),
		[]Step{
			get("green defaults", "sysop", green, 200),
			send("change green", "sysop", "PUT", green, obj{"pue": 1.25, "currency": "USD", "extra": obj{"a": 1e3}, "display": nil}, 200),
			get("changed green", "admin", green, 200),
			get("a tenant inherits green", "msp", green, 200),
			send("a tenant changes its green", "msp", "PUT", green, obj{"pue": 2}, 200),
			get("the green of the tenant", "msp", green, 200),
			get("the green of the provider stays", "sysop", green, 200),
			raw("green from a list", "sysop", "PUT", green, `["x", 2]`, 200),
			raw("green from null", "sysop", "PUT", green, `null`, 200),
			hiddenWrite(raw("green from broken JSON", "sysop", "PUT", green, `{"pue":`, 500)),
			withToken(get("green with an API token", "sysop", green, 401)),
			hidden(lost(get("green", "sysop", green, 500))),
			hidden(lost(send("change green", "sysop", "PUT", green, obj{"pue": 1}, 500))),
		},
		refusals("GET", thresholds, nil, "viewer", "scoped"),
		refusals("PUT", thresholds, obj{"cpu_warning": 1}, "viewer", "scoped"),
		[]Step{
			get("threshold defaults", "sysop", thresholds, 200),
			send("change thresholds", "sysop", "PUT", thresholds, obj{"cpu_warning": 70.5, "cpu_critical": "95", "memory_warning": nil, "snapshot_exclude_pattern": "  (?i)replica ", "backup_coverage_grace_hours": 12.9,
				"backup_coverage_exclude_tag": " No-Backup2 ", "sflow_telemetry_timeout_seconds": -4, "ceph_noout_max_hours": 3.7, "metrics_retention_days": 9999, "ceph_metrics_retention_days": 0, "unknown": 1}, 200),
			get("changed thresholds", "sysop", thresholds, 200),
			send("thresholds out of bounds", "sysop", "PUT", thresholds, obj{"backup_coverage_grace_hours": 1e9, "backup_coverage_exclude_tag": "not a tag", "snapshot_exclude_pattern": 5, "ceph_noout_orphan_minutes": -0.5}, 200),
			get("a tenant inherits thresholds", "msp", thresholds, 200),
			send("a tenant changes its thresholds", "msp", "PUT", thresholds, obj{"cpu_warning": 1}, 200),
			raw("thresholds from null", "sysop", "PUT", thresholds, `null`, 200),
			raw("thresholds from text", "sysop", "PUT", thresholds, `"x"`, 200),
			hiddenWrite(raw("thresholds from broken JSON", "sysop", "PUT", thresholds, `{`, 500)),
			hidden(lost(get("thresholds", "sysop", thresholds, 500))),
		},
	)
}

func displaySettings() []Step {
	const basemap, report, appearance = settingsPath + "map", settingsPath + "reports-template", settingsPath + "appearance"
	tiles := "https://tiles.example.test/{z}/{x}/{y}.png"
	return join(people(sysop, viewer, scoped, msp),
		refusals("PUT", basemap, obj{"provider": "osm"}, "viewer", "scoped"),
		[]Step{
			get("map as a visitor", "", basemap, 401),
			get("map for a viewer", "viewer", basemap, 200),
			get("map for a grant on one connection", "scoped", basemap, 200),
			get("map", "sysop", basemap, 200),
			send("custom map", "sysop", "PUT", basemap, obj{"provider": "custom", "lightUrl": " " + tiles + " ", "darkUrl": "", "attribution": `<b>x</b> &copy; <a href='https://e.test/a?b="c"' target="_blank">E</a> <a href="javascript:alert(1)">no</a>`}, 200),
			get("custom map for a viewer", "viewer", basemap, 200),
			get("a tenant inherits the map", "msp", basemap, 200),
			send("a tenant changes its map", "msp", "PUT", basemap, obj{"provider": "osm"}, 200),
			send("map without placeholders", "sysop", "PUT", basemap, obj{"provider": "custom", "lightUrl": "https://e.test/a.png"}, 400),
			send("dark map without placeholders", "sysop", "PUT", basemap, obj{"provider": "custom", "lightUrl": tiles, "darkUrl": "https://e.test/a.png"}, 400),
			send("map with a long attribution", "sysop", "PUT", basemap, obj{"attribution": strings.Repeat("a", 2001)}, 400),
			raw("map from a list", "sysop", "PUT", basemap, `[]`, 400),
			raw("map from broken JSON", "sysop", "PUT", basemap, `{`, 400),
			hidden(lost(get("map", "sysop", basemap, 500))),
		},
		refusals("GET", report, nil, "viewer", "scoped"),
		refusals("PUT", report, obj{"pageSize": "A4"}, "viewer", "scoped"),
		[]Step{
			get("report layout", "sysop", report, 200),
			send("change the report layout", "sysop", "PUT", report, obj{"pageSize": "Letter", "orientation": "sideways", "fontFamily": "serif", "baseFontSize": "11", "primaryColor": "00ecb2", "showLogo": false,
				"coverSubtitle": " " + strings.Repeat("é", 130), "footerText": "", "headerText": 5, "customCss": "h1 { color: red }", "other": 1}, 200),
			get("changed report layout", "sysop", report, 200),
			get("a tenant inherits the report layout", "msp", report, 200),
			send("report layout with an import", "sysop", "PUT", report, obj{"customCss": "@import 'x'"}, 400),
			send("report layout with a remote address", "sysop", "PUT", report, obj{"customCss": "a{background:url(https://e.test/x)}"}, 400),
			send("report layout with a backslash", "sysop", "PUT", report, obj{"customCss": `a\62`}, 400),
			send("report layout that ends the style", "sysop", "PUT", report, obj{"customCss": "</style>"}, 400),
			send("report layout too large", "sysop", "PUT", report, obj{"customCss": strings.Repeat("a", 32769)}, 400),
			raw("report layout from text", "sysop", "PUT", report, `"x"`, 400),
			raw("report layout from a list", "sysop", "PUT", report, `[]`, 200),
			hidden(lost(get("report layout", "sysop", report, 500))),
		},
		[]Step{
			get("appearance as a visitor", "", appearance, 401),
			send("change the appearance as a visitor", "", "PUT", appearance, obj{"mode": "dark"}, 401),
			get("no appearance yet", "viewer", appearance, 200),
			send("save an appearance", "viewer", "PUT", appearance, obj{"mode": "dark", "primaryColor": "#00ECB2", "skin": "odd", "customBorderRadius": nil, "fontSize": 13.5, "blurIntensity": 99, "loginBackground": "x", "globalTheme": "nord", "semiDark": "yes"}, 200),
			send("save more of it", "viewer", "PUT", appearance, obj{"mode": "light", "refreshInterval": 30}, 200),
			get("saved appearance", "viewer", appearance, 200),
			get("the appearance of another user", "sysop", appearance, 200),
			raw("appearance from a list", "viewer", "PUT", appearance, `[]`, 400),
			raw("appearance from broken JSON", "viewer", "PUT", appearance, `{`, 400),
			hidden(lost(get("appearance", "viewer", appearance, 500))),
		},
	)
}

func providerSettings() []Step {
	const restore, moves, usage = settingsPath + "guest-file-restore", settingsPath + "vdc-moves", settingsPath + "vdc-usage-history"
	return join(people(sysop, viewer, scoped, msp),
		refusals("PUT", restore, obj{"agentEnabled": false}, "viewer", "scoped", "sysop", "msp"),
		[]Step{
			get("file restore as a visitor", "", restore, 401),
			get("file restore for a viewer", "viewer", restore, 200),
			send("change file restore", "admin", "PUT", restore, obj{"agentEnabled": false, "agentMaxBytes": 2097152, "defaultConflict": "skip", "spoolDir": " /var/spool/x ", "extra": 1}, 200),
			get("changed file restore for a tenant", "msp", restore, 200),
			send("bad file restore", "admin", "PUT", restore, obj{"agentEnabled": "no", "agentMaxBytes": 5, "agentParallelWrites": 1.5, "defaultConflict": "x", "restoredPrefix": "a/b", "defaultCustomDirLinux": "tmp", "defaultCustomDirWindows": "", "spoolDir": "rel", "sshConnectTimeoutSec": 500}, 400),
			raw("file restore from null", "admin", "PUT", restore, `null`, 400),
			raw("file restore from broken JSON", "admin", "PUT", restore, `{`, 400),
			hidden(lost(get("file restore", "viewer", restore, 500))),
		},
		refusals("GET", moves, nil, "viewer", "scoped", "msp"),
		refusals("PUT", moves, obj{"tenantSelfService": false}, "viewer", "scoped", "msp"),
		[]Step{
			get("moves", "sysop", moves, 200),
			send("change moves", "sysop", "PUT", moves, obj{"tenantSelfService": false, "maxConcurrentPerTenant": 3}, 200),
			get("changed moves", "sysop", moves, 200),
			send("bad moves", "sysop", "PUT", moves, obj{"maxConcurrentPerTenant": 11, "bwlimitMiBps": -1}, 400),
			raw("moves from broken JSON", "sysop", "PUT", moves, `{`, 400),
			get("damaged moves", "sysop", moves, 200).after(sql(`UPDATE settings SET value = '{"maxConcurrentPerTenant": "x"}' WHERE key = 'vdc.moves'`)),
			bare(lost(get("moves", "sysop", moves, 500))),
		},
		refusals("GET", usage, nil, "viewer", "scoped", "msp"),
		refusals("PUT", usage, obj{"enabled": false}, "viewer", "scoped", "msp"),
		[]Step{
			get("usage history", "sysop", usage, 200).after(func(t testing.TB, s *Side) {
				// Held by another process for an hour, so that Node's own sampler waits.
				sql(`INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('vdc-usage-sampler', 'harness', now() AT TIME ZONE 'UTC' + interval '1 hour') ON CONFLICT (name) DO UPDATE SET holder = 'harness', expires_at = excluded.expires_at`)(t, s)
				sql(`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at) VALUES ('s1', 'v1', 'V', 'cloud', 'Cloud', 'c1', 'p', '2026-01-02T03:04:05.678Z'), ('s2', 'v1', 'V', 'cloud', 'Cloud', 'c1', 'p', '2026-01-01T00:00:00Z')`)(t, s)
			}),
			send("change the usage history", "sysop", "PUT", usage, obj{"intervalMinutes": 5}, 200),
			send("bad usage history", "sysop", "PUT", usage, obj{"enabled": 1, "intervalMinutes": 0, "retentionDays": "x"}, 400),
			raw("usage history from broken JSON", "sysop", "PUT", usage, `{`, 400),
			bare(lost(get("usage history", "sysop", usage, 500))),
		},
	)
}

// picture is a PNG with a few colors.
func picture(width, height int) string {
	m := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			m.SetNRGBA(x, y, color.NRGBA{uint8(255 * x / width), uint8(255 * y / height), 128, 255})
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, m)
	return b.String()
}

const drawing = `<svg xmlns="http://www.w3.org/2000/svg" width="40" height="20"><rect width="40" height="20" fill="red"/></svg>`

// upload sends a file the way a form does.
func upload(name, as, path, filename, mime, content, kind string, status int) Step {
	const edge = "harness-boundary"
	body := ""
	if filename != "" {
		body += fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: %s\r\n\r\n%s\r\n", edge, filename, mime, content)
	}
	if kind != "" {
		body += fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=\"type\"\r\n\r\n%s\r\n", edge, kind)
	}
	s := raw(name, as, "POST", path, body+"--"+edge+"--\r\n", status)
	s.Header = map[string]string{"Content-Type": "multipart/form-data; boundary=" + edge}
	return s
}

func dated(s Step) Step {
	return s.means("body.imageUrl", "The address holds the time of the upload or the answer, so no two runs agree. The tests in backend/branding check its form.")
}

func copied(s Step) Step {
	return s.means("database.uploaded_assets.added.0.data", "The PNG copy for emails has the same size, but Go scales and packs it with another library.")
}

// unlike marks fields of the uploaded pictures.
func (s Step) unlike(reason string, places ...string) Step {
	for _, place := range places {
		s = s.means("database.uploaded_assets."+place, reason)
	}
	return s
}

func branding() []Step {
	const path, logo, public, uploads = settingsPath + "branding", settingsPath + "branding/logo", settingsPath + "branding/public", settingsPath + "branding/uploads/"
	return join(people(sysop, viewer, scoped, msp),
		refusals("GET", path, nil, "viewer", "scoped", "sysop", "msp"),
		refusals("PUT", path, obj{"enabled": true}, "sysop", "msp"),
		[]Step{
			get("no branding for a visitor", "", public, 200),
			get("branding", "admin", path, 200),
			dated(copied(upload("upload a logo", "admin", logo, "My.Logo.PNG", "image/png", picture(600, 100), "logo", 200))),
			dated(upload("upload an icon", "admin", logo, "favicon", "image/x-icon", "not an icon", "favicon", 200)),
			upload("upload a logo as a user without the right", "sysop", logo, "a.png", "image/png", picture(2, 2), "logo", 403),
			upload("upload as a visitor", "", logo, "a.png", "image/png", picture(2, 2), "logo", 401),
			upload("upload without a file", "admin", logo, "", "", "", "logo", 400),
			upload("upload to another place", "admin", logo, "a.png", "image/png", picture(2, 2), "../x", 400),
			upload("upload a page", "admin", logo, "a.html", "text/html", "<p>", "logo", 400),
			hiddenWrite(send("upload that is not a form", "admin", "POST", logo, obj{"file": "x"}, 500)),
			send("change branding", "admin", "PUT", path, obj{"enabled": true, "appName": "Acme Cloud", "primaryColor": "00ecb2", "logoUrl": "/uploads/branding/logo.png?t=5&tenant=evil&scope=x", "faviconUrl": "https://cdn.example.test/i.ico",
				"loginHighlights": list{obj{"icon": "i", "text": "one", "more": 1}, "bad", obj{"icon": "i", "text": "2"}, obj{"icon": "i", "text": "3"}, obj{"icon": "i", "text": "4"}}, "docsUrl": 5, "showDocs": false}, 200),
			get("changed branding", "admin", path, 200),
			get("branding for a visitor", "", public, 200),
			get("branding for a tenant", "msp", public, 200),
			send("branding with a bad color", "admin", "PUT", path, obj{"primaryColor": "blue"}, 400),
			hiddenWrite(raw("branding from broken JSON", "admin", "PUT", path, `{`, 500)),
			get("logo", "", uploads+"logo.png", 200),
			get("logo under another ending", "", uploads+"logo.txt", 200),
			get("logo for a tenant", "msp", uploads+"logo.png?tenant=default&scope=acme", 200),
			get("logo of another tenant", "", uploads+"logo.png?tenant=acme", 404),
			get("no such logo", "", uploads+"loginLogo.png", 404),
			get("a path in the name", "", uploads+"..%2F..%2Fpackage.json", 404),
			dated(upload("upload a drawing", "admin", logo, "l.svg", "image/svg+xml", drawing, "logo", 200)).
				unlike("Go cannot draw SVG. It removes the copy for emails, as Node does for a picture it cannot read, and Node makes the copy when it next starts. TestUploadLogoRows checks the rows of Go.",
					"added.0.content_type", "added.0.data", "added.0.ext", "added.0.slot", "added.1", "removed.0.data"),
			dated(upload("upload a damaged logo", "admin", logo, "l.png", "image/png", "nonsense", "logo", 200)).
				unlike("Follows from the drawing: there is no copy left to remove, so the first row removed is the drawing itself.",
					"removed.0.content_type", "removed.0.data", "removed.0.ext", "removed.0.slot", "removed.1"),
			send("remove the logo as a user without the right", "sysop", "DELETE", logo, obj{"type": "logo"}, 403),
			send("remove from another place", "admin", "DELETE", logo, obj{"type": "logo-email"}, 400),
			send("remove the logo", "admin", "DELETE", logo, obj{"type": "logo"}, 200),
			send("remove the logo again", "admin", "DELETE", logo, obj{"type": "logo"}, 200),
			hiddenWrite(raw("remove from broken JSON", "admin", "DELETE", logo, `{`, 500)),
			hidden(lost(get("branding", "admin", path, 500))),
			lost(get("branding for a visitor", "", public, 200)),
			hidden(lost(get("logo", "", uploads+"logo.png", 500))),
		},
	)
}

func loginBackground() []Step {
	const path, serve, status = settingsPath + "login-background", settingsPath + "login-background/serve/", "/api/v1/app/status"
	return join(
		[]Step{get("app status before the first user", "", status, 200)},
		people(sysop, viewer, scoped, msp, iaas),
		[]Step{
			get("app status", "", status, 200),
			get("app status with a connection", "", status, 200).after(sql(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "createdAt", "updatedAt") VALUES ('c1', 'lab', 'pve', 'https://pve.example.test', '', 'default', now(), now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`)),
			get("app status for a tenant without one", "iaas", status, 200),
			get("app status with a virtual datacenter", "iaas", status, 200).after(sql(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled, created_at, updated_at) VALUES ('v1', 'cloud', 'c1', 'V', 'v', 'p', true, now(), now())`)),
			get("app status for a user without a tenant", "viewer", status, 200).after(sql(`DELETE FROM user_tenants WHERE user_id = 'user-viewer'`)),
			lost(get("app status", "", status, 200)),
			get("no background", "", path, 200).after(sql(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('user-viewer', 'default', true, now())`)),
			upload("upload a background as a visitor", "", path, "a.png", "image/png", picture(2, 2), "", 401),
			upload("upload a background as a viewer", "viewer", path, "a.png", "image/png", picture(2, 2), "", 403),
			upload("upload a background with a grant on one connection", "scoped", path, "a.png", "image/png", picture(2, 2), "", 403),
			dated(upload("upload a background", "sysop", path, "a.whatever", "image/jpeg", "jpeg bytes", "", 200)),
			dated(get("background", "", path, 200)),
			get("serve the background", "", serve+"background.jpg", 200),
			get("no background for a tenant", "msp", path, 200),
			get("a tenant cannot see that of another", "msp", serve+"background.jpg", 404),
			get("nor ask for it", "msp", serve+"background.jpg?tenant=default", 404),
			dated(upload("a tenant uploads its own", "msp", path, "a.gif", "image/gif", "gif bytes", "", 200)),
			get("serve that of the tenant", "msp", serve+"background.gif", 200),
			upload("upload no background", "sysop", path, "", "", "", "x", 400),
			upload("upload a drawing as background", "sysop", path, "a.svg", "image/svg+xml", drawing, "", 400),
			send("upload a background that is not a form", "sysop", "POST", path, obj{"a": 1}, 500),
			send("remove the background as a visitor", "", "DELETE", path, nil, 401),
			send("remove the background as a viewer", "viewer", "DELETE", path, nil, 403),
			send("remove the background with a grant on one connection", "scoped", "DELETE", path, nil, 403),
			send("remove the background", "sysop", "DELETE", path, nil, 200),
			send("remove it again", "sysop", "DELETE", path, nil, 200),
			get("that of the tenant stays", "msp", serve+"background.gif", 200),
			lost(get("background", "", path, 200)),
			hidden(lost(get("serve the background", "", serve+"background.jpg", 500))),
			hidden(lost(send("remove the background", "sysop", "DELETE", path, nil, 500))),
		},
	)
}

func broadcasts() []Step {
	const path, active = settingsPath + "broadcast", "/api/v1/broadcasts/active"
	banner := func(change obj) obj {
		b := obj{"message": " Maintenance tonight ", "bgColor": "#112233", "fgColor": "#ffffff", "targetKind": "all"}
		for k, v := range change {
			b[k] = v
		}
		return b
	}
	add := func(name string, change obj) Step { return send(name, "admin", "POST", path, banner(change), 201) }
	first := add("add a banner", nil)
	first.Save = map[string]string{"banner": "id"}
	return join(people(sysop, viewer, scoped, msp),
		refusals("GET", path, nil, "viewer", "scoped", "sysop", "msp"),
		refusals("POST", path, banner(nil), "viewer", "scoped", "sysop", "msp"),
		[]Step{
			get("no banners", "admin", path, 200),
			first,
			add("add a banner for a tenant", obj{"targetKind": "tenants", "targetIds": list{"acme"}, "dismissible": false}),
			add("add a banner for a role", obj{"targetKind": "roles", "targetIds": list{"viewer"}, "startsAt": "2026-01-01T00:00:00Z", "endsAt": "2099-01-01"}),
			add("add a banner for later", obj{"startsAt": "2098-02-03T04:05", "endsAt": ""}),
			add("add a banner that is off", obj{"enabled": false, "targetIds": list{"ignored"}}),
			send("a bad banner", "admin", "POST", path, obj{"message": " ", "bgColor": "red", "dismissible": 1, "startsAt": "2026-02-30", "endsAt": 5, "targetKind": "x", "targetIds": list{"", 1}}, 400),
			send("an empty banner", "admin", "POST", path, obj{}, 400),
			send("a banner for nobody", "admin", "POST", path, banner(obj{"targetKind": "roles", "startsAt": "2026-02-02", "endsAt": "2026-02-01"}), 400),
			send("a long banner", "admin", "POST", path, banner(obj{"message": strings.Repeat("m", 501), "startsAt": "soon"}), 400),
			raw("a banner from broken JSON", "admin", "POST", path, `{`, 400),
			raw("a banner from a list", "admin", "POST", path, `[]`, 400),
			get("banners", "admin", path, 200),
			get("banners for a visitor", "", active, 401),
			get("banners for the admin", "admin", active, 200),
			get("banners for a viewer", "viewer", active, 200),
			get("banners for a tenant", "msp", active, 200),
			lost(get("banners for a viewer", "viewer", active, 200)).means("status", unsure).means("body", unsure),
		},
		refusals("PUT", path+"/{{banner}}", banner(nil), "viewer", "sysop", "msp"),
		refusals("DELETE", path+"/{{banner}}", nil, "viewer", "sysop", "msp"),
		[]Step{
			send("change a banner", "admin", "PUT", path+"/{{banner}}", banner(obj{"message": strings.Repeat("é", 100), "enabled": false}), 200),
			send("change a banner badly", "admin", "PUT", path+"/{{banner}}", obj{"message": 5}, 400),
			raw("change a banner with broken JSON", "admin", "PUT", path+"/{{banner}}", `{`, 400),
			send("change a banner that is not there", "admin", "PUT", path+"/nope", banner(nil), 404),
			send("remove a banner", "admin", "DELETE", path+"/{{banner}}", nil, 200),
			send("remove it again", "admin", "DELETE", path+"/{{banner}}", nil, 404),
			bare(lost(get("banners", "admin", path, 500))),
		},
	)
}

// paidSettings shows that what Node refuses without a license is free in Go.
func paidSettings() []Step {
	free := func(s Step) Step {
		const why = "Go has no paid features. The routes are compared in the scenarios with a license."
		s.Status = 403
		s = s.means("status", why).means("body", why)
		if s.Method == "PUT" {
			s = s.means("database", why)
		}
		return s
	}
	return join(people(sysop), []Step{
		free(get("assistant", "sysop", settingsPath+"ai", 0)),
		free(send("change the assistant", "sysop", "PUT", settingsPath+"ai", obj{"enabled": true}, 0)),
		free(get("assistant actions", "sysop", settingsPath+"ai-actions", 0)),
		free(send("change the assistant actions", "sysop", "PUT", settingsPath+"ai-actions", obj{"enabled": true}, 0)),
		free(get("syslog", "admin", settingsPath+"syslog", 0)),
		free(send("change syslog", "admin", "PUT", settingsPath+"syslog", obj{"destinations": list{}}, 0)),
		free(send("test syslog", "admin", "POST", settingsPath+"syslog/test", obj{"name": "S", "host": "127.0.0.1", "port": 9, "transport": "udp"}, 0)),
		free(get("platform status", "sysop", "/api/v1/system/status", 0)),
		free(get("platform history", "sysop", "/api/v1/system/status/history", 0)),
	})
}

func aiSettings() []Step {
	const path, actions = settingsPath + "ai", settingsPath + "ai-actions"
	const mask = "••••••••"
	const unknown = "Node says there is no such page when it cannot tell what kind of tenant this is. Go refuses too, but reports the failure."
	refused := func(path string, body any) []Step {
		return join(refusals("GET", path, nil, "viewer", "scoped"), refusals("PUT", path, body, "viewer", "scoped"), []Step{
			get("GET "+path+" as iaas", "iaas", path, 404),
			send("PUT "+path+" as iaas", "iaas", "PUT", path, body, 404),
		})
	}
	return join(people(sysop, viewer, scoped, msp, iaas),
		refused(path, obj{"enabled": true}),
		[]Step{
			get("assistant defaults", "sysop", path, 200),
			send("save a key", "sysop", "PUT", path, obj{"enabled": true, "provider": "openai", "openaiKey": "sk-secret", "openaiKeySet": true, "anthropicKey": "", "openaiModel": "m"}, 200),
			get("the key is hidden", "sysop", path, 200),
			get("a tenant does not see the key", "msp", path, 200),
			send("keep the key", "sysop", "PUT", path, obj{"openaiKey": mask, "anthropicKey": 5}, 200),
			send("leave the key out", "sysop", "PUT", path, obj{"provider": "ollama"}, 200),
			send("a tenant saves the mask", "msp", "PUT", path, obj{"openaiKey": mask}, 200),
			get("which is no key", "msp", path, 200),
			send("clear the key", "sysop", "PUT", path, obj{"openaiKey": ""}, 200),
			send("a key from before they were sealed", "sysop", "PUT", path, obj{"anthropicKey": mask}, 200).after(sql(`UPDATE settings SET value = '{"anthropicKey": "clear"}' WHERE key = 'ai' AND tenant_id = 'default'`)),
			raw("assistant from a list", "sysop", "PUT", path, `[]`, 400),
			hiddenWrite(raw("assistant from broken JSON", "sysop", "PUT", path, `{`, 500)),
			lost(get("assistant", "sysop", path, 404)).means("status", unknown).means("body.error", unknown),
		},
		refused(actions, obj{"enabled": true}),
		[]Step{
			get("action defaults", "sysop", actions, 200),
			send("change actions", "sysop", "PUT", actions, obj{"enabled": true, "actions": obj{"start": true, "reboot": "yes", "odd": true}, "maxPerConversation": 99.5}, 200),
			get("changed actions", "sysop", actions, 200),
			get("a tenant inherits the actions", "msp", actions, 200),
			raw("actions from null", "sysop", "PUT", actions, `null`, 400),
			hiddenWrite(raw("actions from broken JSON", "sysop", "PUT", actions, `{`, 500)),
		},
	)
}

func syslogSettings() []Step {
	const path, test = settingsPath + "syslog", settingsPath + "syslog/test"
	const pid = "The line holds the process id, the time and an id of the message. Lines are compared in backend/syslog."
	udp := obj{"name": "SIEM", "host": "127.0.0.1", "port": 9, "transport": "udp"}
	with := func(change obj) obj {
		d := obj{}
		for k, v := range udp {
			d[k] = v
		}
		for k, v := range change {
			d[k] = v
		}
		return d
	}
	return join(people(sysop, viewer, scoped, msp),
		refusals("GET", path, nil, "viewer", "scoped", "sysop", "msp"),
		refusals("PUT", path, obj{"destinations": list{}}, "viewer", "scoped", "sysop", "msp"),
		refusals("POST", test, udp, "viewer", "scoped", "sysop", "msp"),
		[]Step{
			// Node's relay keeps a cursor, and would write it at a time of its own.
			get("no destinations", "admin", path, 200).after(sql(`INSERT INTO settings (key, tenant_id, value) VALUES ('syslog_orchestrator_cursor', 'default', '{"ts": "2026-01-01T00:00:00.000Z", "id": ""}')`)),
			send("save destinations that are off", "admin", "PUT", path, obj{"destinations": list{with(obj{"enabled": false}), with(obj{"id": " a ", "enabled": false, "transport": "tls", "tls": obj{"ca": "PEM"}, "hostname": "px-1", "categories": list{"auth", "vms"}, "format": "cef", "framing": "octet-counting", "facility": 4}),
				with(obj{"id": "a", "enabled": false, "tls": obj{"verify": false, "serverName": " s "}})}}, 200),
			get("saved destinations", "admin", path, 200),
			send("bad destinations", "admin", "PUT", path, obj{"destinations": list{obj{"name": "", "port": 70000, "transport": "smoke", "hostname": "a b", "categories": list{"odd"}, "tls": 5}, 7}}, 400),
			send("no list", "admin", "PUT", path, obj{}, 400),
			send("too many destinations", "admin", "PUT", path, obj{"destinations": make([]obj, 21)}, 400),
			raw("destinations from broken JSON", "admin", "PUT", path, `{`, 400),
			send("test over UDP", "admin", "POST", test, udp, 200).means("body.message", pid),
			send("test a collector that is not there", "admin", "POST", test, with(obj{"transport": "tcp", "port": 1, "id": "x"}), 200).means("body.message", pid).
				means("body.error", "Go words a failed connection in its own way."),
			send("test badly", "admin", "POST", test, obj{"name": "x"}, 400),
			raw("test with broken JSON", "admin", "POST", test, `{`, 400),
			send("save a destination that is on", "admin", "PUT", path, obj{"destinations": list{with(obj{"id": "live"})}}, 200),
			get("damaged destinations", "admin", path, 200).after(sql(`UPDATE settings SET value = '{"destinations": 5}' WHERE key = 'syslog_destinations'`)),
			bare(lost(get("syslog", "admin", path, 500))),
		},
	)
}

// measured marks the figures of the platform status. The tests in
// backend/platform check their form.
func measured(s Step) Step {
	const orchestrator = "Go has no orchestrator, so it answers as Node does without one: no line for it or its PDF renderer, and no harm from their absence."
	return s.means("body.database", "Sizes and counters of a live database. No two runs agree.").
		means("body.frontend", "Go reports its own process: its version of Go, its memory, and no event loop.").
		means("body.services.0", "The memory and age of the Go process.").
		means("body.services.1.uptimeSeconds", "Node takes the local start time of the database for UTC, so its figure is off by the time zone of the database. Go gives the real one.").
		means("body.services.2", orchestrator).means("body.services.3", orchestrator).means("body.edition", orchestrator).means("body.overall", orchestrator)
}

func platformStatus() []Step {
	const status, history, version = "/api/v1/system/status", "/api/v1/system/status/history", "/api/v1/version/check"
	return join(people(sysop, viewer, scoped, msp),
		refusals("GET", status, nil, "viewer", "scoped", "msp"),
		refusals("GET", history, nil, "viewer", "scoped", "msp"),
		[]Step{
			measured(get("platform status", "sysop", status, 200)),
			get("platform history", "sysop", history, 200),
			get("platform history of a day", "sysop", history+"?range=24h", 200).means("body.from", "A day before the request. No two runs agree."),
			get("platform history of a week", "sysop", history+"?range=7d", 400),
			get("version as a visitor", "", version, 401),
			get("version", "viewer", version, 200),
			bare(lost(get("platform status", "sysop", status, 500))),
			sessionless(lost(get("version", "viewer", version, 200))),
		},
	)
}

// withToken adds an API token to the session. None of these routes takes one.
func withToken(s Step) Step {
	s.Header = map[string]string{"Authorization": "Bearer pxc_nope"}
	const why = "Some routes of Node answer 401 and some 500. Go has one answer, the one recorded for favorites."
	return s.means("status", why).means("headers.Www-Authenticate", why)
}
