package portal_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestScreen(t *testing.T) {
	s := portaltest.New(t)
	// opens connects to a socket as a browser does, and returns what comes first.
	opens := func(b *portaltest.Browser, path string) string {
		t.Helper()
		name := s.Kit.Sessions.CookieName()
		conn, _, err := websocket.Dial(t.Context(), strings.Replace(s.URL, "http://", "ws://", 1)+path, &websocket.DialOptions{
			HTTPHeader: http.Header{"Origin": {s.URL}, "Cookie": {name + "=" + b.Cookie(name)}}})
		if err != nil {
			return err.Error()
		}
		defer func() { _ = conn.CloseNow() }()
		_, first, err := conn.Read(t.Context())
		if err != nil {
			return err.Error()
		}
		return string(first)
	}
	socket := regexp.MustCompile(`data-socket="(/ws/console/[0-9a-f-]{36})"`)

	b := s.As(portaltest.Viewer)
	page := b.Open(web).Press("Screen").Is(200).At(web + "/screen").Has("Screen of web-01")
	m := socket.FindStringSubmatch(page.HTML)
	if m == nil || !strings.Contains(page.HTML, `data-password="`+lab.Ticket+`"`) || !strings.Contains(page.HTML, `<script type="module" src="/portal/static/`) {
		t.Fatalf("no way to the screen: %s", page.HTML)
	}
	if policy := page.Header.Get("Content-Security-Policy"); !strings.Contains(policy, "; connect-src 'self' ws://"+strings.TrimPrefix(s.URL, "http://")+";") {
		t.Errorf("the policy is %s", policy)
	}
	// What draws the screen is the work of others, under a license that says so.
	page.Follow("its license").Is(200).Has("Mozilla Public License")
	page.Follow("its authors").Is(200).Has("Joel Martin")
	// Only who asked gets in, and only once.
	if got := opens(s.As(portaltest.Admin), m[1]); !strings.Contains(got, "Session not found") {
		t.Errorf("somebody else reads %q", got)
	}
	if got := opens(b, m[1]); got != "RFB 003.008\n" {
		t.Errorf("the screen says %q", got)
	}
	if got := opens(b, m[1]); !strings.Contains(got, "Session not found") {
		t.Errorf("the second time it says %q", got)
	}
	if n := s.Count(`SELECT count(*) FROM audit_logs WHERE action = 'console.open' AND resource_id = '100' AND user_id = 'viewer' AND status = 'success'`); n != 1 {
		t.Errorf("%d rows", n)
	}
	if n := s.Count(`SELECT count(*) FROM audit_logs a WHERE a::text LIKE '%PVEVNC%'`); n != 0 {
		t.Error("the password is in the audit log")
	}

	// Opened by its address, or without a script, there is only a picture.
	b.Open(web+"/screen").Is(200).Has("There is no picture of it right now.").Offers("Open the screen").Lacks("data-socket", "PVEVNC")
	if policy := b.Open(web + "/screen").Header.Get("Content-Security-Policy"); !strings.Contains(policy, "connect-src 'self';") {
		t.Errorf("the policy without a screen is %s", policy)
	}
	b.Open(web + "/screen/picture").Is(404)
	b.Open("/portal/machines").Offers("Screen of web-01").Withholds("Screen of db-01")
	b.Open(db).Withholds("Screen")
	b.Open(db + "/screen").Has("db-01 is off.").Withholds("Open the screen")

	s.As(portaltest.Neighbor).Open(web + "/screen").Is(404)
	s.As(portaltest.Neighbor).Post(web+"/screen", "tenant", "beta").Is(404)
	s.Exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('looks', 'Looks', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('looks', 'vm.view')`)
	s.Person("blind", "acme", "looks")
	blind := s.As("blind")
	blind.Open(web).Has("web-01").Withholds("Screen")
	blind.Open(web + "/screen").Is(403)
	blind.Post(web+"/screen", "tenant", "acme").Is(403)
	blind.Open(web + "/screen/picture").Is(403)
}
