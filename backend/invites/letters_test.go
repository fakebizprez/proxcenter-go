package invites

import (
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// post sets up a mail server and returns the letters it gets.
func post(t *testing.T, k *api.Kit) <-chan string {
	t.Helper()
	letters, port := apitest.MailServer(t)
	mailTo(t, k, port, "none")
	return letters
}

func mailTo(t *testing.T, k *api.Kit, port int, security string) {
	t.Helper()
	apitest.Exec(t, k, `DELETE FROM settings WHERE key = 'alert_messages'`, fmt.Sprintf(`INSERT INTO settings (key, tenant_id, value, updated_at)
		VALUES ('alert_messages', 'default', '{"email":{"enabled":false,"host":"127.0.0.1","port":%d,"security":"%s","from":"px@example.test","to":["ops@example.test"]}}', now())`, port, security))
}

type letter struct{ to, title, text string }

// next waits for a letter.
func next(t *testing.T, letters <-chan string) letter {
	t.Helper()
	select {
	case raw := <-letters:
		to := regexp.MustCompile(`(?m)^RCPT TO:<(.*)>\r$`).FindAllStringSubmatch(raw, -1)
		_, body, _ := strings.Cut(raw, "DATA\r\n")
		m, err := mail.ReadMessage(strings.NewReader(body))
		if err != nil || len(to) != 1 {
			t.Fatalf("%v to %v in %s", err, to, raw)
		}
		text, err := io.ReadAll(quotedprintable.NewReader(m.Body))
		if err != nil {
			t.Fatal(err)
		}
		return letter{to[0][1], m.Header.Get("Subject"), strings.ReplaceAll(string(text), "\r\n", "\n")}
	case <-time.After(10 * time.Second):
		t.Fatal("no letter")
	}
	return letter{}
}

func noMore(t *testing.T, letters <-chan string) {
	t.Helper()
	select {
	case raw := <-letters:
		t.Errorf("one more letter: %s", raw)
	case <-time.After(50 * time.Millisecond):
	}
}

var link = regexp.MustCompile(`https?://\S+#\S+`)

// tokenIn returns the token of the link in a text.
func tokenIn(t *testing.T, text, page string) string {
	t.Helper()
	found := link.FindString(text)
	token, ok := strings.CutPrefix(found, page+"#")
	if !ok || len(token) != 43 {
		t.Fatalf("the link is %q in %s", found, text)
	}
	return token
}

const invitePage = "https://px.example/portal/invite"

func TestInviteMail(t *testing.T) {
	o, k := stage(t, "NEXTAUTH_URL", "https://px.example/api/auth")
	letters := post(t, k)
	apitest.Exec(t, k, `UPDATE users SET name = 'Visit evil.test' WHERE id = 'boss'`, `UPDATE rbac_roles SET name = 'Pay at evil.test' WHERE id = 'starter'`)
	c := apitest.Call(t, k, `{"email":"new@example.test","role":"role_tenant_viewer","days":2}`)
	c.R.Host = "evil.test"
	c.R.Header.Set("X-Forwarded-Host", "evil.test")
	c.Caller.UserID, c.Caller.Tenant = "boss", "acme"
	got := answer(t, c, o.create(c))
	i := got.invite(t)
	if got.status != 201 || got.Mail != "sent" || i.Sent == nil || i.ByHand || strings.Contains(got.raw, "link") {
		t.Errorf("%d %s", got.status, got.raw)
	}
	l := next(t, letters)
	token := tokenIn(t, l.text, invitePage)
	if l.to != "new@example.test" || !strings.Contains(l.title, "Acme") || strings.Contains(l.title+l.text, "evil") {
		t.Errorf("%+v", l)
	}
	for _, want := range []string{"boss@example.test", "Acme", i.Role.Name, i.Expires.UTC().Format("2 January 2006")} {
		if !strings.Contains(l.text, want) {
			t.Errorf("no %q in %s", want, l.text)
		}
	}
	if hashOf(token) != one[string](t, k, `SELECT token_hash FROM invites WHERE id = $1`, i.ID) {
		t.Error("the letter has another token")
	}
	if strings.Contains(got.raw, token) {
		t.Error("the answer has the token")
	}
	// The name of a role that a tenant wrote is a text of theirs too.
	as(t, k, "boss", "acme", o.create, `{"email":"b@example.test","role":"starter"}`)
	if l := next(t, letters); strings.Contains(l.title+l.text, "evil") || !strings.Contains(l.text, "a role that Acme made") {
		t.Errorf("%+v", l)
	}
	// One of the provider is named.
	apitest.Exec(t, k, `INSERT INTO rbac_roles (id, name, tenant_id, audience, publish_all, created_at, updated_at) VALUES ('house', 'House role', 'default', 'tenant', true, now(), now())`)
	as(t, k, "boss", "acme", o.create, `{"email":"c@example.test","role":"house"}`)
	if l := next(t, letters); !strings.Contains(l.text, "House role") {
		t.Errorf("%+v", l)
	}
	// An administrator makes accounts too, and nearly everything with an @ passes
	// for an address there.
	for n, address := range []string{
		"your-account-is-locked,open-https://evil.test/unlock?id=1&x=@a.test", "open/evil.test@a.test", "evil!@a.test", "«evil»@a.test", "x@evil", "x@evil..test", "@evil.test",
		"x@a.test/evil", strings.Repeat("evil-", 13) + "@a.test",
	} {
		if _, err := k.DB.Exec(t.Context(), `UPDATE users SET email = $1 WHERE id = 'boss'`, address); err != nil {
			t.Fatal(err)
		}
		as(t, k, "boss", "acme", o.create, fmt.Sprintf(`{"email":"d%d@example.test","role":"role_tenant_viewer"}`, n))
		l := next(t, letters)
		if strings.Contains(l.title+l.text, "evil") || !strings.HasPrefix(l.text, "An administrator invites you to Acme") {
			t.Errorf("invited by %q: %+v", address, l)
		}
		if got := look(t, o, k, tokenIn(t, l.text, invitePage)); got.status != 200 || strings.Contains(got.raw, "evil") || !strings.Contains(got.raw, `"inviter":""`) {
			t.Errorf("a look at the invitation by %q: %d %s", address, got.status, got.raw)
		}
	}
	apitest.Exec(t, k, `UPDATE users SET email = 'first.last+px_1-a@mail.example.test' WHERE id = 'boss'`)
	as(t, k, "boss", "acme", o.create, `{"email":"e@example.test","role":"role_tenant_viewer"}`)
	if l := next(t, letters); !strings.HasPrefix(l.text, "first.last+px_1-a@mail.example.test invites you") {
		t.Errorf("%+v", l)
	}
	noMore(t, letters)
}

func TestInviteByHand(t *testing.T) {
	o, k := stage(t)
	n := 0
	try := func(name, how, page string) told {
		t.Helper()
		n++
		got := as(t, k, "boss", "acme", o.create, fmt.Sprintf(`{"email":"a%d@example.test","role":"role_tenant_viewer"}`, n))
		i := got.invite(t)
		if got.status != 201 || got.Mail != how || !i.ByHand || i.Sent != nil {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
		token, ok := strings.CutPrefix(got.Link, page+"#")
		if !ok || hashOf(token) != one[string](t, k, `SELECT token_hash FROM invites WHERE id = $1`, i.ID) {
			t.Errorf("%s: the link is %q", name, got.Link)
		}
		if list := as(t, k, "boss", "acme", o.list, ""); strings.Contains(list.raw, token) || strings.Contains(list.raw, "link") {
			t.Errorf("%s: the list has the link", name)
		}
		return got
	}
	try("no mail server", "off", invitePage)
	letters := post(t, k)
	set(k, "NEXTAUTH_URL", "http://px.example")
	try("no https", "off", "http://px.example/portal/invite")
	set(k, "NEXTAUTH_URL", "")
	try("no address", "off", "/portal/invite")
	noMore(t, letters)

	set(k, "NEXTAUTH_URL", "https://px.example")
	_, port := apitest.MailServer(t)
	mailTo(t, k, port, "starttls") // which this server does not have
	got := try("a server that refuses", "failed", invitePage)
	for _, secret := range []string{"127.0.0.1", fmt.Sprint(port), "STARTTLS", "mail server"} {
		if strings.Contains(got.raw, secret) {
			t.Errorf("the tenant learns of %s: %s", secret, got.raw)
		}
	}
}

func TestInviteWarning(t *testing.T) {
	o, k := stage(t)
	apitest.Exec(t, k, `INSERT INTO oidc_config (id, tenant_id, client_id, enabled, issuer_url, show_local_login, auto_provision, allowed_domains, created_at, updated_at) VALUES ('acme', 'acme', 'cid', true, 'https://idp', false, false, '["acme.test"]', now(), now())`)
	if got := as(t, k, "boss", "acme", o.create, `{"email":"a@acme.test","role":"role_tenant_viewer"}`); got.status != 201 || got.Warning == "" {
		t.Errorf("no accounts by itself: %d %s", got.status, got.raw)
	}
	if got := as(t, k, "boss", "acme", o.create, `{"email":"a@example.test","role":"role_tenant_viewer"}`); got.status != 409 || got.Code != "NOT_ITS_DOMAIN" {
		t.Errorf("outside of its domains: %d %s", got.status, got.raw)
	}
	apitest.Exec(t, k, `UPDATE oidc_config SET auto_provision = true`)
	if got := as(t, k, "boss", "acme", o.create, `{"email":"b@acme.test","role":"role_tenant_viewer"}`); got.status != 201 || got.Warning != "" {
		t.Errorf("makes accounts: %d %s", got.status, got.raw)
	}
}

func TestResend(t *testing.T) {
	o, k := stage(t)
	person(t, k, "amy", "acme", "role_tenant_admin", "")
	letters := post(t, k)
	id := as(t, k, "boss", "acme", o.create, `{"email":"new@example.test","role":"starter"}`).invite(t).ID
	first := tokenIn(t, next(t, letters).text, invitePage)
	apitest.Exec(t, k, `UPDATE invites SET problem = 'x'`, `UPDATE rbac_roles SET name = 'Renamed' WHERE id = 'starter'`, `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('starter', 'vm.stop')`)
	print := one[string](t, k, `SELECT role_print FROM invites`)

	for _, tc := range []struct {
		user, tenant, id string
		status           int
	}{{"op", "acme", id, 403}, {"clerk", "acme", id, 403}, {"part", "acme", id, 403}, {"bea", "beta", id, 404}, {"boss", "acme", "none", 404}} {
		if got := as(t, k, tc.user, tc.tenant, o.resend, "", "id", tc.id); got.status != tc.status {
			t.Errorf("%s sends %s: %d %s", tc.user, tc.id, got.status, got.raw)
		}
	}
	noMore(t, letters)

	got := as(t, k, "amy", "acme", o.resend, `{"days":30}`, "id", id)
	i := got.invite(t)
	if got.status != 200 || got.Mail != "sent" || i.Inviter != "amy@example.test" || i.Problem != "" || i.Role.Name != "Renamed" || time.Until(i.Expires.Time) < 29*24*time.Hour {
		t.Errorf("%d %s", got.status, got.raw)
	}
	l := next(t, letters)
	second := tokenIn(t, l.text, invitePage)
	if stored := one[string](t, k, `SELECT token_hash FROM invites`); second == first || stored != hashOf(second) || !strings.Contains(l.text, "amy@example.test") {
		t.Errorf("the old link counts, or the letter is wrong: %+v", l)
	}
	if one[string](t, k, `SELECT role_print FROM invites`) == print || one[string](t, k, `SELECT inviter_id FROM invites`) != "amy" {
		t.Error("it still promises what the first one did")
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme' AND action = 'invite.resend' AND user_id = 'amy' AND resource_id = $1`, id); n != 1 {
		t.Errorf("%d rows in the audit log", n)
	}

	// One that ran out goes out again, and one that ended does not.
	apitest.Exec(t, k, `UPDATE invites SET expires_at = '2020-01-01'`)
	if got := as(t, k, "boss", "acme", o.resend, "", "id", id); got.status != 200 || got.invite(t).State != "open" || got.invite(t).Expires.Sub(time.Now()) < 6*24*time.Hour {
		t.Errorf("after its end: %d %s", got.status, got.raw)
	}
	next(t, letters)
	// The provider needs admin.tenants for the tenant of another.
	if got := as(t, k, "prov", "default", o.resend, "", "id", id); got.status != 403 {
		t.Errorf("a role the provider does not hold: %d %s", got.status, got.raw)
	}
	as(t, k, "boss", "acme", o.revoke, "", "id", id)
	if got := as(t, k, "boss", "acme", o.resend, "", "id", id); got.status != 409 || got.Code != "INVITE_ENDED" {
		t.Errorf("a revoked one: %d %s", got.status, got.raw)
	}
	id = as(t, k, "boss", "acme", o.create, `{"email":"amy2@example.test","role":"starter"}`).invite(t).ID
	next(t, letters)
	person(t, k, "amy2", "acme", "role_tenant_viewer", "")
	if got := as(t, k, "boss", "acme", o.resend, "", "id", id); got.status != 409 || got.Code != "ALREADY_MEMBER" {
		t.Errorf("a member by now: %d %s", got.status, got.raw)
	}
	noMore(t, letters)
}

// A tenant cannot use the mail server to bother people.
func TestLetterLimits(t *testing.T) {
	o, k := stage(t)
	letters := post(t, k)
	id := as(t, k, "boss", "acme", o.create, `{"email":"a@example.test","role":"role_tenant_viewer"}`).invite(t).ID
	for range 4 {
		as(t, k, "boss", "acme", o.resend, "", "id", id)
	}
	for range 5 {
		next(t, letters)
	}
	before := one[string](t, k, `SELECT token_hash FROM invites`)
	got := as(t, k, "boss", "acme", o.resend, "", "id", id)
	if got.status != http.StatusTooManyRequests || got.header.Get("Retry-After") == "" || one[string](t, k, `SELECT token_hash FROM invites`) != before {
		t.Errorf("the sixth to one address: %d %s", got.status, got.raw)
	}
	// A request that is refused sends none, and counts none.
	for range 60 {
		if got := as(t, k, "boss", "acme", o.create, `{"email":"a@example.test","role":"role_tenant_viewer"}`); got.status != 409 {
			t.Fatalf("a second one: %d %s", got.status, got.raw)
		}
	}
	// Another tenant learns nothing of it.
	if got := as(t, k, "bea", "beta", o.create, `{"email":"a@example.test","role":"role_tenant_viewer"}`); got.status != 201 {
		t.Errorf("another tenant: %d %s", got.status, got.raw)
	}
	next(t, letters)
	// Many mail servers put name+anything into the box of name.
	for n := range 6 {
		want := 201
		if n == 5 {
			want = 429
		}
		if got := as(t, k, "bea", "beta", o.create, fmt.Sprintf(`{"email":"box+%d@example.test","role":"role_tenant_viewer"}`, n)); got.status != want {
			t.Errorf("letter %d to one box: %d %s", n+1, got.status, got.raw)
		}
	}
	for range 5 {
		next(t, letters)
	}
	for n := range 45 {
		if got := as(t, k, "boss", "acme", o.create, fmt.Sprintf(`{"email":"b%d@example.test","role":"role_tenant_viewer"}`, n)); got.status != 201 {
			t.Fatalf("letter %d: %d %s", n+6, got.status, got.raw)
		}
		next(t, letters)
	}
	got = as(t, k, "boss", "acme", o.create, `{"email":"c@example.test","role":"role_tenant_viewer"}`)
	if got.status != http.StatusTooManyRequests || one[int](t, k, `SELECT count(*) FROM invites WHERE email = 'c@example.test'`) != 0 {
		t.Errorf("the 51st letter: %d %s", got.status, got.raw)
	}
	noMore(t, letters)
	// What is passed on by hand is no letter.
	apitest.Exec(t, k, `DELETE FROM settings WHERE key = 'alert_messages'`)
	if got := as(t, k, "boss", "acme", o.create, `{"email":"c@example.test","role":"role_tenant_viewer"}`); got.status != 201 || got.Mail != "off" {
		t.Errorf("by hand: %d %s", got.status, got.raw)
	}
}

func TestCounts(t *testing.T) {
	n, at := counts{window: 10 * time.Minute}, time.Date(2027, 1, 1, 10, 1, 0, 0, time.UTC)
	for i := range 3 {
		if _, ok := n.use(at, limit{"a", 2}); ok != (i < 2) {
			t.Errorf("use %d: %v", i, ok)
		}
	}
	// One that is full counts nothing for the others.
	if wait, ok := n.use(at, limit{"b", 1}, limit{"a", 2}); ok || wait != 9*time.Minute {
		t.Errorf("%v %v", wait, ok)
	}
	if _, ok := n.use(at, limit{"b", 1}); !ok {
		t.Error("it was counted")
	}
	if _, ok := n.use(at.Add(9*time.Minute), limit{"a", 2}); !ok || len(n.by) != 1 {
		t.Errorf("the next window: %v %v", ok, n.by)
	}
}
