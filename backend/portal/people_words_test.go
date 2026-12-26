package portal

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// peopleStage has routes that say what a test wants. says are answers in place of the
// usual ones, and sent are the changes that a page asked for.
func peopleStage(t *testing.T, says map[string]*api.Answered, sent *[]string) *stage {
	t.Helper()
	s := newStage(t, real()...)
	usual := map[string]string{
		"GET /api/auth/session":       `{"user":{"id":"ann","email":"ann@example.test","name":"Ann"}}`,
		"GET /api/v1/auth/me/tenants": `{"data":[{"id":"acme","name":"Acme","operatingModel":"iaas"}],"currentTenantId":"acme"}`,
		"GET /api/v1/rbac/effective": `{"data":{"permission_details":[{"name":"admin.users","scope_type":"global"},{"name":"admin.users.view","scope_type":"global"},{"name":"admin.rbac","scope_type":"global"},
			{"name":"admin.rbac.view","scope_type":"global"},{"name":"vm.view","scope_type":"global"},{"name":"vm.start","scope_type":"global"}]}}`,
		"GET /api/v1/vdcs":  `{"data":[{"id":"v1","name":"Shop","connectionId":"c1","pvePoolName":"p1","enabled":true},{"id":"v2","name":"Attic","connectionId":"c2","pvePoolName":"p2","enabled":false}]}`,
		"GET /api/v1/users": `{"data":[{"id":"ann","email":"ann@example.test","name":"Ann","enabled":true},{"id":"bob","email":"bob@example.test","name":"Bob","enabled":true}]}`,
		"GET /api/v1/rbac/assignments": `{"data":[{"id":"r1","user":{"id":"bob"},"role":{"id":"acts","name":"Acts"},"scope_type":"pool","scope_target":"p1"},{"id":"r2","user":{"id":"bob"},"role":{"id":"acts","name":"Acts"},"scope_type":"pool","scope_target":"p2"},
			{"id":"r3","user":{"id":"bob"},"role":{"id":"acts","name":"Acts"},"scope_type":"pool","scope_target":"p3"},{"id":"r4","user":{"id":"bob"},"role":{"id":"looks","name":"Looks"},"scope_type":"inherit"}]}`,
		"GET /api/v1/rbac/roles": `{"data":[{"id":"acts","name":"Acts","permissions":[{"name":"vm.start"}],"user_count":9}]}`,
		"GET /api/v1/invites":    `{"data":[]}`,
	}
	s.portal.ask = func(_ context.Context, _ *http.Request, q api.Question) *api.Answered {
		path, _, _ := strings.Cut(q.Path, "?")
		if q.Method != "GET" {
			*sent = append(*sent, q.Method+" "+path+" "+string(q.Body))
			return &api.Answered{Status: 201, Header: http.Header{}, Body: []byte(`{"data":{}}`)}
		}
		if a := says[q.Method+" "+path]; a != nil {
			return a
		}
		if usual[q.Method+" "+path] == "" {
			return &api.Answered{Status: 404, Header: http.Header{}, Body: []byte(`{"error":"Not found"}`)}
		}
		return &api.Answered{Status: 200, Header: http.Header{}, Body: []byte(usual[q.Method+" "+path])}
	}
	return s
}

func answers(status int, body string) *api.Answered {
	return &api.Answered{Status: status, Header: http.Header{}, Body: []byte(body)}
}

const (
	aboutBob = "/portal/people/members/bob"
	giveBob  = aboutBob + "/roles/new"
	inviting = "/portal/people/invites/new"
)

// TestWhereARoleHolds has every state of a virtual datacenter. When nobody knows which
// there are, no page may offer to give a role in the whole tenant instead.
func TestWhereARoleHolds(t *testing.T) {
	var sent []string
	says := map[string]*api.Answered{}
	s := peopleStage(t, says, &sent)
	expect := func(name, address string, status int, has, hasNot []string) {
		t.Helper()
		w := s.visits(address, nil)
		page := text(w.Body.String())
		if w.Code != status {
			t.Errorf("%s: %s is %d: %s", name, address, w.Code, page)
		}
		for _, want := range has {
			if !strings.Contains(page, want) {
				t.Errorf("%s: %s does not say %q: %s", name, address, want, page)
			}
		}
		for _, no := range hasNot {
			if strings.Contains(page, no) {
				t.Errorf("%s: %s says %q: %s", name, address, no, page)
			}
		}
	}

	expect("all is well", aboutBob, 200, []string{"Acts Shop No end", "Acts Attic (switched off) No end", "Acts A virtual datacenter that is not there any more No end", "Looks The whole tenant No end"}, nil)
	expect("all is well", "/portal/people", 200, []string{"Acts in Attic (switched off)"}, nil)
	expect("all is well", giveBob, 200, []string{"Where", "The whole tenant", "Shop"}, []string{"Attic"})

	says["GET /api/v1/vdcs"] = answers(500, `{"error":"broken"}`)
	expect("nobody knows", aboutBob, 200, []string{"Acts A virtual datacenter that cannot be read now", "Looks The whole tenant"}, []string{"not there any more", "switched off"})
	expect("nobody knows", giveBob, 500, []string{"This could not be read", "Try again"}, []string{"Give it", "The whole tenant"})
	expect("nobody knows", inviting, 500, []string{"This could not be read", "Try again"}, []string{"Role", "The whole tenant"})
	for _, address := range []string{giveBob, inviting} {
		w := s.visits(address, url.Values{"tenant": {"acme"}, "role": {"acts"}, "email": {"new@example.com"}, "days": {"7"}, "where": {""}})
		if page := text(w.Body.String()); w.Code != 500 || !strings.Contains(page, "This could not be read") || !strings.Contains(page, "Nothing was changed.") || len(sent) != 0 {
			t.Errorf("%s was sent all the same: %d %q %s", address, w.Code, sent, page)
		}
	}

	says["GET /api/v1/vdcs"] = answers(200, `{"data":[]}`)
	expect("there is none", giveBob, 200, []string{"It holds in the whole tenant."}, []string{"Where", "In the app"})
	expect("there is none", inviting, 200, []string{"It holds in the whole tenant."}, []string{"Where"})
	says["GET /api/v1/rbac/roles"] = answers(200, `{"data":[{"id":"acts","name":"Acts","permissions":[{"name":"vm.start"}],"default_scopes":{"vm.start":[{"type":"global"}]}}]}`)
	expect("a role that names a part", giveBob, 200, []string{"It holds in the whole tenant, or in the part that the role names."}, nil)
	delete(says, "GET /api/v1/rbac/roles")

	// Somebody can look after people without seeing any virtual datacenter, or all.
	says["GET /api/v1/vdcs"] = answers(403, `{"error":"Permission denied: vm.view"}`)
	says["GET /api/v1/rbac/effective"] = answers(200, `{"data":{"permission_details":[{"name":"admin.users","scope_type":"global"},{"name":"admin.users.view","scope_type":"global"},{"name":"admin.rbac","scope_type":"global"}]}}`)
	expect("who sees none", aboutBob, 200, []string{"Acts A virtual datacenter that you do not see"}, []string{"not there any more"})
}

// TestRolesAreCounted takes the people and not what they were given, and only what
// counts now.
func TestRolesAreCounted(t *testing.T) {
	says := map[string]*api.Answered{
		"GET /api/v1/users": answers(200, `{"data":[{"id":"ann","email":"ann@example.test","name":"Ann","enabled":true},{"id":"bob","email":"bob@example.test","name":"Bob","enabled":true},{"id":"cid","email":"cid@example.test","name":"Cid","enabled":true}]}`),
		"GET /api/v1/rbac/assignments": answers(200, `{"data":[{"id":"r1","user":{"id":"bob"},"role":{"id":"acts","name":"Acts"},"scope_type":"pool","scope_target":"p1"},{"id":"r2","user":{"id":"bob"},"role":{"id":"acts","name":"Acts"},"scope_type":"pool","scope_target":"p2"},
			{"id":"r3","user":{"id":"ann"},"role":{"id":"acts","name":"Acts"},"scope_type":"inherit","expires_at":"2099-01-01T00:00:00.000Z"},{"id":"r4","user":{"id":"cid"},"role":{"id":"acts","name":"Acts"},"scope_type":"inherit","expires_at":"2020-01-01T00:00:00.000Z"}]}`),
		"GET /api/v1/rbac/roles/acts": answers(200, `{"data":{"id":"acts","name":"Acts","permissions":[],"users":[{"user_id":"bob","email":"bob@example.test","name":"Bob","scope_type":"pool","scope_target":"p1","expires_at":null},
			{"user_id":"ann","email":"ann@example.test","name":"Ann","scope_type":"inherit","expires_at":"2099-01-01T00:00:00.000Z"},{"user_id":"cid","email":"cid@example.test","name":"Cid","scope_type":"inherit","expires_at":"2020-01-01T00:00:00.000Z"},
			{"user_id":"bot","email":"bot@service-account.invalid","name":"Nightly","scope_type":"inherit"}]}}`),
	}
	s := peopleStage(t, says, new([]string))
	page := text(s.visits("/portal/people", nil).Body.String())
	if !strings.Contains(page, "Roles What somebody can do in Acme. Role People Acts 2") {
		t.Errorf("the role is not held by two people: %s", page)
	}
	if !strings.Contains(page, "Cid cid@example.test No role") {
		t.Errorf("a role that has ended still counts: %s", page)
	}
	html := s.visits("/portal/people/roles/acts", nil).Body.String()
	if page := text(html); !strings.Contains(page, "Bob") || !strings.Contains(page, "Ann") || strings.Contains(page, "Cid") {
		t.Errorf("the role is said to be held by others: %s", page)
	}
	// A program has it too. It is nobody's page here.
	if !strings.Contains(text(html), "Nightly A service account The whole tenant") || strings.Contains(html, "members/bot") {
		t.Errorf("a service account is not shown as one: %s", html)
	}

	says["GET /api/v1/rbac/assignments"] = answers(500, `{"error":"broken"}`)
	if page := text(s.visits("/portal/people", nil).Body.String()); !strings.Contains(page, "Role People Acts not known") {
		t.Errorf("nobody can know who has the role: %s", page)
	}
}

// TestTroubleOfInvitations has why a link does not work, in the words of the routes, and
// what the page says of it. A new link mends only what is about the inviter.
func TestTroubleOfInvitations(t *testing.T) {
	const again, anew = "Send it again.", "Revoke the invitation, and invite them anew."
	var program strings.Builder
	for _, name := range []string{"../invites/accept.go", "../invites/invites.go", "../rbac/give.go", "../rbac/guard.go", "../api/api.go"} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		program.Write(text)
	}
	const could = "The inviter could not send this any more: "
	for _, tt := range []struct{ problem, says, do string }{
		{"The inviter has no account in their tenant any more", "The inviter has no account in their tenant any more.", again},
		{"The role gives something else by now", "The role gives something else by now.", again},
		{could + "Permission denied: admin.users", "The inviter may not do this any more.", again},
		{could + "You can only grant permissions you hold yourself: vm.start", "The inviter may not do this any more.", again},
		{could + "Role not found", "This role is not there any more, or it is not for your tenant.", anew},
		{"Role not found", "This role is not there any more, or it is not for your tenant.", anew},
		{could + "Pool not found in this tenant", "This virtual datacenter is not there any more, or it is switched off.", anew},
		{could + "Only a super admin may grant NIC identity permissions", "This role can change the hardware addresses of machines. Only the provider can give it.", anew},
		{"The tenant only lets in addresses of its identity provider", "Your tenant only lets people in through its identity provider, and that does not know this address. Use an address of your organization.", "Revoke the invitation."},
		{"The tenant is disabled", "The tenant is disabled.", ""},
	} {
		if got, want := (invitation{Problem: tt.problem}).trouble(), strings.TrimSpace(tt.says+" "+tt.do); got != want {
			t.Errorf("%q is worded as %q, want %q", tt.problem, got, want)
		}
		said, _, _ := strings.Cut(strings.TrimPrefix(tt.problem, could), ": ")
		if !strings.Contains(program.String(), said) || !strings.Contains(program.String(), could) {
			t.Errorf("no route says %q", tt.problem)
		}
	}
	// Whatever is new says why, and promises nothing.
	if got := (invitation{Problem: could + "Something new"}).trouble(); got != could+"Something new." {
		t.Errorf("a reason that nobody knows: %q", got)
	}
}
