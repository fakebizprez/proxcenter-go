package weaknesses

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const debian = `{
	"openssl": {
		"CVE-2026-0001": {"description": "A hole\n in it", "releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.4-1~deb13u2", "urgency": "high**"}, "bookworm": {"status": "open", "urgency": "low"}}},
		"CVE-2026-0002": {"description": "Fixed before", "releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.1-1", "urgency": "medium"}}},
		"CVE-2026-0003": {"description": "Never there", "releases": {"trixie": {"status": "resolved", "fixed_version": "0", "urgency": "not yet assigned"}}},
		"CVE-2026-0004": {"description": "No fix", "releases": {"trixie": {"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue"}}},
		"CVE-2026-0005": {"description": "Harmless", "releases": {"trixie": {"status": "open", "urgency": "unimportant"}}},
		"CVE-2026-0006": {"description": "Not known", "releases": {"trixie": {"status": "undetermined", "urgency": "low"}}}
	},
	"ceph": {"CVE-2026-0007": {"releases": {"trixie": {"status": "open", "urgency": "high"}}}},
	"other": {"CVE-2026-0008": {"releases": {"trixie": {"status": "open", "urgency": "high"}}}}
}`

const packages = "pve1\ntrixie\nii |openssl|openssl|3.5.4-1~deb13u1\nii |libssl3t64|openssl|3.5.4-1~deb13u1\nii |ceph-common|ceph|19.2.3-pve1\nii |pve-manager|pve-manager|9.1.2\nrc |other|other|1.0\nhi |bash|bash|5.2-1\n"

func TestParse(t *testing.T) {
	list, err := parse(strings.NewReader(debian), map[string]bool{"openssl": true})
	if err != nil || len(list) != 1 || len(list["openssl"]) != 6 {
		t.Errorf("%d packages, %v", len(list), err)
	}
	for _, broken := range []string{"", "[]", "{}", "<html>", debian[:len(debian)-1], debian[:300]} {
		if _, err := parse(strings.NewReader(broken), nil); err == nil {
			t.Errorf("%.20q is taken for a list", broken)
		}
	}
}

func TestJudge(t *testing.T) {
	all, err := readPackages(packages)
	if err != nil || all.host != "pve1" || all.release != "trixie" || all.packages != 5 || !slices.Equal(all.sources["openssl"].packages, []string{"openssl", "libssl3t64"}) {
		t.Fatalf("%+v %v", all, err)
	}
	list, err := parse(strings.NewReader(debian), map[string]bool{"openssl": true, "ceph": true, "other": true})
	if err != nil {
		t.Fatal(err)
	}
	found, unjudged := judge(all.release, all.sources, list)
	slices.SortFunc(found, func(a, b weakness) int { return strings.Compare(a.ID, b.ID) })
	if unjudged != 2 || len(found) != 2 {
		t.Fatalf("%d not judged, %+v", unjudged, found)
	}
	if w := found[0]; w.ID != "CVE-2026-0001" || w.Fixed != "3.5.4-1~deb13u2" || w.Urgency != "high" || w.Description != "A hole in it" {
		t.Errorf("%+v", w)
	}
	if w := found[1]; w.ID != "CVE-2026-0004" || w.Fixed != "" || w.Urgency != "" || w.Note != "Minor issue" {
		t.Errorf("%+v", w)
	}
	for _, bad := range []string{"", "pve1\n", "pve1\n\nii |a|a|1", "sudo: a password is required\nx\ny"} {
		if _, err := readPackages(bad); err == nil {
			t.Errorf("%q is taken for a list of packages", bad)
		}
	}
}

// lab is a cluster of three nodes, of which one is off, and Debian's list. The
// test changes what the nodes and the list say.
type lab struct {
	*area
	shells map[string]string
	debian string
	asked  int // times that the list was downloaded
}

func stand(t *testing.T) *lab {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	l := &lab{area: newArea(k), shells: map[string]string{"pve1": packages, "pve2": strings.Replace(packages, "pve1", "PVE2", 1)}, debian: debian}
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"data":[{"node":"pve1","status":"online"},{"node":"pve2","status":"online"},{"node":"pve3","status":"offline"}]}`)
	}))
	t.Cleanup(cluster.Close)
	tracker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		l.asked++
		if l.debian == "" {
			http.Error(w, "", http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, l.debian)
	}))
	t.Cleanup(tracker.Close)
	l.list = tracker.URL
	l.shell = func(_ context.Context, _ proxmox.Connection, node string) (string, error) {
		if l.shells[node] == "" {
			return "", errors.New("no route")
		}
		return l.shells[node], nil
	}
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, cluster.URL, sealed); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT v, v, 'x' FROM unnest(ARRAY['node.view', 'node.manage', 'admin.settings']) v ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('looker', 'looker', false, now(), now()), ('worker', 'worker', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('looker', 'node.view'), ('worker', 'node.view'), ('worker', 'node.manage')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT v, v || '@example.test', 'user', now(), now() FROM unnest(ARRAY['look', 'work', 'one', 'none']) v`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT v, 'default', true, now() FROM unnest(ARRAY['look', 'work', 'one', 'none']) v`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('look', 'look', 'looker', 'connection', 'c', 'default', now()), ('work', 'work', 'worker', 'connection', 'c', 'default', now()), ('one', 'one', 'worker', 'node', 'c:pve1', 'default', now())`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`)
	return l
}

type told struct {
	Data                       []node
	Enabled, Checking, Problem any
}

func call(t *testing.T, k *api.Kit, user, tenant string, do func(*api.Call) error, query, body string, out any) (status int) {
	t.Helper()
	c := apitest.Call(t, k, body)
	c.Caller.UserID, c.Caller.Tenant, c.R.URL.RawQuery = user, tenant, query
	err := do(c)
	var refused *api.Refusal
	switch {
	case errors.As(err, &refused):
		return refused.Status
	case api.IsRefusal(err):
		return 403
	case err != nil:
		t.Fatal(err)
	}
	if out != nil {
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	return 0
}

func TestCheck(t *testing.T) {
	l := stand(t)
	now := time.Now().UTC().Truncate(time.Second)
	look := func() string {
		t.Helper()
		var out told
		if got := call(t, l.Kit, "root", "default", l.show, "", "", &out); got != 0 {
			t.Fatal(got)
		}
		text := ""
		for _, n := range out.Data {
			text += fmt.Sprintf("%s %d+%d %s|", n.Node, n.Fixable, n.Unfixed, n.Problem)
		}
		return strings.TrimSuffix(text, "|") + fmt.Sprint(" ", out.Problem)
	}
	pass := func(name, want string, asked int) {
		t.Helper()
		_ = l.pass(t.Context(), now) // the page shows what went wrong
		if got := look(); got != want || l.asked != asked {
			t.Errorf("%s: %q after %d downloads, not %q after %d", name, got, l.asked, want, asked)
		}
	}
	const off = "|pve3 0+0 The node is off. "
	pass("the first check", "pve1 1+1 |pve2 1+1 "+off, 1)
	now = now.Add(time.Hour)
	pass("an hour later", "pve1 1+1 |pve2 1+1 "+off, 1)

	now = now.Add(24 * time.Hour)
	l.debian = ""
	pass("without the list", "pve1 1+1 |pve2 1+1 "+off+"get Debian's list: it answered 502", 2)
	l.debian = debian
	l.shells["pve1"], l.shells["pve2"] = strings.ReplaceAll(packages, "deb13u1", "deb13u2"), ""
	pass("one is updated and one is away", "pve1 0+1 |pve2 1+1 The node cannot be asked over SSH: no route"+off, 3)

	// Somebody asks for it.
	l.shells["pve2"] = packages
	if got := call(t, l.Kit, "work", "default", l.ask, "", `{"connection":"c"}`, nil); got != 0 {
		t.Fatal(got)
	}
	select {
	case <-l.wake:
	default:
		t.Error("nobody woke the check")
	}
	pass("another machine answers", "pve1 0+1 |pve2 1+1 Another machine answers at the SSH address of this node: pve1."+off, 4)

	if got := call(t, l.Kit, "root", "default", l.save, "", `{"enabled":false}`, nil); got != 0 {
		t.Fatal(got)
	}
	now = now.Add(48 * time.Hour)
	if err := l.pass(t.Context(), now); err != nil || l.asked != 4 {
		t.Errorf("it is off and %d downloads, %v", l.asked, err)
	}
	if got := call(t, l.Kit, "root", "default", l.ask, "", `{"connection":"c"}`, nil); got != 409 {
		t.Errorf("a check that is off answers %d", got)
	}
}

func TestWhoMay(t *testing.T) {
	l := stand(t)
	if err := l.pass(t.Context(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	const (
		one   = "connection=c&node=pve1"
		check = `{"connection":"c"}`
	)
	for _, tc := range []struct {
		name, user, tenant string
		do                 func(*api.Call) error
		query, body        string
		want               int
	}{
		{"looking", "look", "default", l.show, "", "", 0},
		{"looking at a node", "look", "default", l.node, one, "", 0},
		{"nobody", "none", "default", l.show, "", "", 403},
		{"nobody at a node", "none", "default", l.node, one, "", 403},
		{"a single node is not the cluster", "one", "default", l.node, one, "", 404},
		{"looking is not checking", "look", "default", l.ask, "", check, 403},
		{"managing a single node", "one", "default", l.ask, "", check, 404},
		{"checking", "work", "default", l.ask, "", check, 0},
		{"managing is not the setting", "work", "default", l.save, "", `{"enabled":false}`, 403},
		{"the setting without a value", "root", "default", l.save, "", `{}`, 400},
		{"a node that is not there", "root", "default", l.node, "connection=c&node=x", "", 404},
		{"a cluster that is not there", "root", "default", l.ask, "", `{"connection":"x"}`, 404},
		{"a tenant with virtual datacenters", "root", "acme", l.show, "", "", 403},
		{"and its setting", "root", "acme", l.save, "", `{"enabled":false}`, 403},
	} {
		if got := call(t, l.Kit, tc.user, tc.tenant, tc.do, tc.query, tc.body, nil); got != tc.want {
			t.Errorf("%s: %d, not %d", tc.name, got, tc.want)
		}
	}
	var out struct {
		Data struct {
			Node  node
			Found []weakness
		}
	}
	call(t, l.Kit, "look", "default", l.node, one, "", &out)
	if f := out.Data.Found; len(f) != 2 || f[0].Fixed == "" || f[1].Fixed != "" || out.Data.Node.Unjudged != 2 {
		t.Errorf("what can be fixed is not first: %+v", out.Data)
	}
}
