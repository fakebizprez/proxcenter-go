package tenantdns

import (
	"encoding/pem"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestServers(t *testing.T) {
	s := newStage(t)
	const all = "/admin/dns-servers"
	s.role("looks", "admin.settings.view")
	s.role("sets", "admin.settings")
	s.role("gives", "admin.settings.view", "admin.settings.vdcs")
	for _, user := range []string{"looks", "sets", "gives"} {
		s.user(user, "default", user, "global", "")
	}
	s.user("inacme", "acme", "sets", "global", "")

	first := s.want(201, "sets", "POST", all, s.settings())
	id := first.text("id")
	if first.body["hasKey"] != true || first.body["apiKey"] != nil || first.text("apiUrl") != s.dns.URL || first.text("serverId") != "localhost" || first.text("kind") != "Native" || first.body["holdDays"] != 90.0 || first.body["paused"] != false {
		t.Errorf("the server is %s", first.Body)
	}
	one1 := all + "/" + id
	t.Run("who", func(t *testing.T) {
		for _, tt := range []struct {
			method, path string
			body         any
			may          []string
		}{
			{"GET", all, nil, []string{"looks", "sets", "gives", "root"}},
			{"GET", one1, nil, []string{"looks", "sets", "gives", "root"}},
			{"PUT", one1, s.settings(), []string{"sets", "root"}},
			{"PUT", one1 + "/grants/v1", object{"most": 2}, []string{"sets", "gives", "root"}},
			{"DELETE", one1 + "/grants/v1", nil, []string{"gives"}},
			{"DELETE", one1 + "/grants/v1", nil, nil},
		} {
			for _, user := range []string{"looks", "sets", "gives", "inacme", "ann", "root"} {
				may := slices.Contains(tt.may, user)
				if tt.method == "DELETE" && (user == "root" || user == "sets") {
					continue // they may, and would find nothing
				}
				r := s.ask(user, tt.method, tt.path, tt.body)
				if may != (r.Code == 200) || !may && r.Code != 403 && !(tt.may == nil && user == "gives" && r.Code == 404) {
					t.Errorf("%s %s by %s: %d %s", tt.method, tt.path, user, r.Code, r.Body)
				}
			}
		}
		for _, user := range []string{"looks", "gives", "inacme", "ann"} {
			body := s.settings()
			body["name"] = "Other"
			s.want(403, user, "POST", all, body)
			s.want(403, user, "DELETE", one1, nil)
		}
		s.want(401, "", "GET", all, nil)
	})
	t.Run("the key is stored sealed and in no row of the log", func(t *testing.T) {
		if stored := one[string](s, `SELECT api_key_enc FROM dns_servers`); strings.Contains(stored, s.dns.Key) {
			t.Error("the key is readable")
		}
		if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE details::text LIKE '%' || $1 || '%'`, s.dns.Key); n != 0 {
			t.Errorf("%d rows of the log have the key", n)
		}
		if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE category = 'dns' AND resource_type = 'dns_server' AND action = 'create' AND status = 'success'`); n != 1 {
			t.Errorf("%d rows for one server", n)
		}
	})
	t.Run("the key goes only where it was given for", func(t *testing.T) {
		body := s.settings()
		delete(body, "apiKey")
		s.want(200, "sets", "PUT", one1, body)
		body["apiUrl"] = "http://127.0.0.1:1"
		if r := s.want(400, "sets", "PUT", one1, body); !strings.Contains(r.text("error"), "key") {
			t.Errorf("the refusal is %s", r.Body)
		}
		if at := one[string](s, `SELECT api_url FROM dns_servers`); at != s.dns.URL {
			t.Errorf("the address is now %s", at)
		}
		body["apiKey"] = "another"
		s.want(200, "sets", "PUT", one1, body)
		s.want(200, "sets", "PUT", one1, s.settings())
	})
	t.Run("the key is typed again for another authority", func(t *testing.T) {
		proxy := httptest.NewTLSServer(nil)
		defer proxy.Close()
		ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}))
		body := s.settings()
		delete(body, "apiKey")
		for _, change := range []object{{"ca": ca}, {"ca": ca, "serverId": "other"}} {
			for key, v := range change {
				body[key] = v
			}
			if r := s.want(400, "sets", "PUT", one1, body); !strings.Contains(r.text("error"), "key") {
				t.Errorf("the refusal is %s", r.Body)
			}
		}
		delete(body, "serverId")
		body["apiKey"] = s.dns.Key
		s.want(200, "sets", "PUT", one1, body)
		delete(body, "apiKey")
		s.want(200, "sets", "PUT", one1, body) // the same one
		delete(body, "ca")
		s.want(400, "sets", "PUT", one1, body) // then the usual authorities count
		s.want(200, "sets", "PUT", one1, s.settings())
	})
	t.Run("what is not sent stays", func(t *testing.T) {
		body := s.settings()
		body["reserved"], body["ttl"], body["holdDays"], body["paused"] = []string{"company.net"}, object{"least": 120, "most": 600}, 7, true
		s.want(200, "sets", "PUT", one1, body)
		for _, key := range []string{"parents", "reserved", "ttl", "holdDays", "paused"} {
			delete(body, key)
		}
		if r := s.want(200, "sets", "PUT", one1, body); len(texts(r.body["parents"])) != 1 || len(texts(r.body["reserved"])) != 1 || r.body["ttl"].(object)["most"] != 600.0 || r.body["holdDays"] != 7.0 || r.body["paused"] != true {
			t.Errorf("%s", r.Body)
		}
		// What stays must fit to what is sent.
		body["reserved"] = []string{"cust.net"}
		s.want(400, "sets", "PUT", one1, body)
		body["parents"], body["reserved"] = []string{}, []string{}
		if r := s.want(200, "sets", "PUT", one1, body); len(texts(r.body["parents"])) != 0 || len(texts(r.body["reserved"])) != 0 {
			t.Errorf("a list cannot be emptied: %s", r.Body)
		}
		body = s.settings()
		body["holdDays"], body["paused"], body["ttl"] = 90, false, object{"least": 60, "most": 86400}
		s.want(200, "sets", "PUT", one1, body)
	})
	t.Run("what is refused", func(t *testing.T) {
		for name, change := range map[string]object{
			"no name":                         {"name": " "},
			"no key":                          {"apiKey": ""},
			"a key with a line break":         {"apiKey": "a\nb"},
			"another protocol":                {"apiUrl": "ftp://pdns.lan"},
			"the address of a cloud":          {"apiUrl": "http://169.254.169.254"},
			"no address":                      {"apiUrl": ""},
			"http to the internet":            {"apiUrl": "http://50.0.0.1:8081"},
			"a server id with a slash":        {"serverId": "a/b"},
			"an authority that is none":       {"ca": "hello"},
			"no name server":                  {"nameServers": []string{}},
			"a name server that is no name":   {"nameServers": []string{"50.0.0.1"}},
			"a name server twice":             {"nameServers": []string{"ns1.provider.com", "NS1.provider.com."}},
			"another kind":                    {"kind": "Slave"},
			"no contact":                      {"soa": object{}},
			"a contact that is no address":    {"soa": object{"contact": "me"}},
			"an SOA that expires at once":     {"soa": object{"contact": "a@b.com", "expire": 1}},
			"a TTL the wrong way round":       {"ttl": object{"least": 600, "most": 300}},
			"a TTL of a year":                 {"ttl": object{"least": 60, "most": 31536000}},
			"a parent that is no name":        {"parents": []string{"cust net"}},
			"a parent with an unknown ending": {"parents": []string{"cust.lan"}},
			"a parent that is a suffix":       {"parents": []string{"co.uk"}},
			"the domain of ProxCenter":        {"parents": []string{"provider.com"}},
			"beside ProxCenter":               {"parents": []string{"customers.provider.com"}},
			"a parent that is reserved":       {"parents": []string{"customers.company.net"}, "reserved": []string{"company.net"}},
			"a reserved thing that is none":   {"reserved": []string{"not a name"}},
			"a hold without an end":           {"holdDays": 100000},
			"a hold in the past":              {"holdDays": -1},
		} {
			body := s.settings()
			body["name"] = "Other"
			for key, v := range change {
				body[key] = v
			}
			if r := s.ask("root", "POST", all, body); r.Code != 400 || r.text("error") == "" {
				t.Errorf("%s: %d %s", name, r.Code, r.Body)
			}
		}
		s.want(400, "root", "POST", all, `{"name":`)
		s.want(400, "root", "POST", all, `{"name":5}`)
		s.want(409, "root", "POST", all, s.settings()) // the name is taken
		s.want(404, "root", "GET", all+"/none", nil)
		s.want(404, "root", "PUT", all+"/none", s.settings())
		s.want(404, "root", "DELETE", all+"/none", nil)
	})
	t.Run("grants", func(t *testing.T) {
		at := one1 + "/grants/"
		s.want(404, "root", "PUT", at+"none", object{"most": 1})
		s.want(400, "root", "PUT", at+"v1", object{"most": -1})
		s.want(400, "root", "PUT", at+"v1", object{"most": 1, "parents": []string{"other.net"}})
		s.want(200, "root", "PUT", at+"v1", object{"most": 3, "parents": []string{"Cust.NET"}})
		r := s.want(200, "root", "GET", one1, nil)
		grants, _ := r.body["grants"].([]any)
		if len(grants) != 1 || grants[0].(object)["vdcId"] != "v1" || grants[0].(object)["most"] != 3.0 || grants[0].(object)["vdcName"] != "Shop" || grants[0].(object)["parents"].([]any)[0] != "cust.net" {
			t.Errorf("the grants are %v", grants)
		}
		body := s.settings()
		body["name"] = "Second"
		second := s.want(201, "root", "POST", all, body).text("id")
		s.want(409, "root", "PUT", all+"/"+second+"/grants/v1", object{"most": 1}) // one server for each vDC
		s.want(404, "root", "DELETE", all+"/"+second+"/grants/v1", nil)

		// Nothing that is used goes.
		s.exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) VALUES ('z', '` + id + `', 'v1', 'example.org', 'pxc-z', 'active', 'proof', now(), now())`)
		if r := s.want(409, "root", "DELETE", at+"v1", nil); !strings.Contains(r.text("error"), "example.org") {
			t.Errorf("the refusal is %s", r.Body)
		}
		s.want(409, "root", "DELETE", one1, nil)
		s.want(200, "root", "PUT", at+"v1", object{"most": 0})
		if n := one[int](s, `SELECT count(*) FROM dns_zones`); n != 1 {
			t.Error("a lower limit took a zone away")
		}
		s.exec(`UPDATE dns_zones SET state = 'waiting'`)
		s.want(200, "root", "DELETE", at+"v1", nil)
		s.want(200, "root", "DELETE", one1, nil)
		if n := one[int](s, `SELECT count(*) FROM dns_zones`) + one[int](s, `SELECT count(*) FROM dns_grants`); n != 0 {
			t.Errorf("%d rows are left", n)
		}
	})
	t.Run("the address of ProxCenter moves below a parent", func(t *testing.T) {
		id := s.server(object{"name": "Third"})
		if r := s.want(200, "root", "GET", all+"/"+id, nil); r.text("problem") != "" {
			t.Errorf("a problem from the start: %s", r.Body)
		}
		for _, setting := range []string{"APP_URL", "NEXTAUTH_URL"} {
			before := s.env[setting]
			s.env[setting] = "https://panel.cust.net:8443/x"
			if r := s.want(200, "root", "GET", all+"/"+id, nil); !strings.Contains(r.text("problem"), "cust.net") {
				t.Errorf("%s: no problem: %s", setting, r.Body)
			}
			s.env[setting] = before
		}
	})
	t.Run("the address of ProxCenter has letters of another alphabet", func(t *testing.T) {
		for _, setting := range []string{"APP_URL", "NEXTAUTH_URL"} {
			before := s.env[setting]
			s.env[setting] = "https://panel.München.org."
			for _, parent := range []string{"münchen.org", "xn--mnchen-3ya.org", "customers.münchen.org"} {
				body := s.settings()
				body["name"], body["parents"] = "Letters", []string{parent}
				if r := s.want(400, "root", "POST", all, body); !strings.Contains(r.text("error"), "cookies") {
					t.Errorf("%s: %s", parent, r.Body)
				}
			}
			s.env[setting] = before
		}
	})
	t.Run("a second request with one key", func(t *testing.T) {
		body := s.settings()
		body["name"] = "Fourth"
		a := s.want(201, "root", "POST", all, body, "Idempotency-Key", "k1")
		b := s.want(201, "root", "POST", all, body, "Idempotency-Key", "k1")
		if a.text("id") != b.text("id") || b.Header().Get("Idempotency-Replayed") != "true" {
			t.Errorf("%s and %s", a.Body, b.Body)
		}
	})
}
