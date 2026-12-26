package publicips

import (
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// What the provider does to an address of a tenant is in the log of both. The tenant reads
// who it was, and neither from where nor what the cluster said.
func TestTenantIsTold(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	told := func(action string) {
		t.Helper()
		if got := one[string](s, `SELECT coalesce(string_agg(concat_ws(' ', tenant_id, user_id, user_agent, ip_address), ', ' ORDER BY tenant_id), '') FROM audit_logs WHERE resource_type = 'public_ip' AND action = $1 AND status = 'success'`, action); got != "acme root, default root secret browser 192.0.2.1" {
			t.Errorf("%s: the logs have %q", action, got)
		}
	}
	agent := []string{"User-Agent", "secret browser"}
	id := s.want(201, "root", "POST", mine, object{"pool": pool}, agent...).text("id")
	told("take")
	s.want(200, "root", "PUT", mine+"/"+id, object{"note": "ours"}, agent...)
	told("update")
	body := object{"type": "qemu", "vmid": 100, "way": "public"}
	body["seen"] = s.want(409, "root", "POST", mine+"/"+id+"/attach", body, agent...).body["data"].(object)["seen"]
	s.want(202, "root", "POST", mine+"/"+id+"/attach", body, agent...)
	s.until(id, "attached")
	told("attach")
	s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.Contains(path, "/100/") {
			return &lab.Trouble{Status: 595, Message: "No route to host"}
		}
		return nil
	}
	s.want(202, "root", "POST", mine+"/"+id+"/detach", nil, agent...)
	told("detach")
	s.until(id, "detaching")
	s.want(200, "root", "POST", adminPools+"/"+pool+"/addresses/"+id+"/settle", object{"address": one[string](s, `SELECT address FROM public_ips WHERE id = $1`, id)}, agent...)
	told("settle")
	if got := one[string](s, `SELECT details::text FROM audit_logs WHERE action = 'settle' AND tenant_id = 'acme'`); strings.Contains(got, "cluster") || strings.Contains(got, "route") || !strings.Contains(got, "100") {
		t.Errorf("of the settling the tenant reads %s", got)
	}
	s.lab.Trouble = nil
	s.want(200, "root", "DELETE", mine+"/"+id, nil, agent...)
	told("give_back")
}

// An error of Proxmox can name a node, and one of the connection its address. A tenant reads
// neither, also not in its log. The provider does.
func TestWordsOfTheCluster(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	on := s.take(one[string](s, `SELECT id FROM public_ip_pools`), "203.0.113.11")
	s.on(on, 100, "public")
	for name, trouble := range map[string]lab.Trouble{"away": {Away: true}, "refuses": {Status: 500, Message: "hostname lookup 'pve2' failed"}} {
		t.Run(name, func(t *testing.T) {
			s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &trouble }
			defer func() { s.lab.Trouble = nil }()
			for _, r := range []struct {
				method, path string
				body         any
			}{
				{"GET", "/" + id + "/plan?type=qemu&vmid=101&way=public", nil},
				{"POST", "/" + id + "/attach", object{"type": "qemu", "vmid": 101, "way": "public"}},
				{"POST", "/" + on + "/detach", nil},
				{"PUT", "/" + on, object{"open": opens("tcp|22")}},
			} {
				if got := s.ask("ann", r.method, mine+r.path, r.body); got.Code != 503 || got.text("code") != "CLUSTER_AWAY" {
					t.Errorf("%s %s: %d %s", r.method, r.path, got.Code, got.Body)
				}
				if got := s.ask("root", r.method, mine+r.path, r.body); got.Code != 500 || got.text("code") != "" {
					t.Errorf("the provider reads %d %s", got.Code, got.Body)
				}
			}
		})
	}
	if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme' AND status = 'failure' AND (error_message LIKE '%127.0.0.1%' OR error_message LIKE '%lookup%')`); n != 0 {
		t.Errorf("%d rows of the tenant have the words", n)
	}
}
