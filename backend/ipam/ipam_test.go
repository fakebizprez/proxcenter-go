package ipam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// newPool has the network "net", 10.0.0.0/28, and guest 7 on 10.0.0.2.
func newPool(t *testing.T, config string) Pool {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := `{"members":[{"type":"qemu","vmid":7,"node":"a"}]}`
		if strings.HasSuffix(r.URL.Path, "/config") {
			answer = config
		}
		if answer == "" {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"data":` + answer + `}`))
	}))
	t.Cleanup(s.Close)
	k := apitest.New(t)
	apitest.Exec(t, k, `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', 'https://x', 'x', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 't', 'c', 'v', 'v', 'p', 'z')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n', 'v', 'net', 'Net', 1), ('m', 'v', 'more', 'More', 2)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers) VALUES ('s', 'n', '10.0.0.0/28', '10.0.0.1', '1.1.1.1, ,9.9.9.9'), ('r', 'm', '10.0.1.0/28', '10.0.1.1', NULL)`)
	return Pool{DB: k.DB, Proxmox: k.Proxmox, Conn: proxmox.Connection{ID: "c", BaseURL: s.URL, Token: "root@pam!t=x"}}
}

const seven = `{"net0":"virtio=BC:24:11:00:00:07,bridge=net","ipconfig0":"ip=10.0.0.2/28"}`

func (p Pool) subnet(t *testing.T, bridge string) *Subnet {
	s, err := ByBridge(t.Context(), p.DB, "c", bridge)
	if err != nil || s == nil {
		t.Fatal(s, err)
	}
	return s
}

func TestReserveTogether(t *testing.T) {
	p := newPool(t, seven)
	s := p.subnet(t, "net")
	var (
		work sync.WaitGroup
		mu   sync.Mutex
		full int
		got  = map[string]bool{}
	)
	for i := range 16 {
		work.Go(func() {
			ip, _, err := p.Reserve(t.Context(), s, Card{MAC: fmt.Sprintf("BC:24:11:00:01:%02X", i)})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, ErrFull):
				full++
			case err != nil:
				t.Error(err)
			case got[ip] || ip == "10.0.0.2" || ip == "10.0.0.1":
				t.Errorf("%s was given out twice", ip)
			}
			got[ip] = true
		})
	}
	work.Wait()
	if full != 4 { // 14 addresses without the gateway and that of guest 7
		t.Errorf("%d found no address", full)
	}
}

func TestReserveUnread(t *testing.T) {
	p := newPool(t, "")
	if ip, _, err := p.Reserve(t.Context(), p.subnet(t, "net"), Card{MAC: "BC:24:11:00:00:01"}); err == nil {
		t.Errorf("%s was given out although a guest may have it", ip)
	}
}

func TestReserveWanted(t *testing.T) {
	p := newPool(t, seven)
	s := p.subnet(t, "net")
	for _, ip := range []string{"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.15", "10.0.1.5", "x"} {
		var taken *Taken
		if _, _, err := p.Reserve(t.Context(), s, Card{MAC: "BC:24:11:00:00:01", Want: ip}); !errors.As(err, &taken) {
			t.Errorf("%s: %v", ip, err)
		}
	}
	vmid := 7
	if ip, created, err := p.Reserve(t.Context(), s, Card{MAC: "BC:24:11:00:00:07", VMID: &vmid, Want: "10.0.0.2"}); err != nil || !created || ip != "10.0.0.2" {
		t.Errorf("a guest cannot have its own address: %s %v", ip, err)
	}
}

// A new address is given out only when nobody else may use it any more.
func TestReserveMakesRoom(t *testing.T) {
	p := newPool(t, seven)
	s := p.subnet(t, "net")
	var asked []string
	var no error
	p.Room = func(_ context.Context, subnet, ip string, card Card) error {
		asked = append(asked, subnet+" "+ip+" "+card.MAC)
		return no
	}
	for _, want := range []string{"", "10.0.0.9"} {
		card := Card{MAC: "BC:24:11:00:00:01" + want, Want: want}
		no = errors.New("somebody keeps it")
		if ip, created, err := p.Reserve(t.Context(), s, card); !errors.Is(err, no) || created || ip != "" {
			t.Errorf("%q: %s was given out: %v", want, ip, err)
		}
		no = nil
		ip, created, err := p.Reserve(t.Context(), s, card)
		if err != nil || !created || len(asked) != 2 || asked[0] != asked[1] || asked[0] != "s "+ip+" "+card.MAC {
			t.Errorf("%q: %s %v, after %q", want, ip, err, asked)
		}
		if _, created, err = p.Reserve(t.Context(), s, card); created || err != nil || len(asked) != 2 {
			t.Errorf("%q: one that is given out already: %v, after %q", want, err, asked)
		}
		asked = nil
	}
}

// Walls keep the address of a container, and extra ones, for their guest.
func TestKept(t *testing.T) {
	p := newPool(t, seven)
	s := p.subnet(t, "net")
	for _, sql := range []string{
		`INSERT INTO guest_walls (connection_id, vmid, kind, spoofing, state, gone_at, created_at, updated_at) VALUES ('c', 8, 'lxc', true, 'held', NULL, now(), now()), ('c', 9, 'lxc', true, 'held', now(), now(), now())`,
		`INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, created_at) VALUES ('a', 'c', 8, 'net0', '10.0.0.3/32', 's', 'container', now()), ('b', 'c', 8, 'net0', 'fd00::3/128', 's', 'person', now()),
			('c', 'c', 8, 'net1', NULL, NULL, 'public-address', now()), ('d', 'c', 9, 'net0', '10.0.0.4/32', 's', 'container', now())`} {
		if _, err := p.DB.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	var taken *Taken
	if _, _, err := p.Reserve(t.Context(), s, Card{MAC: "BC:24:11:00:00:01", Want: "10.0.0.3"}); !errors.As(err, &taken) {
		t.Errorf("the address of a container: %v", err)
	}
	if ip, _, err := p.Reserve(t.Context(), s, Card{MAC: "BC:24:11:00:00:01"}); err != nil || ip != "10.0.0.4" { // that of a deleted one
		t.Errorf("the next one is %s (%v)", ip, err)
	}
	vmid := 8
	if ip, _, err := p.Reserve(t.Context(), s, Card{MAC: "BC:24:11:00:00:08", VMID: &vmid, Want: "10.0.0.3"}); err != nil || ip != "10.0.0.3" {
		t.Errorf("a guest does not get what is kept for it: %s (%v)", ip, err)
	}
}

// A card that moves to another network gives its address back, and undo returns
// it.
func TestSync(t *testing.T) {
	p := newPool(t, `{}`)
	list := func() (out string) {
		if err := p.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(concat_ws(' ', subnet_id, ip, mac), ', ' ORDER BY ip_int), '') FROM vdc_ipam_allocations`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const mac = "BC:24:11:00:00:01"
	before := map[string]any{"net0": "virtio=" + mac + ",bridge=net", "ipconfig0": "ip=10.0.0.5/28,gw=10.0.0.1"}
	if fixes, _, err := p.Sync(t.Context(), 9, nil, nil, before); err != nil || len(fixes) != 0 {
		t.Fatal(fixes, err)
	}
	after := map[string]any{"net0": "virtio=" + mac + ",bridge=more", "ipconfig0": "ip=10.0.0.5/28,gw=10.0.0.1"}
	fixes, undo, err := p.Sync(t.Context(), 9, nil, before, after)
	if err != nil || fixes["ipconfig0"] != "ip=10.0.1.2/28,gw=10.0.1.1" {
		t.Fatal(fixes, err)
	}
	if got := list(); got != "r 10.0.1.2 "+mac {
		t.Error(got)
	}
	undo()
	if got := list(); got != "s 10.0.0.5 "+mac {
		t.Error(got)
	}
}

func TestLines(t *testing.T) {
	for line, want := range map[string]string{
		"virtio=bc:24:11:00:00:01,bridge=a":         "a BC:24:11:00:00:01",
		"virtio,macaddr=bc:24:11:00:00:02,bridge=a": "a BC:24:11:00:00:02",
		"name=eth0": " ",
	} {
		if bridge, mac := Line(line); bridge+" "+mac != want {
			t.Errorf("%s: %s %s", line, bridge, mac)
		}
	}
	if got := WithoutMAC("virtio=BC:24:11:00:00:01,bridge=a,macaddr=x"); got != "virtio,bridge=a" {
		t.Error(got)
	}
	for line, want := range map[string]string{"ip=10.0.0.5/24,gw=10.0.0.1": "10.0.0.5", "ip=dhcp": "", "gw=10.0.0.1": "", "ip6=auto,ip=10.0.0.6": "10.0.0.6"} {
		if got := StaticIP(line); got != want {
			t.Errorf("%s: %s", line, got)
		}
	}
}

// The name server of a network has its address already, or will get it by hand.
func TestReserveLeavesNameServers(t *testing.T) {
	p := newPool(t, seven)
	if _, err := p.DB.Exec(t.Context(), `UPDATE vdc_subnets SET dns_servers = '1.1.1.1, 10.0.0.3, odd' WHERE id = 's'`); err != nil {
		t.Fatal(err)
	}
	s := p.subnet(t, "net")
	if ip, _, err := p.Reserve(t.Context(), s, Card{MAC: "BC:24:11:00:00:01"}); err != nil || ip != "10.0.0.4" {
		t.Errorf("the first free address is %s (%v), want 10.0.0.4", ip, err)
	}
	if ip, _, err := p.Reserve(t.Context(), s, Card{MAC: "BC:24:11:00:00:02", Want: "10.0.0.3"}); err != nil || ip != "10.0.0.3" {
		t.Errorf("a guest that is to be the name server gets %s (%v)", ip, err)
	}
}
