package provision

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
)

// stand is a cluster with the virtual datacenter of tenant t on node a. Its
// tasks never end, and what it does not know it refuses.
type stand struct {
	kit  *api.Kit
	pool string

	mu      sync.Mutex
	answers map[string]string
	changes []string
	drop    bool // changes get no answer
	proxy   int  // the status that a proxy answers changes with
}

func (s *stand) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodGet {
		s.changes = append(s.changes, r.Method+" "+path+" "+string(body))
		if s.drop {
			panic(http.ErrAbortHandler)
		}
		if s.proxy != 0 {
			w.WriteHeader(s.proxy)
			_, _ = io.WriteString(w, "<html>")
			return
		}
	}
	answer := s.answers[path]
	if exact := s.answers[path+"?"+r.URL.RawQuery]; exact != "" {
		answer = exact
	}
	if kind := r.URL.Query().Get("type"); kind == "node" {
		answer = `[{"type":"node","node":"a","status":"online"}]`
	}
	switch {
	case strings.Contains(path, "/tasks/"):
		answer = `{"status":"running"}`
	case r.Method == http.MethodPost && s.answers["POST"] != "":
		answer = s.answers["POST"]
	}
	if answer == "" {
		http.Error(w, "no", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write([]byte(`{"data":` + answer + `}`))
}

var stands atomic.Int64

func newStand(t *testing.T) *stand {
	pool := "p" + strconv.FormatInt(stands.Add(1), 10) // what is reserved outlives a test
	s := &stand{pool: pool, kit: apitest.New(t), answers: map[string]string{
		"/pools/" + pool:                `{"members":[{"type":"qemu","vmid":7,"node":"a","maxcpu":2,"maxmem":1073741824}]}`,
		"/cluster/resources":            `[{"type":"qemu","vmid":7,"node":"a","pool":"` + pool + `","status":"running"}]`,
		"/nodes/a/qemu/7/config":        `{"cores":2,"memory":"1024","scsi0":"fast:vm-7-disk-0,size=10G","net0":"virtio=BC:24:11:00:00:07,bridge=net"}`,
		"/nodes/a/qemu/7/pending":       `[]`,
		"/nodes/a/storage/fast/content": `[{"content":"images","vmid":7,"size":10737418240}]`,
		"/nodes/a/vzdump/extractconfig": `"cores: 2\nsockets: 2\nmemory: 2048\nscsi0: fast:vm-7-disk-0,size=10G\nide2: iso:iso/x.iso,media=cdrom\n\n[old]\ncores: 90\n"`,
		"POST":                          `"UPID:a:00000001:00000001:00000001:qmcreate:1:root@pam:"`,
	}}
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	token, err := s.kit.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.kit.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, server.URL, token); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, s.kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, allow_blank_vms, sdn_zone_name) VALUES ('v', 't', 'c', 'v', 'v', '`+pool+`', true, 'z')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v', 'a')`,
		`INSERT INTO vdc_quotas (id, vdc_id, max_vms) VALUES ('q', 'v', 5)`,
		`INSERT INTO storage_policies (id, connection_id, name, storage_id) VALUES ('sp', 'c', 'Fast', 'fast')`,
		`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb) VALUES ('vp', 'v', 'sp', 20480)`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('vn', 'v', 'net', 'Net', 1)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'vn', '10.0.0.0/28', '10.0.0.1')`)
	return s
}

func (s *stand) call(t *testing.T, body string, params ...string) *api.Call {
	c := apitest.Call(t, s.kit, body, append([]string{"id", "c", "node", "a", "type", "qemu"}, params...)...)
	c.Caller.Tenant = "t"
	return c
}

func (s *stand) created() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.changes)
}

func violations(err error) string {
	var r *api.Refusal
	if !errors.As(err, &r) {
		return "none"
	}
	body, _ := r.Body.(map[string]any)
	list, _ := body["violations"].([]string)
	return strings.Join(list, "; ")
}

// Requests that arrive together must not pass a limit that has room for some.
func TestCreateTogether(t *testing.T) {
	s := newStand(t)
	var work sync.WaitGroup
	errs := make([]error, 12)
	for i := range errs {
		c := s.call(t, `{"vmid":`+strconv.Itoa(100+i)+`}`)
		work.Go(func() { errs[i] = create(c) })
	}
	work.Wait()
	done := 0
	for _, err := range errs {
		if err == nil {
			done++
		} else if got := violations(err); got != "VMs: 5/5 used, cannot create additional VM" {
			t.Error(got, err)
		}
	}
	if done != 4 || s.created() != 4 {
		t.Errorf("%d machines were made, %d asked for", done, s.created())
	}
}

func TestCloneAndCreateTogether(t *testing.T) {
	s := newStand(t)
	apitest.Exec(t, s.kit, `UPDATE vdc_quotas SET max_vms = 2`)
	var p progress
	made, copied := s.call(t, `{"vmid":100}`), s.call(t, `{"newid":101}`, "vmid", "7")
	var err1, err2 error
	var work sync.WaitGroup
	work.Go(func() { err1 = create(made) })
	work.Go(func() { err2 = p.clone(copied) })
	work.Wait()
	if (err1 == nil) == (err2 == nil) {
		t.Errorf("create: %v, clone: %v", err1, err2)
	}
}

func TestCloneNode(t *testing.T) {
	s := newStand(t)
	var p progress
	if err := p.clone(s.call(t, `{"newid":101,"target":"b"}`, "vmid", "7")); !errors.Is(err, quota.ErrNode) || s.created() != 0 {
		t.Errorf("a copy went to a node of someone else: %v", err)
	}
}

func TestRestoreLimits(t *testing.T) {
	const again = `{"vmid":7,"archive":"fast:backup/x","force":true}`
	for name, tt := range map[string]struct{ limits, body, want string }{
		"fits":               {`max_vcpus = 6`, `{"vmid":9,"archive":"fast:backup/x"}`, ""},
		"processors":         {`max_vcpus = 5`, `{"vmid":9,"archive":"fast:backup/x"}`, "vCPUs: 2/5 used, +4 requested exceeds quota"},
		"more processors":    {`max_vcpus = 6`, `{"vmid":9,"archive":"fast:backup/x","cores":3}`, "vCPUs: 2/6 used, +6 requested exceeds quota"},
		"memory":             {`max_ram_mb = 3000`, `{"vmid":9,"archive":"fast:backup/x"}`, "RAM: 1.0 GB/2.9 GB used, +2.0 GB requested exceeds quota"},
		"storage":            {`max_storage_mb = 20000`, `{"vmid":9,"archive":"fast:backup/x"}`, "Storage: 10.0 GB/19.5 GB used, +10.0 GB requested exceeds quota"},
		"guests":             {`max_vms = 1`, `{"vmid":9,"archive":"fast:backup/x"}`, "VMs: 1/1 used, cannot create additional VM"},
		"replaced":           {`max_vms = 1, max_vcpus = 4, max_ram_mb = 2048, max_storage_mb = 10240`, again, ""},
		"replaced by larger": {`max_vcpus = 3`, again, "vCPUs: 2/3 used, +2 requested exceeds quota"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStand(t)
			apitest.Exec(t, s.kit, `UPDATE vdc_quotas SET `+tt.limits)
			err := restore(s.call(t, tt.body))
			if tt.want == "" && err != nil || tt.want != "" && violations(err) != tt.want {
				t.Errorf("got %q (%v)", violations(err), err)
			}
			if (s.created() == 1) != (tt.want == "") {
				t.Error(s.changes)
			}
		})
	}
	t.Run("policy", func(t *testing.T) {
		s := newStand(t)
		apitest.Exec(t, s.kit, `UPDATE vdc_storage_policies SET quota_mb = 20000`)
		want := `Storage policy "Fast" (fast): 10.0 GB/19.5 GB used, +10.0 GB requested exceeds quota`
		if got := violations(restore(s.call(t, `{"vmid":9,"archive":"fast:backup/x"}`))); got != want {
			t.Error(got)
		}
	})
	t.Run("disks without a size", func(t *testing.T) {
		s := newStand(t)
		s.answers["/nodes/a/vzdump/extractconfig"] = `"scsi0: fast:vm-7-disk-0\n"`
		if err := restore(s.call(t, `{"vmid":9,"archive":"fast:backup/x"}`)); err != unverifiable {
			t.Error(err)
		}
	})
	t.Run("disks on the storage of someone else", func(t *testing.T) {
		for line, ok := range map[string]bool{
			"scsi0: other:vm-7-disk-0,size=1G": false, "efidisk0: other:vm-7-disk-1,size=4M": false, "tpmstate0: other:vm-7-disk-2,size=4M": false,
			"ide2: other:vm-7-cloudinit,media=cdrom": false, "ide2: other:iso/x.iso,media=cdrom": true, "unused0: other:vm-7-disk-3": true, "efidisk0: fast:vm-7-disk-1,size=4M": true,
		} {
			s := newStand(t)
			s.answers["/nodes/a/vzdump/extractconfig"] = `"` + line + `\n"`
			if err := restore(s.call(t, `{"vmid":9,"archive":"fast:backup/x"}`)); (err == nil) != ok || (s.created() == 1) != ok {
				t.Errorf("%s: %v", line, err)
			}
		}
	})
}

// An address stays with a guest that may have been made.
func TestLostAnswer(t *testing.T) {
	for name, want := range map[string]int{"refused": 0, "no answer": 1, "a proxy without an answer": 1, "not from Proxmox": 1, "a proxy without a connection": 0} {
		s := newStand(t)
		s.drop, s.answers["POST"] = name == "no answer", ""
		s.proxy = map[string]int{"a proxy without an answer": 596, "not from Proxmox": 200, "a proxy without a connection": 595}[name]
		apitest.Exec(t, s.kit, `UPDATE vdc_quotas SET max_vms = 2`)
		if err := create(s.call(t, `{"vmid":100,"net0":"virtio,bridge=net"}`)); err == nil {
			t.Error(name, "but no error")
		}
		s.mu.Lock()
		s.drop, s.proxy, s.answers["POST"] = false, 0, `"UPID:a:00000001:00000001:00000001:qmcreate:1:root@pam:"`
		s.mu.Unlock()
		var rows int
		if err := s.kit.DB.QueryRow(t.Context(), `SELECT count(*) FROM vdc_ipam_allocations`).Scan(&rows); err != nil || rows != want {
			t.Errorf("%s: %d addresses are taken (%v)", name, rows, err)
		}
		if s.created() != 1 {
			t.Errorf("%s: asked %d times", name, s.created())
		}
		if err := create(s.call(t, `{"vmid":101}`)); (err == nil) != (want == 0) {
			t.Errorf("%s: another guest: %v", name, err)
		}
	}
}

// A container without a number of cores may use all processors of its node.
func TestContainerWithoutCores(t *testing.T) {
	for name, tt := range map[string]struct{ body, status, want string }{
		"all of the node": {`{"vmid":100}`, `{"cpuinfo":{"cpus":8}}`, "vCPUs: 2/9 used, +8 requested exceeds quota"},
		"cores":           {`{"vmid":100,"cores":4}`, ``, "none"},
		"a limit":         {`{"vmid":100,"cpulimit":"7.5"}`, ``, "vCPUs: 2/9 used, +7.5 requested exceeds quota"},
		"a smaller node":  {`{"vmid":100}`, `{"cpuinfo":{"cpus":7}}`, "none"},
		"unread":          {`{"vmid":100}`, ``, "unverifiable"},
	} {
		s := newStand(t)
		s.answers["/nodes/a/status"] = tt.status
		apitest.Exec(t, s.kit, `UPDATE vdc_quotas SET max_vcpus = 9`)
		err := create(s.call(t, tt.body, "type", "lxc"))
		got := violations(err)
		if err == quota.Unverifiable {
			got = "unverifiable"
		}
		if got != tt.want || (err == nil) != (tt.want == "none") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	s := newStand(t)
	s.answers["/nodes/a/status"], s.answers["/nodes/a/lxc/8/config"] = `{"cpuinfo":{"cpus":8}}`, `{"cores":1,"memory":512,"digest":"d"}`
	s.answers["/cluster/resources"] = `[{"type":"lxc","vmid":8,"node":"a","pool":"` + s.pool + `","status":"stopped"}]`
	apitest.Exec(t, s.kit, `UPDATE vdc_quotas SET max_vcpus = 8`)
	if err := change(s.call(t, `{"delete":"cores"}`, "type", "lxc", "vmid", "8")); violations(err) != "vCPUs: 2/8 used, +7 requested exceeds quota" {
		t.Error("without its cores:", violations(err), err)
	}
}

// A card that goes gives its address back.
func TestCardThatGoes(t *testing.T) {
	s := newStand(t)
	s.answers["PUT"] = "null"
	apitest.Exec(t, s.kit, `INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid)
		VALUES ('i', 'v', 's', 'vn', 'c', '10.0.0.7', 167772167, 'BC:24:11:00:00:07', 7)`)
	if err := change(s.call(t, `{"delete":"net0"}`, "vmid", "7")); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.kit.DB.QueryRow(t.Context(), `SELECT count(*) FROM vdc_ipam_allocations`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("%d addresses are left (%v)", rows, err)
	}
}

func TestCount(t *testing.T) {
	s := newStand(t)
	for _, body := range []string{`{"vmid":100,"cores":"many"}`, `{"vmid":100,"cores":-4}`, `{"vmid":100,"memory":"lots"}`} {
		if err := create(s.call(t, body)); err == nil || s.created() != 0 {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestMemory(t *testing.T) {
	for _, tt := range []struct {
		now  any
		next any
		want string
	}{
		{"2048", 4096.0, "4096"},
		{"current=2048,hugepages=1", 4096.0, "current=4096,hugepages=1"},
		{"current=2048,hugepages=1", "current=1,x=2", "current=1,x=2"},
		{"current=2048,hugepages=1", "much", "much"},
	} {
		if got := keepMemory(tt.now, tt.next); got != tt.want {
			t.Errorf("%v to %v: %s", tt.now, tt.next, got)
		}
	}
}

func TestGrows(t *testing.T) {
	for _, tt := range []struct {
		size, now string
		want      float64
		ok        bool
	}{
		{"+10G", "5G", 10240, true}, {"10G", "5G", 5120, true}, {"5G", "10G", 0, true}, {"+1T", "", 1 << 20, true},
		{"+512M", "1G", 512, true}, {"7", "5G", 2048, true}, {"lots", "5G", 0, false}, {"", "", 0, false},
	} {
		if got, ok := grows(tt.size, tt.now); got != tt.want || ok != tt.ok {
			t.Errorf("%s on %s: %v %v", tt.size, tt.now, got, ok)
		}
	}
}

func TestChangesDisc(t *testing.T) {
	const now = "iso:iso/a.iso,media=cdrom,size=1G"
	for after, want := range map[string]bool{
		"none,media=cdrom":                                     true,
		"iso:iso/b.iso,media=cdrom":                            true,
		"iso:iso/b.iso,media=cdrom,size=2G":                    false,
		"iso:iso/b.iso,media=cdrom,ssd=1":                      false,
		"iso:iso/b.iso":                                        false,
		"iso:iso/../b.iso,media=cdrom":                         false,
		"fast:5,media=cdrom":                                   false,
		"iso:iso/b.iso,media=cdrom,import-from=x:y":            false,
		"fast:vm-7-cloudinit,media=cdrom":                      false,
		"iso:iso/b.iso,media=cdrom,media=disk":                 false,
		"iso:iso/b.iso,media=cdrom,size=1G,size=1G,file=x:y/z": false,
	} {
		if got := changesDisc(now, after); got != want {
			t.Errorf("%s: %v", after, got)
		}
	}
	if changesDisc("fast:vm-7-disk-0,size=1G", "none,media=cdrom") {
		t.Error("a disk is taken for a disc")
	}
}

func TestMergeTags(t *testing.T) {
	for _, tt := range []struct{ now, base, wanted, want string }{
		{"a;b", "a;b", "b;c", "b;c"},
		{"a;b;x", "a;b", "b;c", "b;x;c"},
		{"a", "a;gone", "a;gone", "a"},
		{"a;b", "a", "a", "a;b"},
		{"", "a", "", ""},
	} {
		if got := strings.Join(mergeTags(tt.now, tt.base, tt.wanted), ";"); got != tt.want {
			t.Errorf("%+v: %s", tt, got)
		}
	}
}

func TestCardRights(t *testing.T) {
	now := map[string]any{"net0": "virtio=BC:24:11:00:00:01,bridge=a,tag=5,trunks=1;2-3"}
	for line, want := range map[string]string{
		"virtio=bc-24-11-00-00-01,bridge=b,tag=05,trunks=3;1-2": "",
		"virtio,macaddr=BC:24:11:00:00:01,bridge=a,tag=5":       "vm.config.nic.vlan",
		"virtio,bridge=a,tag=5,trunks=1-3":                      "vm.config.nic.mac",
		"e1000=BC:24:11:00:00:02,bridge=a":                      "vm.config.nic.mac vm.config.nic.vlan",
	} {
		got, err := CardRights(loose.Object{"net0": line}, now, nil)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v %v", line, got, err)
		}
	}
	for _, line := range []string{"virtio,tag=0", "virtio,tag=4095", "virtio,tag=x", "virtio,trunks=5-4", "virtio=BC:24:11:00:00:01,macaddr=BC:24:11:00:00:02", "virtio,bridge=a,bridge=b"} {
		if _, err := CardRights(loose.Object{"net0": line}, now, nil); err == nil {
			t.Errorf("%s is accepted", line)
		}
	}
	if got := Filtered("virtio,firewall=0,bridge=a,firewall=1", true); got != "virtio,firewall=1,bridge=a" {
		t.Error(got)
	}
}

// A caller that sends the digest it saw changes nothing once the configuration is
// another one. Proxmox gets the digest too, for what happens in between.
func TestChangeOfWhatWasSeen(t *testing.T) {
	s := newStand(t)
	s.answers["/nodes/a/qemu/7/config"], s.answers["POST"] = `{"cores":1,"memory":"1024","digest":"d2"}`, "null"
	send := func(body string) error {
		return change(s.call(t, body, "vmid", "7"))
	}
	var refused *api.Refusal
	if err := send(`{"cores":2,"seen":"d1"}`); !errors.As(err, &refused) || refused.Status != http.StatusConflict || s.created() != 0 {
		t.Errorf("an old digest: %v, %q", err, s.changes)
	}
	if err := send(`{"cores":2,"seen":"d2"}`); err != nil || !strings.Contains(s.changes[0], "digest=d2") {
		t.Errorf("the digest of now: %v, %q", err, s.changes)
	}
	if err := send(`{"cores":2}`); err != nil || strings.Contains(s.changes[1], "digest") {
		t.Errorf("no digest: %v, %q", err, s.changes)
	}
}

// What a guest does not have any more after its next start, it still uses until then.
// Whoever reads the configuration has to hear of that.
func TestWhatWaitsForAStart(t *testing.T) {
	s := newStand(t)
	const config = "/nodes/a/qemu/7/config"
	s.answers[config] = `{"cores":4,"memory":"1024","digest":"d2","description":"x"}`
	show := func() string {
		c := s.call(t, "", "vmid", "7")
		if err := (&progress{}).show(c); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(c.W.(*httptest.ResponseRecorder).Body.String())
	}
	s.answers[config+"?current=1"] = `{"cores":2,"memory":"1024","digest":"d2","net0":"virtio=BC:24:11:00:00:07,bridge=net"}`
	if got, want := show(), `{"data":{"cores":4,"description":"x","digest":"d2","memory":"1024","pending":{"cores":4,"description":"x"},"pendingDelete":{"net0":"virtio=BC:24:11:00:00:07,bridge=net"}},"movedTo":null}`; got != want {
		t.Errorf("it shows %s, want %s", got, want)
	}
	s.answers[config+"?current=1"] = s.answers[config]
	if got, want := show(), `{"data":{"cores":4,"description":"x","digest":"d2","memory":"1024"},"movedTo":null}`; got != want {
		t.Errorf("when nothing waits, it shows %s, want %s", got, want)
	}
}
