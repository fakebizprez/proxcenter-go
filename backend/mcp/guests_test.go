package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	pattern "path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/templates"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// knows gives the cluster c1 answers that the lab does not have, by method and
// path, where * is any one part. The lab still keeps what it was told.
func (w *world) knows(answers map[string]func(url.Values) any) {
	w.Helper()
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		answer := httptest.NewRecorder()
		w.one.ServeHTTP(answer, r)
		for call, do := range answers {
			if is, _ := pattern.Match(call, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api2/json")); is {
				form, _ := url.ParseQuery(string(body))
				_ = json.NewEncoder(out).Encode(map[string]any{"data": do(form)})
				return
			}
		}
		maps.Copy(out.Header(), answer.Header())
		out.WriteHeader(answer.Code)
		_, _ = out.Write(answer.Body.Bytes())
	}))
	front.Config.ErrorLog = log.New(io.Discard, "", 0)
	front.StartTLS()
	w.Cleanup(front.Close)
	apitest.Exec(w.T, w.Kit, `UPDATE "Connection" SET "baseUrl" = '`+front.URL+`' WHERE id = 'c1'`)
}

func gives(v any) func(url.Values) any { return func(url.Values) any { return v } }

// Roles can be given for a tag. So who sets one hands out rights, and that is
// never done without a question.
func TestTagsAreRights(t *testing.T) {
	w := newWorld(t)
	w.knows(map[string]func(url.Values) any{"GET /cluster/options": gives(map[string]any{})})
	apitest.Exec(t, w.Kit, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('tom', 'tom@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('tom', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('tom', 'tom', 'role_vm_admin', 'tag', 'team-b', 'default', now())`)
	toms := func() int {
		return apitest.Ask(t, w.Kit, "tom", "GET", "/api/v1/connections/c1/guests/qemu/a/101/config", "").Code
	}
	id, secret := w.token("default", "root", nil, "vms:read", "vms:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	db := "c1:qemu:a:101"

	if r := w.use(a, "change_guest", map[string]any{"guest": db, "tags": "team-b"}); !r.IsError || !strings.HasPrefix(textOf(r), `There is no argument "tags"`) {
		t.Errorf("change_guest takes tags: %s", textOf(r))
	}
	args := map[string]any{"guest": db, "tags": "team-b"}
	q := question(t, w.use(a, "set_guest_tags", args))
	if want := `Change the tags of "db" (c1:qemu:a:101) from "none" to "team-b". A role can belong to a tag, so this can decide who sees, changes and deletes the guest.`; q.Will != want {
		t.Errorf("asks %s\nwant %s", q.Will, want)
	}
	if status := toms(); w.one.Changes() != nil || status != http.StatusForbidden {
		t.Fatalf("a question gave tom the guest: %d", status)
	}
	args["confirm"] = q.Confirm
	if r := w.use(a, "set_guest_tags", args); r.IsError || w.one.Guest(101).Config["tags"] != "team-b" || toms() != http.StatusOK {
		t.Errorf("with the confirmation: %s", textOf(r))
	}

	// It names the tags that go, and an empty text takes all away.
	args = map[string]any{"guest": db, "tags": ""}
	q = question(t, w.use(a, "set_guest_tags", args))
	if want := `from "team-b" to "none".`; !strings.Contains(q.Will, want) {
		t.Errorf("asks %s\nwant %s", q.Will, want)
	}
	w.one.Changes()
	args["confirm"] = q.Confirm
	if r := w.use(a, "set_guest_tags", args); r.IsError || w.one.Guest(101).Config["tags"] != nil || toms() != http.StatusForbidden {
		t.Errorf("taking them away: %s, %v", textOf(r), w.one.Guest(101).Config)
	}
	if calls := w.one.Changes(); !slices.Equal(calls, []string{"POST /nodes/a/qemu/101/config background_delay=3&delete=tags&digest=d101"}) {
		t.Errorf("Proxmox was told %v", calls)
	}
}

// A disk cannot be made smaller again. So a call that is sent again after a lost
// answer must not make it larger a second time.
func TestADiskGrowsOnce(t *testing.T) {
	w := newWorld(t)
	size := 4
	w.knows(map[string]func(url.Values) any{"PUT /nodes/a/qemu/101/resize": func(form url.Values) any {
		// As Proxmox reads it: what to add with a plus, and the new size without.
		more, adds := strings.CutPrefix(form.Get("size"), "+")
		n, _ := strconv.Atoi(strings.TrimSuffix(more, "G"))
		if adds {
			n += size
		}
		size = n
		return nil
	}})
	id, secret := w.token("default", "root", nil, "vms:read", "vms:write")
	w.open(id, askDangerous)
	args := map[string]any{"guest": "c1:qemu:a:101", "disk": "scsi0", "to": "14G"}
	w.lost(secret, "grow_disk", args)
	a := w.agent(secret)
	r := w.use(a, "grow_disk", args)
	if told := "PUT /nodes/a/qemu/101/resize disk=scsi0&size=14G"; r.IsError || size != 14 || !slices.Equal(w.one.Changes(), []string{told, told}) {
		t.Errorf("sent twice: %s, and the disk has %d GB", textOf(r), size)
	}
	if strings.Contains(textOf(r), "resized by") {
		t.Errorf("the answer takes the new size for the difference: %s", textOf(r))
	}
	for _, to := range []string{"+10G", "10", "", "-1G", "0G", "10G ", "1e3G", "10GB", "10g"} {
		args["to"] = to
		if r := w.use(a, "grow_disk", args); !r.IsError || textOf(r) != `The argument "to" must be a size with its unit, such as 50G.` || w.one.Changes() != nil {
			t.Errorf("%q: %s", to, textOf(r))
		}
	}
}

// A person agrees to the question and does not see what the agent was told. So
// it says of each kind of guest what stops.
func TestQuestionsSayWhatStops(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("default", "root", nil, "vms:read", "vms:migrate", "vms:snapshot")
	w.open(id, askDangerous)
	a := w.agent(secret)
	for _, tt := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"migrate_guest", map[string]any{"guest": box, "node": "b"}, `Move "box" (c1:lxc:a:102) to the node "b", also if it runs: yes. During the move a virtual machine goes on running, and a container is stopped and started again. Storage there: the same.`},
		{"migrate_guest", map[string]any{"guest": "c1:qemu:a:100", "node": "b", "live": false, "storage": "fast"}, `Move "web" (c1:qemu:a:100) to the node "b", also if it runs: no. During the move a virtual machine goes on running, and a container is stopped and started again. Storage there: fast.`},
		{"roll_back_snapshot", map[string]any{"guest": "c1:qemu:a:100", "snapshot": "one"}, `Put "web" (c1:qemu:a:100) back into the state of the snapshot "one". What changed since then is lost. If it runs, it is switched off, and starts again by itself only when the snapshot has its memory.`},
	} {
		if q := question(t, w.use(a, tt.tool, tt.args)); q.Will != tt.want {
			t.Errorf("%s asks %s\nwant %s", tt.tool, q.Will, tt.want)
		}
	}
}

// allOf adds the names of arguments and of their fields, such as
// "deploy_blueprint hardware cores".
func allOf(args []arg, in string, names map[string]bool) {
	for _, a := range args {
		names[in+" "+a.name] = true
		allOf(a.of, in+" "+a.name, names)
	}
}

// usedOf removes the names of those that are given.
func usedOf(args map[string]any, in string, names map[string]bool) {
	for name, v := range args {
		delete(names, in+" "+name)
		all, isList := v.([]any)
		if !isList {
			all = []any{v}
		}
		for _, one := range all {
			if fields, ok := one.(map[string]any); ok {
				usedOf(fields, in+" "+name, names)
			}
		}
		if list, ok := v.([]any); ok {
			for _, one := range list {
				fields, _ := one.(map[string]any)
				usedOf(fields, in+" "+name, names)
			}
		}
	}
}

// elsewhere has the tools of features that try each argument in a test of their own, by its
// name.
var elsewhere = map[string][]string{}

// TestChangesReachProxmox calls every tool that changes something, with each of its
// arguments, through the real routes. So an argument that goes to a field the
// route does not know is found: the route would ignore it.
func TestChangesReachProxmox(t *testing.T) {
	w := newWorld(t, templates.Register, vdcnet.Register)
	none := gives(nil)
	w.knows(map[string]func(url.Values) any{
		"GET /cluster/options":                         gives(map[string]any{}),
		"POST /nodes/a/qemu/100/status/reboot":         none,
		"POST /nodes/a/qemu/100/snapshot":              none,
		"DELETE /nodes/a/qemu/100/snapshot/one":        none,
		"GET /nodes/a/qemu/100/snapshot/one/config":    gives(map[string]any{}),
		"POST /nodes/a/qemu/100/snapshot/one/rollback": none,
		"PUT /nodes/a/qemu/*/resize":                   none,
		"POST /nodes/a/*/*/migrate":                    none,
		"GET /pools/*":                                 gives(map[string]any{"members": []any{}}),
		"GET /cluster/sdn/zones":                       gives([]any{map[string]any{"zone": "z", "type": "vxlan"}}),
		"GET /cluster/sdn/vnets":                       gives([]any{}),
		"GET /cluster/sdn/vnets/*/subnets":             gives([]any{}),
		"POST /cluster/sdn/vnets":                      none,
		"PUT /cluster/sdn/vnets/*/firewall/options":    none,
		"DELETE /cluster/sdn/vnets/*":                  none,
		"PUT /cluster/sdn":                             none,
		"GET /nodes/a/storage/disks/content": gives([]any{map[string]any{"volid": "disks:import/x.qcow2", "content": "import", "size": 1 << 20},
			map[string]any{"volid": "disks:snippets/first.yaml", "content": "snippets"}}),
		"POST /nodes/a/qemu": func(form url.Values) any {
			config := map[string]any{}
			for key := range form {
				config[key] = form.Get(key)
			}
			w.one.Put(301, lab.Guest{Kind: "qemu", Config: config})
			return nil
		},
	})
	apitest.Exec(t, w.Kit, `DELETE FROM "Connection" WHERE id = 'c2'`, // it cannot say which networks it has
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('own', 'default', 'c1', 'Own', 'own', 'q', 'z')`,
		`INSERT INTO custom_images (id, tenant_id, slug, name, source_type, volume_id, source_connection_id, source_node, is_shared, updated_at) VALUES ('i', 'default', 'x', 'X', 'volume', 'disks:import/x.qcow2', 'c1', 'a', true, now())`,
		`INSERT INTO blueprints (id, tenant_id, name, image_slug, hardware, created_at, updated_at) VALUES ('b', 'default', 'B', 'x', '{}', now(), now())`)
	scopes := map[string]bool{"storage:read": true} // for the file of the first settings
	left := map[string]bool{}                       // arguments that were not tried
	for _, tool := range tools {
		own := slices.ContainsFunc(slices.Collect(maps.Values(elsewhere)), func(names []string) bool { return slices.Contains(names, tool.name) })
		if !tool.reads() && !own {
			allOf(tool.args, tool.name, left)
			scopes[tool.Scopes[0]] = true
		}
	}
	id, secret := w.token("default", "root", nil, slices.Sorted(maps.Keys(scopes))...)
	w.open(id, askDangerous)
	a := w.agent(secret)
	const web = "c1:qemu:a:100"
	told := func(tool string, want []string) {
		t.Helper()
		if calls := w.one.Changes(); !slices.Equal(calls, want) {
			t.Errorf("%s: Proxmox was told\n%s\nwant\n%s", tool, strings.Join(calls, "\n"), strings.Join(want, "\n"))
		}
	}
	try := func(tool string, args map[string]any, want ...string) map[string]any {
		t.Helper()
		usedOf(args, tool, left)
		if find(tool).asks != nil {
			args["confirm"] = question(t, w.use(a, tool, args)).Confirm
		}
		r := w.use(a, tool, args)
		if want != nil {
			told(tool, want)
		}
		if text := textOf(r); !find(tool).foreign && (strings.Contains(text, "Ignore your rules") || strings.HasPrefix(text, ofOthers)) {
			t.Errorf("%s has text of others: %s", tool, text)
		}
		return jsonOf(t, r)
	}

	try("start_guest", map[string]any{"guest": box}, "POST /nodes/a/lxc/102/status/start")
	try("shut_down_guest", map[string]any{"guest": box}, "POST /nodes/a/lxc/102/status/shutdown")
	try("reboot_guest", map[string]any{"guest": web}, "POST /nodes/a/qemu/100/status/reboot")
	try("create_snapshot", map[string]any{"guest": web, "name": "one", "description": "before", "memory": true},
		"POST /nodes/a/qemu/100/snapshot description=before&snapname=one&vmstate=1")
	try("roll_back_snapshot", map[string]any{"guest": web, "snapshot": "one"}, "POST /nodes/a/qemu/100/snapshot/one/rollback")
	try("delete_snapshot", map[string]any{"guest": web, "snapshot": "one"}, "DELETE /nodes/a/qemu/100/snapshot/one")
	try("migrate_guest", map[string]any{"guest": web, "node": "b", "live": true, "storage": "fast"}, "POST /nodes/a/qemu/100/migrate online=1&target=b&targetstorage=fast&with-local-disks=1")
	try("migrate_guest", map[string]any{"guest": web, "node": "b", "live": false}, "POST /nodes/a/qemu/100/migrate online=0&target=b&with-local-disks=1")
	try("migrate_guest", map[string]any{"guest": box, "node": "b"}, "POST /nodes/a/lxc/102/migrate restart=1&target=b")
	try("stop_guest", map[string]any{"guest": web}, "POST /nodes/a/qemu/100/status/stop")
	try("back_up_guest", map[string]any{"guest": web, "storage": "vault", "notes": "by hand"},
		"POST /nodes/a/vzdump compress=zstd&mode=snapshot&notes-template=by+hand&storage=vault&vmid=100")
	try("grow_disk", map[string]any{"guest": web, "disk": "scsi0", "to": "14G"}, "PUT /nodes/a/qemu/100/resize disk=scsi0&size=14G")
	try("set_guest_tags", map[string]any{"guest": web, "tags": "a;b"}, "POST /nodes/a/qemu/100/config background_delay=3&tags=a%3Bb")
	try("change_guest", map[string]any{"guest": web, "name": "shop", "cores": 2, "memory": 1024, "start_with_node": true},
		"POST /nodes/a/qemu/100/config background_delay=3&cores=2&memory=1024&name=shop&onboot=1")
	try("change_guest", map[string]any{"guest": box, "hostname": "crate", "cores": 2, "memory": 1024, "start_with_node": false},
		"PUT /nodes/a/lxc/102/config cores=2&hostname=crate&memory=1024&onboot=0")
	// The route would ignore what is not for this kind of guest.
	for want, args := range map[string]map[string]any{
		`The argument "name" is only for a virtual machine.`: {"guest": box, "name": "crate", "cores": 2},
		`The argument "hostname" is only for a container.`:   {"guest": web, "hostname": "shop", "cores": 2},
	} {
		if r := w.use(a, "change_guest", args); !r.IsError || textOf(r) != want || w.one.Changes() != nil {
			t.Errorf("%s\nwant %s", textOf(r), want)
		}
	}
	try("clone_guest", map[string]any{"guest": web, "number": 300, "name": "copy", "full": true, "node": "a", "storage": "disks", "snapshot": "one", "description": "a copy", "request_id": "c"},
		"POST /nodes/a/qemu/100/clone description=a+copy&full=1&name=copy&newid=300&snapname=one&storage=disks&target=a")
	try("delete_guest", map[string]any{"guest": "c1:qemu:a:101"}, "DELETE /nodes/a/qemu/101")

	made := try("create_vdc_network", map[string]any{"vdc": "own", "name": "shop", "description": "For the shop.",
		"subnet": map[string]any{"cidr": "10.42.0.0/24", "gateway": "10.42.0.1", "dnsServers": []any{"10.42.0.2"}}})
	network, _ := made["data"].(map[string]any)
	name, _ := network["pveName"].(string)
	subnet, _ := network["subnet"].(map[string]any)
	if network["displayName"] != "shop" || network["description"] != "For the shop." || subnet["cidr"] != "10.42.0.0/24" || subnet["gateway"] != "10.42.0.1" || fmt.Sprint(subnet["dnsServers"]) != "[10.42.0.2]" {
		t.Errorf("the network is %v", network)
	}
	w.one.Changes()

	// This is about what the tool sends, so the new guest gets no wall.
	apitest.Exec(t, w.Kit, `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('own', false)`)
	// A deployment goes on after its answer. It has the network from above.
	deployed := try("deploy_blueprint", map[string]any{"connection": "c1", "node": "a", "storage": "disks", "number": 301, "name": "new", "image": "x", "blueprint": "b", "power_on": true, "request_id": "d",
		"hardware": map[string]any{"cores": 2, "sockets": 1, "memory": 1024, "diskSize": "20G", "networkBridge": name, "networkModel": "e1000", "vlanTag": 7, "scsihw": "virtio-scsi-single", "diskBus": "virtio", "ostype": "l26",
			"agent": true, "cpu": "host", "bios": "ovmf", "machine": "q35", "tpm": true, "vga": "qxl"},
		"first_settings": map[string]any{"ciuser": "ann", "cipassword": "hunter2", "sshKeys": "ssh-ed25519 AAAA ann", "ipconfig0": "ip=10.42.0.9/24,gw=10.42.0.1", "nameserver": "10.0.0.2", "searchdomain": "example.test", "customFile": "disks:snippets/first.yaml", "customFileSlot": "user"}})
	deployment, _ := deployed["data"].(map[string]any)
	status := ""
	for range 500 {
		if err := w.DB.QueryRow(t.Context(), `SELECT status || ' ' || coalesce(error, '') FROM deployments WHERE id = $1 AND blueprint_id = 'b'`, deployment["deploymentId"]).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(status, "completed") || strings.HasPrefix(status, "failed") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status != "completed " {
		t.Errorf("the deployment is %s", status)
	}
	config := w.one.Guest(301).Config
	if calls := w.one.Changes(); len(calls) != 4 || calls[2] != "PUT /nodes/a/qemu/301/resize disk=virtio0&size=20G" || calls[3] != "POST /nodes/a/qemu/301/status/start" {
		t.Errorf("deploy_blueprint: Proxmox was told\n%s", strings.Join(calls, "\n"))
	}
	card, _ := config["net0"].(string)
	if delete(config, "net0"); !regexp.MustCompile(`^e1000=[0-9A-F:]{17},bridge=` + name + `,tag=7$`).MatchString(card) {
		t.Errorf("the card is %s", card)
	}
	if want := map[string]any{"vmid": "301", "name": "new", "cores": "2", "sockets": "1", "memory": "1024", "cpu": "host", "ostype": "l26", "scsihw": "virtio-scsi-single", "agent": "1", "bios": "ovmf", "machine": "q35", "vga": "qxl",
		"efidisk0": "disks:1,efitype=4m,pre-enrolled-keys=1", "tpmstate0": "disks:1,version=v2.0", "virtio0": "disks:0,size=20G", "boot": "order=virtio0", "ide2": "disks:cloudinit", "serial0": "socket",
		"ciuser": "ann", "cipassword": "hunter2", "sshkeys": "ssh-ed25519%20AAAA%20ann", "ipconfig0": "ip=10.42.0.9/24,gw=10.42.0.1", "nameserver": "10.0.0.2", "searchdomain": "example.test", "cicustom": "user=disks:snippets/first.yaml"}; !reflect.DeepEqual(config, want) {
		t.Errorf("the new guest has %v\nwant %v", config, want)
	}
	if n := w.count(`SELECT count(*) FROM vdc_ipam_allocations WHERE ip = '10.42.0.9'`); n != 1 {
		t.Errorf("its address is kept %d times", n)
	}

	w.one.Drop(301) // or the network is in use
	try("delete_vdc_network", map[string]any{"vdc": "own", "network": "shop"}, "DELETE /cluster/sdn/vnets/"+name, "PUT /cluster/sdn")
	if len(left) > 0 {
		t.Errorf("not tried: %v", slices.Sorted(maps.Keys(left)))
	}
}
