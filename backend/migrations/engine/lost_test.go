package engine

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness"
)

// onNode gives a job a node whose shell is reply.
func onNode(t *testing.T, k *api.Kit, j *job, reply func(string) harness.SSHReply) {
	t.Helper()
	s := harness.NewSSH(t)
	s.ReplyWith(reply)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Keys.Encrypt(harness.SSHPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `UPDATE "Connection" SET "sshEnabled" = true, "sshPort" = $1, "sshUser" = 'root', "sshAuthMethod" = 'password', "sshPassEnc" = $2 WHERE id = 'target'`, s.Port, sealed); err != nil {
		t.Fatal(err)
	}
	j.conn = proxmox.Connection{ID: "target"}
	j.node = &node{job: j, name: "pve1", at: nodessh.Target{Host: "127.0.0.1", Port: s.Port}, op: nodessh.OpMigrateCommon}
	// The first contact shows the key of the node, and somebody confirms it.
	first := j.node.sh("true", 0)
	if first.HostKey == nil {
		t.Fatalf("no key was shown: %+v", first)
	}
	if ok, err := k.SSH.Keys.Confirm(t.Context(), first.HostKey.Endpoint, first.HostKey.Fingerprint, "somebody"); err != nil || !ok {
		t.Fatalf("the key was not confirmed: %v", err)
	}
}

// The answer to the pivot is lost, and for a while QEMU cannot be asked. The
// machine may run on its own disks then, so nothing of it may be undone.
func TestPivotAnswerLost(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		looks := 0
		gone, refuses, silent := true, false, ""
		onNode(t, k, j, func(command string) harness.SSHReply {
			switch {
			case strings.Contains(command, "block_job_complete") && refuses:
				return harness.SSHReply{Output: "Error: The active block job cannot be completed"}
			case strings.Contains(command, "block_job_complete") && silent != "":
				return harness.SSHReply{Output: silent}
			case strings.Contains(command, "block_job_complete"):
				return harness.SSHReply{Code: 255}
			case strings.Contains(command, "info block"):
				if looks++; looks == 1 && gone {
					return harness.SSHReply{Code: 255}
				}
				if refuses {
					return harness.SSHReply{Output: "sshfs-disk0 (#b1): /mnt/source/web-flat.vmdk (raw)"}
				}
				return harness.SSHReply{Output: "sshfs-disk0 (#b1): /dev/pve/vm-500-disk-0 (raw)"}
			}
			return harness.SSHReply{}
		})
		all := []mirror{{"sshfs-disk0", "/dev/pve/vm-500-disk-0", 0, gib}}
		r := &remote{cold: &cold{job: j, uses: true}}
		if err := r.pivot(all, now(), "%s GB in %ds"); err != nil || !r.ran || r.uses {
			t.Errorf("after a lost answer: %v, ran %t, uses the source %t", err, r.ran, r.uses)
		}
		// qm says that it lost QEMU, and ends well.
		looks, silent = 0, "ERROR: VM 500 qmp command failed - got timeout"
		r = &remote{cold: &cold{job: j, uses: true}}
		if err := r.pivot(all, now(), "%s GB in %ds"); err != nil || !r.ran || r.uses {
			t.Errorf("after an answer without QEMU: %v, ran %t, uses the source %t", err, r.ran, r.uses)
		}
		// A refusal that was heard leaves the machine on the source.
		gone, refuses = false, true
		r = &remote{cold: &cold{job: j, uses: true}}
		if err := r.pivot(all, now(), "%s GB in %ds"); err == nil || r.ran {
			t.Errorf("after a refusal: %v, ran %t", err, r.ran)
		}
		return nil
	})
}

// An image is made only where the node says that there was none.
func TestImageIsNew(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		var made []string
		answer := harness.SSHReply{}
		onNode(t, k, j, func(command string) harness.SSHReply {
			if strings.HasPrefix(command, "qemu-img create") {
				made = append(made, command)
			}
			if strings.HasPrefix(command, "(set -C") {
				return answer
			}
			return harness.SSHReply{}
		})
		cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"data":{}}`)) }))
		t.Cleanup(cluster.Close)
		apitest.Connect(t, k, "pve", cluster.URL, "root@pam!t=x")
		conn, err := k.Loader.PVE(t.Context(), proxmox.System("default"), "pve")
		if err != nil {
			t.Fatal(err)
		}
		conn.ID, j.vmid = "target", 500
		j.conn = conn
		for _, tc := range []struct {
			name   string
			answer harness.SSHReply
			ok     bool
		}{
			{"a new one", harness.SSHReply{Output: "NEW\n"}, true},
			{"one that is there", harness.SSHReply{Output: "cannot overwrite existing file", Code: 1}, false},
			{"no answer", harness.SSHReply{Code: 255}, false},
		} {
			answer, made, j.disks = tc.answer, nil, nil
			c := &cold{job: j, places: map[string]place{"files": {storage: "files", files: true, folder: "/mnt/files/images/500", format: "qcow2"}}}
			c.plan.kept = []kept{{storage: "files"}}
			c.disks = []hypervisors.Disk{{Size: gib}}
			err := (&remote{cold: c}).allocate()
			if (err == nil) != tc.ok || (len(made) == 1) != tc.ok || (len(j.disks) == 1) != tc.ok {
				t.Errorf("%s: %v, made %q, owns %d", tc.name, err, made, len(j.disks))
			}
		}
		return nil
	})
}

// Somebody else can have made a machine of that number while the answer was lost.
func TestLostCreationIsNotOurs(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	var deleted []string
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			panic(http.ErrAbortHandler)
		case r.Method == http.MethodDelete:
			deleted = append(deleted, r.URL.Path)
		case strings.HasSuffix(r.URL.Path, "/tasks"):
			_, _ = w.Write([]byte(`{"data":[{"upid":"UPID:pve1:1:1:1:qmcreate:500:other@pve:","starttime":1}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
	}))
	t.Cleanup(cluster.Close)
	apitest.Connect(t, k, "pve", cluster.URL, "root@pam!t=x")
	j.run(func(j *job) error {
		var err error
		if j.conn, err = k.Loader.PVE(t.Context(), proxmox.System("default"), "pve"); err != nil {
			t.Fatal(err)
		}
		j.vmid, j.want.Node = 500, "pve1"
		if err := j.create(form{{"vmid", "500"}}); err == nil || j.made {
			t.Errorf("the machine counts as ours: %v", err)
		}
		j.destroy()
		return nil
	})
	if deleted != nil {
		t.Errorf("deleted %q", deleted)
	}
}

func TestRBDCluster(t *testing.T) {
	for path, want := range map[string][2]string{
		"rbd/vm-1-disk-0": {"rbd/vm-1-disk-0", ""},
		"rbd/vm-1-disk-0:conf=/etc/pve/ceph.conf:id=admin:keyring=/etc/pve/priv/ceph.client.admin.keyring":                        {"rbd/vm-1-disk-0", ""},
		`rbd/ns/vm-1-disk-0:mon_host=10.0.0.1\:6789\;10.0.0.2:auth_supported=cephx:id=pve:keyring=/etc/pve/priv/ceph/far.keyring`: {"rbd/ns/vm-1-disk-0", " -c '/dev/null' -m '10.0.0.1:6789,10.0.0.2' --id 'pve' --keyring '/etc/pve/priv/ceph/far.keyring'"},
		`rbd/vm-1-disk-0:mon_host=[fd00\:\:1]\:6789:auth_supported=none`:                                                          {"rbd/vm-1-disk-0", " -c '/dev/null' -m '[fd00::1]:6789'"},
		"rbd/vm-1-disk-0:conf=/etc/pve/priv/ceph/far.conf:id=pve":                                                                 {"rbd/vm-1-disk-0", " -c '/etc/pve/priv/ceph/far.conf' --id 'pve'"},
	} {
		if image, options := rbdCluster(path); image != want[0] || options != want[1] {
			t.Errorf("%s: %q %q", path, image, options)
		}
	}
}

func TestLoginWithKey(t *testing.T) {
	for _, tc := range []struct {
		key       string
		passwords bool
	}{{"a key", false}, {"", true}} {
		e := &esxi{key: tc.key}
		if _, ssh := e.login(); strings.Contains(ssh, "PreferredAuthentications=keyboard-interactive,password") != tc.passwords {
			t.Errorf("with key %q: %s", tc.key, ssh)
		}
	}
}

// Machine 404 has its number in the address of each error about it.
func TestNotThere(t *testing.T) {
	for text, want := range map[string]bool{
		"PVE 503 /nodes/pve1/qemu/404/config: busy":                                                                false,
		"PVE 500 /nodes/pve1/qemu/404/config: Configuration file 'nodes/pve1/qemu-server/404.conf' does not exist": true,
	} {
		if got := notThere.MatchString(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

// Proxmox removes what a failed creation left, and then the number is free.
func TestFailedCreationIsNotOurs(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	var deleted []string
	silent, task := false, `"UPID:pve1:1:1:1:qmcreate:500:root@pam:"`
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if silent && r.Method == http.MethodGet {
			http.Error(w, "", http.StatusServiceUnavailable)
			return
		}
		switch r.Method {
		case http.MethodPost:
			_, _ = w.Write([]byte(`{"data":` + task + `}`))
		case http.MethodDelete:
			deleted = append(deleted, r.URL.Path)
		default:
			_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"no space"}}`))
		}
	}))
	t.Cleanup(cluster.Close)
	apitest.Connect(t, k, "pve", cluster.URL, "root@pam!t=x")
	j.run(func(j *job) error {
		var err error
		if j.conn, err = k.Loader.PVE(t.Context(), proxmox.System("default"), "pve"); err != nil {
			t.Fatal(err)
		}
		j.vmid, j.want.Node = 500, "pve1"
		if err := j.create(form{{"vmid", "500"}}); err == nil || !strings.Contains(err.Error(), "no space") {
			t.Errorf("a failed creation: %v", err)
		}
		j.destroy()
		silent = true
		if err := j.create(form{{"vmid", "500"}}); err == nil || j.made {
			t.Errorf("nobody knows how the creation ended: %v", err)
		}
		task = "null"
		if err := j.create(form{{"vmid", "500"}}); err == nil || j.made {
			t.Errorf("no task was named: %v", err)
		}
		j.destroy()
		return nil
	})
	if deleted != nil {
		t.Errorf("deleted %q", deleted)
	}
}

// Somebody rewrote the notes of the machine of a test, and it still runs on the
// files of the test.
func TestTestWithoutMark(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	var disk atomic.Value
	disk.Store("files:501/vm-501-test-j1-0.qcow2")
	var away atomic.Bool
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/cluster/resources"):
			_, _ = w.Write([]byte(`{"data":[{"type":"qemu","vmid":501,"node":"pve2"}]}`))
			return
		case strings.Contains(r.URL.Path, "/nodes/pve2/"):
		case away.Load():
			http.Error(w, "Configuration file 'nodes/pve1/qemu-server/501.conf' does not exist", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"description":"mine","scsi0":"` + disk.Load().(string) + `"}}`))
	}))
	t.Cleanup(cluster.Close)
	apitest.Connect(t, k, "pve", cluster.URL, "root@pam!t=x")
	j.run(func(j *job) error {
		var removed []string
		onNode(t, k, j, func(command string) harness.SSHReply {
			if strings.HasPrefix(command, "rm ") {
				removed = append(removed, command)
			}
			return harness.SSHReply{}
		})
		conn, err := k.Loader.PVE(t.Context(), proxmox.System("default"), "pve")
		if err != nil {
			t.Fatal(err)
		}
		conn.ID = "target"
		j.conn, j.id, j.want.Node = conn, "j1", "pve1"
		files := []string{"/mnt/files/images/501/vm-501-test-j1-0.qcow2"}
		if err := j.removeTest(501, files); err == nil || removed != nil {
			t.Errorf("%v, removed %q", err, removed)
		}
		away.Store(true)
		if err := j.removeTest(501, files); err == nil || removed != nil {
			t.Errorf("it moved to another node: %v, removed %q", err, removed)
		}
		// It is the machine of somebody else, who took the number.
		disk.Store("files:501/vm-501-disk-0.qcow2")
		if err := j.removeTest(501, files); err != nil || len(removed) != 1 {
			t.Errorf("another machine with the number: %v, removed %q", err, removed)
		}
		removed = nil
		disk.Store("files:501/vm-501-test-j1-0.qcow2")
		away.Store(false)
		// The migration waits for a person to delete it.
		time.AfterFunc(200*time.Millisecond, func() { disk.Store("files:501/vm-501-disk-0.qcow2") }) // the number is of another machine now
		if start := time.Now(); !j.gone(501, files, 20*time.Millisecond) || time.Since(start) < 150*time.Millisecond || len(removed) != 1 {
			t.Errorf("it did not wait, removed %q", removed)
		}
		removed = nil
		if err := j.removeTest(501, files); err != nil || len(removed) != 1 {
			t.Errorf("the files of a test that is gone: %v, removed %q", err, removed)
		}
		return nil
	})
}

const readyNode = "v2v-in-place\nvirtio-win\nsrvany\nnbd-chain\nv2v-version=2.7.1\nv2v-probed\nv2v-knows=2k25\nv2v-space=/var/tmp,53687091200,/\n"

// The answer to the start of the write-back is lost.
func TestCommitAnswerLost(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		launches, begun := 0, ""
		onNode(t, k, j, func(command string) harness.SSHReply {
			switch {
			case command == migrations.ConversionProbe:
				return harness.SSHReply{Output: readyNode}
			case strings.HasPrefix(command, "nohup bash -c "):
				if launches++; launches == 2 {
					return harness.SSHReply{Code: 255}
				}
				return harness.SSHReply{Output: "4242\n"}
			case strings.Contains(command, "/commit.log"):
				return harness.SSHReply{Output: begun, Code: map[bool]uint32{true: 255}[begun == ""]}
			case strings.Contains(command, "/commit-exit"):
				return harness.SSHReply{Output: "ok\n"}
			case strings.Contains(command, "/exit"):
				return harness.SSHReply{Output: "0\n"}
			case strings.Contains(command, "/v2v.log"):
				return harness.SSHReply{Output: `{"message":"This guest has virtio drivers installed.","type":"message"}` + "\n"}
			}
			return harness.SSHReply{}
		})
		for _, tc := range []struct {
			begun  string
			ok, no bool
		}{{"BEGUN\n", true, false}, {"NOT\n", false, false}, {"", false, true}} {
			launches, begun = 0, tc.begun
			o, err := j.node.convert(warmGuest{name: "web"}, []string{"/dev/pve/vm-500-disk-0"}, nil, func() error { return nil })
			if o.ok != tc.ok || o.written || (err != nil) != tc.no {
				t.Errorf("the node says %q: %+v %v", tc.begun, o, err)
			}
		}
		return nil
	})
}

// Proxmox answers a start with a task, and only its end says whether it worked.
func TestStartIsAwaited(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	exit := "OK"
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"data":"UPID:pve1:1:1:1:qmstart:500:root@pam:"}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"` + exit + `"}}`))
	}))
	t.Cleanup(cluster.Close)
	apitest.Connect(t, k, "pve", cluster.URL, "root@pam!t=x")
	j.run(func(j *job) error {
		var err error
		if j.conn, err = k.Loader.PVE(t.Context(), proxmox.System("default"), "pve"); err != nil {
			t.Fatal(err)
		}
		j.vmid, j.want.Node = 500, "pve1"
		for _, tc := range []struct {
			exit string
			runs bool
		}{{"OK", true}, {"WARNINGS: 1", true}, {"start failed: not enough memory", false}} {
			if exit = tc.exit; j.start("started") != tc.runs {
				t.Errorf("%s: it does not say %t", exit, tc.runs)
			}
		}
		return nil
	})
}

// The last job cleans up, and only what a job made.
func TestCommon(t *testing.T) {
	_, e := quiet(t)
	c, made, cleaned := e.commonOf("share"), 0, 0
	enter := func(ours bool) {
		if err := c.enter(func() (bool, error) { made++; return ours, nil }); err != nil {
			t.Error(err)
		}
	}
	leave := func() { c.leave(func() { cleaned++ }) }
	enter(true)
	enter(true)
	leave()
	if made != 1 || cleaned != 0 {
		t.Errorf("one still uses it: made %d, cleaned %d", made, cleaned)
	}
	leave()
	if cleaned != 1 {
		t.Error("the last one does not clean up")
	}
	enter(false) // the operator mounted it
	leave()
	if made != 2 || cleaned != 1 {
		t.Errorf("made %d, cleaned %d", made, cleaned)
	}
	if err := c.enter(func() (bool, error) { return false, http.ErrAbortHandler }); err == nil || c.users != 0 {
		t.Errorf("a failure counts as a user: %v", err)
	}
	if e.commonOf("share") != c || e.commonOf("other") == c {
		t.Error("the names are mixed up")
	}
}

func TestManyDisks(t *testing.T) {
	for i, want := range map[int]string{0: "a", 25: "z", 26: "aa", 27: "ab", 51: "az", 52: "ba", 701: "zz", 702: "aaa"} {
		if got := diskLetters(i); got != want {
			t.Errorf("disk %d is %s, not %s", i, got, want)
		}
	}
	var disks, files []string
	for i := range 30 {
		disks, files = append(disks, "/d/"+strconv.Itoa(i)), append(files, "web-sd"+diskLetters(i))
	}
	for _, text := range []string{domain("web", 1024, 1, disks), warmGuest{name: "web"}.domain("/d", 30, false)} {
		for i := range 30 {
			if n := strings.Count(text, "sd"+diskLetters(i)+"'") + strings.Count(text, "sd"+diskLetters(i)+`"`); n != 1 {
				t.Errorf("disk %d is there %d times", i, n)
			}
		}
	}
	sorted := slices.Sorted(slices.Values(files))
	slices.SortStableFunc(sorted, byLetters)
	if !slices.Equal(sorted, files) {
		t.Errorf("the disks are in the order %v", sorted)
	}
}

// A cold migration that cannot work leaves the machine on.
func TestRefusedBeforePowerOff(t *testing.T) {
	k, e := quiet(t)
	j := ready(t, k, e)
	j.run(func(j *job) error {
		// It has no session at the source, so to turn the machine off would panic.
		c := &cold{job: j, m: &hypervisors.Machine{Power: "poweredOn"}, esx: &esxi{}, disks: []hypervisors.Disk{{Datastore: "vsanDatastore", Path: "web/web.vmdk"}}}
		if err := c.checkSource(); err == nil || !strings.Contains(err.Error(), "vSAN") {
			t.Errorf("a disk on vSAN: %v", err)
		}
		c.disks[0].Datastore, c.boot = "ds1", true
		if err := c.checkSource(); err == nil || !strings.Contains(err.Error(), "SSH") {
			t.Errorf("a boot without SSH: %v", err)
		}
		c.boot = false
		if err := c.checkSource(); err != nil {
			t.Errorf("a machine that can be copied: %v", err)
		}
		return nil
	})
}
