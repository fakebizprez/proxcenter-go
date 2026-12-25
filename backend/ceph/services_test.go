package ceph

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

func TestServices(t *testing.T) {
	c := newCluster(t)
	c.answers["/nodes/pve1/ceph/mon"] = `[{"name":"pve1","host":"pve1","state":"leader"},{"name":"pve2","host":"pve2","state":"peon"}]`
	c.answers["/nodes/pve1/ceph/mgr"] = `[{"name":"pve1","host":"pve1","state":"active"},{"name":"pve2","host":"pve2","state":"stopped"}]`
	c.answers["/nodes/pve1/ceph/mds"] = `[{"name":"files","host":"pve1","state":"up:active"}]`
	remove, add, ask := ofNode("storage.admin", removeService, found), ofNode("storage.admin", addFileServer, found), ofNode("storage.admin", safety, found)
	const unsafe = `{"safe":false,"status":"not enough monitors would be available"}`
	for _, tt := range []struct {
		name, user string
		do         func(*api.Call) error
		body       string
		says       string // of Ceph
		query      string
		params     []string
		status     int
		text       string
		change     string
	}{
		{"a monitor", "ann", remove, "", `{"safe":true}`, "", []string{"service", "mon.pve1"}, 200, `"service":"mon.pve1"`, "DELETE /nodes/pve1/ceph/mon/pve1"},
		{"a monitor that is needed", "root", remove, "", unsafe, "force=1", []string{"service", "mon.pve1"}, 409, "not enough monitors", ""},
		{"a monitor when Ceph is silent", "root", remove, "", `{}`, "force=1", []string{"service", "mon.pve1"}, 409, "could not be asked", ""},
		{"a monitor of another node", "root", remove, "", `{"safe":true}`, "", []string{"service", "mon.pve2"}, 400, "is not on pve1", ""},
		{"a monitor nobody knows", "root", remove, "", `{"safe":true}`, "", []string{"service", "mon.x"}, 400, "is not on pve1", ""},
		{"the last manager", "root", remove, "", `{"safe":true}`, "", []string{"service", "mgr.pve1"}, 409, "the only manager", ""},
		{"the last manager all the same", "root", remove, "", "", "force=1", []string{"service", "mgr.pve1"}, 200, `"forced":true`, "DELETE /nodes/pve1/ceph/mgr/pve1"},
		{"a metadata server in use", "root", remove, "", unsafe, "", []string{"service", "mds.files"}, 409, `"canInsist":true`, ""},
		{"it goes all the same", "root", remove, "", unsafe, "force=1", []string{"service", "mds.files"}, 200, "", "DELETE /nodes/pve1/ceph/mds/files"},
		{"an OSD goes another way", "root", remove, "", `{"safe":true}`, "force=1", []string{"service", "osd.1"}, 400, "Invalid service name", ""},
		{"a path", "root", remove, "", `{"safe":true}`, "", []string{"service", "mon.a/../b"}, 400, "Invalid service name", ""},
		{"another node", "ann", remove, "", `{"safe":true}`, "", []string{"service", "mon.pve2", "node", "pve2"}, 403, "", ""},
		{"a metadata server", "ann", add, `{}`, "", "", nil, 200, `"service":"mds.pve1"`, "POST /nodes/pve1/ceph/mds/pve1"},
		{"a second one", "root", add, `{"name":"files-2"}`, "", "", nil, 200, `"service":"mds.files-2"`, "POST /nodes/pve1/ceph/mds/files-2"},
		{"one that starts with a digit", "root", add, `{"name":"2files"}`, "", "", nil, 400, "a letter first", ""},
		{"one on another node", "ann", add, `{}`, "", "", []string{"node", "pve2"}, 403, "", ""},
		{"what Ceph says", "ann", ask, "", unsafe, "service=mon.pve1&action=destroy", nil, 200, "not enough monitors", ""},
		{"what it says of a manager", "root", ask, "", "", "service=mgr.pve1&action=destroy", nil, 200, `"safe":false`, ""},
		{"when it is silent", "root", ask, "", "", "service=osd.1&action=stop", nil, 200, `"safe":null`, ""},
		{"another action", "root", ask, "", "", "service=osd.1&action=purge", nil, 400, "", ""},
		{"asked of another node", "ann", ask, "", "", "service=osd.1&action=stop", []string{"node", "pve2"}, 403, "", ""},
	} {
		c.answers["/nodes/pve1/ceph/cmd-safety"] = tt.says
		do := func(call *api.Call) error { call.R.URL.RawQuery = tt.query; return tt.do(call) }
		status, body, changes := c.call(t, tt.user, do, tt.body, tt.params...)
		if got := strings.Join(changes, "; "); status != tt.status || !strings.Contains(body, tt.text) || got != tt.change {
			t.Errorf("%s: %d %s, changed %q", tt.name, status, body, got)
		}
	}
}

func TestFileSystems(t *testing.T) {
	c := newCluster(t)
	c.answers["/nodes/pve1/ceph/fs"] = `[{"name":"files","metadata_pool":"files_metadata","data_pool":"files_data"}]`
	add, remove, all := onCluster("storage.admin", addFileSystem, found), onCluster("storage.admin", deleteFileSystem, found), onCluster("storage.admin", fileSystems, found)
	on, off := `[{"type":"cephfs","storage":"shared","fs-name":"files"},{"type":"cephfs","storage":"far","monhost":"10.0.0.9"}]`, `[{"type":"cephfs","storage":"shared","disable":1}]`
	for _, tt := range []struct {
		name, user, body, storages, query, fs string
		do                                    func(*api.Call) error
		status                                int
		text, change                          string
	}{
		{"a new one", "root", `{"name":"files2","addStorage":true}`, "", "", "", add, 200, `"node":"pve1"`, "POST /nodes/pve1/ceph/fs/files2 pg_num=32&add-storage=1"},
		{"a bad name", "root", `{"name":"a/b"}`, "", "", "", add, 400, "Name", ""},
		{"too few groups", "root", `{"name":"a","groups":4}`, "", "", "", add, 400, "Placement groups", ""},
		{"by someone who holds one node", "ann", `{"name":"a"}`, "", "", "", add, 403, "", ""},
		{"the list", "root", "", on, "", "", all, 200, `"storages":["shared"]`, ""},
		{"the list for someone who holds one node", "ann", "", on, "", "", all, 403, "", ""},
		{"one in use", "root", "", on, "removeStorages=1", "files", remove, 409, "still use it: shared.", ""},
		{"one with its storage off", "root", "", off, "", "files", remove, 200, "", "DELETE /nodes/pve1/ceph/fs/files"},
		{"with its pools", "root", "", off, "removePools=1&removeStorages=1", "files", remove, 200, "", "DELETE /nodes/pve1/ceph/fs/files"},
		{"one that is not there", "root", "", "[]", "", "other", remove, 400, "no filesystem", ""},
		{"removed by someone who holds one node", "ann", "", "[]", "", "files", remove, 403, "", ""},
	} {
		c.answers["/storage"] = tt.storages
		do := func(call *api.Call) error { call.R.URL.RawQuery = tt.query; return tt.do(call) }
		status, body, changes := c.call(t, tt.user, do, tt.body, "fs", tt.fs)
		if got := strings.Join(changes, "; "); status != tt.status || !strings.Contains(body, tt.text) || got != tt.change {
			t.Errorf("%s: %d %s, changed %q", tt.name, status, body, got)
		}
	}
}
