package lab

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// BackupToken is the API token that a Backup Server accepts.
const BackupToken = "root@pam!lab:22222222-3333-4444-5555-666666666666"

// BackupServer stands in for a Proxmox Backup Server with one datastore. Each of
// its namespaces is a vault. Backups have the names they have there, and a cluster
// that uses such a vault has a storage of the kind "pbs".
type BackupServer struct {
	URL, Datastore string

	mu     sync.Mutex
	vaults map[string]*Vault
}

// NewBackupServer starts one.
func NewBackupServer(t testing.TB, datastore string) *BackupServer {
	t.Helper()
	b := &BackupServer{Datastore: datastore, vaults: map[string]*Vault{}}
	s := httptest.NewTLSServer(b)
	s.Config.ErrorLog = nil
	t.Cleanup(s.Close)
	b.URL = s.URL
	return b
}

// Vault returns a namespace, and makes it when it is not there.
func (b *BackupServer) Vault(namespace string) *Vault {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.vaults[namespace] == nil {
		b.vaults[namespace] = &Vault{datastore: b.Datastore, namespace: namespace}
	}
	return b.vaults[namespace]
}

func (b *BackupServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "PBSAPIToken="+BackupToken {
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	b.mu.Lock()
	v := b.vaults[r.URL.Query().Get("ns")]
	b.mu.Unlock()
	var answer any
	switch at := "/api2/json/admin/datastore/" + b.Datastore; r.Method + " " + r.URL.Path {
	case "GET /api2/json/version":
		answer = obj{"version": "4.1", "release": "2"}
	case "GET " + at + "/snapshots":
		if answer = []any{}; v != nil {
			answer = v.snapshots()
		}
	case "GET " + at + "/groups":
		answer = []any{}
	default:
		http.Error(w, "not implemented: "+r.Method+" "+r.URL.Path, http.StatusNotImplemented)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(obj{"data": answer})
}

// name is what a backup is called where it lies.
func (v *Vault) name(a Archive) string {
	at := time.Unix(a.Time, 0).UTC()
	if v.datastore != "" {
		return fmt.Sprintf("backup/%s/%d/%s", map[string]string{"qemu": "vm", "lxc": "ct"}[a.Kind], a.VMID, at.Format(time.RFC3339))
	}
	ext := map[string]string{"qemu": "vma.zst", "lxc": "tar.zst"}[a.Kind]
	return fmt.Sprintf("backup/vzdump-%s-%d-%s-%d.%s", a.Kind, a.VMID, at.Format("2006_01_02-15_04_05"), v.made, ext)
}

func (v *Vault) snapshots() []any {
	out := []any{}
	for _, a := range v.Archives() {
		out = append(out, obj{"backup-type": map[string]string{"qemu": "vm", "lxc": "ct"}[a.Kind], "backup-id": strconv.Itoa(a.VMID), "backup-time": a.Time, "size": 3 << 30,
			"comment": a.Notes, "owner": strings.Split(BackupToken, ":")[0], "files": []any{obj{"filename": "drive-scsi0.img.fidx"}}, "verification": obj{"state": "ok", "upid": "UPID:x"}})
	}
	return out
}
