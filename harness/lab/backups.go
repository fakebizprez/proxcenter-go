package lab

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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
	case "GET /api2/json/admin/datastore":
		answer = []any{obj{"store": b.Datastore}}
	case "GET " + at + "/namespace":
		answer = b.namespaces()
	case "DELETE " + at + "/snapshots":
		if refusal := v.remove(r.URL.Query()); refusal != "" {
			http.Error(w, refusal, http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "not implemented: "+r.Method+" "+r.URL.Path, http.StatusNotImplemented)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(obj{"data": answer})
}

func (b *BackupServer) namespaces() []any {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []any{obj{"ns": ""}}
	for _, name := range slices.Sorted(maps.Keys(b.vaults)) {
		if name != "" {
			out = append(out, obj{"ns": name})
		}
	}
	return out
}

// remove deletes a backup, and says why not.
func (v *Vault) remove(which url.Values) string {
	if v == nil {
		return "no such namespace"
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	i := slices.IndexFunc(v.archives, func(a *Archive) bool {
		return ofBackup[a.Kind] == which.Get("backup-type") && strconv.Itoa(a.VMID) == which.Get("backup-id") && strconv.FormatInt(a.Time, 10) == which.Get("backup-time")
	})
	switch {
	case i < 0:
		return "no such snapshot"
	case v.archives[i].Protected:
		return "unable to remove protected snapshot"
	}
	v.archives = slices.Delete(v.archives, i, i+1)
	return ""
}

// ofBackup is what a Backup Server calls the kinds of guests.
var ofBackup = map[string]string{"qemu": "vm", "lxc": "ct"}

// name is what a backup is called where it lies.
func (v *Vault) name(a Archive) string {
	at := time.Unix(a.Time, 0).UTC()
	if v.datastore != "" {
		return fmt.Sprintf("backup/%s/%d/%s", ofBackup[a.Kind], a.VMID, at.Format(time.RFC3339))
	}
	ext := map[string]string{"qemu": "vma.zst", "lxc": "tar.zst"}[a.Kind]
	return fmt.Sprintf("backup/vzdump-%s-%d-%s-%d.%s", a.Kind, a.VMID, at.Format("2006_01_02-15_04_05"), v.made, ext)
}

func (v *Vault) snapshots() []any {
	out := []any{}
	for _, a := range v.Archives() {
		row := obj{"backup-type": ofBackup[a.Kind], "backup-id": strconv.Itoa(a.VMID), "backup-time": a.Time, "size": 3 << 30,
			"comment": a.Notes, "owner": strings.Split(BackupToken, ":")[0], "files": []any{obj{"filename": "drive-scsi0.img.fidx"}}, "protected": a.Protected}
		if a.Check != "none" {
			row["verification"] = obj{"state": cmp.Or(a.Check, "ok"), "upid": "UPID:x"}
		}
		out = append(out, row)
	}
	return out
}
