package app

import (
	"encoding/base64"
	"io"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestFilesOfBackup(t *testing.T) {
	w, c, pve, _ := ada(t)
	ctx := t.Context()
	vault := servertest.NewBackup(t)
	vault.Answer("GET /admin/datastore/main/snapshots", []any{map[string]any{"backup-type": "vm", "backup-id": "100", "backup-time": 1766002400, "size": 3 << 30, "files": []any{}}})
	if _, err := client.Send[any](ctx, c, "POST", "/api/v1/connections", vault.Connection()); err != nil {
		t.Fatal(err)
	}
	host, _ := url.Parse(vault.URL)
	pve.Answer("GET /storage", []any{
		map[string]any{"storage": "vault", "type": "pbs", "server": host.Hostname(), "datastore": "main", "content": "backup"},
		map[string]any{"storage": "other", "type": "pbs", "server": "10.9.9.9", "datastore": "main", "content": "backup"},
		map[string]any{"storage": "local", "type": "dir", "content": "iso"},
	})
	var rows []any
	for _, name := range []string{"vault", "other"} {
		rows = append(rows, map[string]any{"id": "storage/pve1/" + name, "type": "storage", "node": "pve1", "storage": name, "status": "available", "plugintype": "pbs", "content": "backup", "shared": 1})
	}
	pve.Answer("GET /cluster/resources", append(rows, pve.Data("GET /cluster/resources").([]any)...))
	tree := map[string][]any{
		"/":                                {map[string]any{"text": "/drive-scsi0.img.fidx", "type": "v", "leaf": 0}},
		"/drive-scsi0.img.fidx":            {map[string]any{"text": "part", "type": "v", "leaf": 0}},
		"/drive-scsi0.img.fidx/part":       {map[string]any{"text": "1", "type": "v", "leaf": 0, "size": 1 << 30}},
		"/drive-scsi0.img.fidx/part/1":     {map[string]any{"text": "etc", "type": "d", "leaf": 0, "mtime": 1766000000}, map[string]any{"text": "bin", "type": "l", "leaf": 1}},
		"/drive-scsi0.img.fidx/part/1/etc": {map[string]any{"text": "hosts", "type": "f", "leaf": 1, "size": 12, "mtime": 1766000000}, map[string]any{"text": "fstab", "type": "f", "leaf": 1, "size": 12}},
	}
	const at = "/nodes/pve1/storage/vault/file-restore/"
	pve.Answer("GET "+at+"list", harness.PVEReply(func(q url.Values) any {
		folder, _ := base64.StdEncoding.DecodeString(q.Get("filepath"))
		if q.Get("volume") != "vault:backup/vm/100/2025-12-17T20:13:20Z" {
			return harness.PVERefusal{Status: 500, Message: "no such backup"}
		}
		return tree[string(folder)]
	}))
	pve.Answer("GET "+at+"download", "of the backup") // not packed as Proxmox does, so putting it back fails
	const agent = "/nodes/pve1/qemu/100/agent/"
	pve.Answer("POST "+agent+"ping", nil)
	pve.Answer("GET "+agent+"info", map[string]any{"result": map[string]any{"version": "9.0"}})
	pve.Answer("GET "+agent+"get-osinfo", map[string]any{"result": map[string]any{"id": "debian", "pretty-name": "Debian GNU/Linux 13", "kernel-release": "6.12"}})
	pve.Answer("POST "+agent+"exec", map[string]any{"pid": 7})
	pve.Answer("GET "+agent+"exec-status", map[string]any{"exited": 1, "exitcode": 0, "out-data": "/var/lib/.pxc-restore/job-AbCd1234\n"})
	pve.Answer("POST "+agent+"file-write", nil)

	var saved strings.Builder
	w.app.host.SaveAs = func(name string, write func(io.Writer) error) (bool, error) {
		saved.WriteString(name + ": ")
		return true, write(&saved)
	}
	w.click("Guests")
	w.until("web", true)
	w.click("web")
	w.click("Details")
	w.click("Backups")
	w.until("vault, main", true)
	w.click("vault, main")
	w.click("Files of the backup")
	w.until("drive-scsi0.img.fidx", true)
	w.click("drive-scsi0.img.fidx")
	for _, next := range []string{"part", "1", "etc"} {
		w.click("Open")
		w.until("Reading…", false)
		w.click(next)
	}
	w.click("Open")
	w.until("hosts", true)
	w.click("hosts")
	w.picture("backup-files")
	w.click("Save a copy")
	w.until("“hosts” is saved", true)
	if got := saved.String(); got != `hosts: {"data":"of the backup"}`+"\n" {
		t.Errorf("saved is %q", got)
	}

	w.click("Put back into the guest")
	w.until("Through its agent", true)
	// The host key is shown first, and only then the guest gets the password.
	guest := harness.NewSSH(t)
	w.click("Over SSH")
	w.fill("Address of the guest", "127.0.0.1")
	w.overwrite("Port", strconv.Itoa(guest.Port))
	w.fill("Password", "wrong")
	w.click("Try the way in")
	w.until(ssh.FingerprintSHA256(guest.HostKey), true)
	w.picture("backup-key")
	w.click("Sign in")
	w.until("authentication", true)
	w.overwrite("Port", "1")
	w.until("Its host key is", false)
	w.click("Through its agent")
	w.click("Try the way in")
	w.until("with Debian GNU/Linux 13", true)
	w.click("Into a folder")
	w.overwrite("Folder in the guest", "/srv/back")
	w.click("Replace it")
	w.until("What is in those files now is lost.", true)
	w.picture("backup-put")
	w.click("Start")
	w.until("The files are on their way back", true)
	w.click("Back")
	w.click("Restored files")
	w.until("web (100)", true)
	w.until("done", true)
	w.click("web (100)")
	w.click("Details")
	w.until("/srv/back", true)
	w.picture("backup-job")
	w.click("Close")

	w.click("Rules")
	w.until("Days to keep finished ones", true)
	w.overwrite("Days to keep finished ones", "400")
	w.picture("backup-rules")
	w.click("Save")
	w.until("jobRetentionDays", true)
	w.overwrite("Days to keep finished ones", "14")
	w.click("Save")
	w.until("The rules are saved", true)
	if v, err := c.FileRules(ctx); err != nil || v.Days != 14 || v.AgentMost != 1<<30 {
		t.Errorf("%+v %v", v, err)
	}
	if all, err := c.FileJobs(ctx, nil); err != nil || len(all) != 1 || all[0].To.Path != "/srv/back" || len(all[0].Files) != 1 || all[0].Files[0].Path != "/drive-scsi0.img.fidx/part/1/etc/hosts" {
		t.Errorf("%+v %v", all, err)
	}
	w.tracked()
}

func TestInGuest(t *testing.T) {
	for path, want := range map[string]bool{
		"/": false, "/root.pxar.didx": false, "/root.pxar.didx/etc": true, "/a.img.fidx/part/1": false, "/a.img.fidx/part/1/etc": true, "/a.img.fidx/lvm/vg/root": false, "/a.img.fidx/lvm/vg/root/etc": true, "/qemu-server.conf.blob": false,
	} {
		if got := client.InGuest(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}
