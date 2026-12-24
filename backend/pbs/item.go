package pbs

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// item names one backup: its id in the list is
// "datastore/[namespace/]type/id/time", and a namespace may have more slashes.
type item struct{ store, ns, kind, id, time string }

// openItem returns the server and the backup a request names, once it is sure
// that the tenant may have it. short is the answer to an id with too few parts.
func openItem(c *api.Call, permission, short string) (server, item, error) {
	s, err := openPart(c, permission)
	if err != nil {
		return s, item{}, err
	}
	if err := checkID(c); err != nil {
		return s, item{}, err
	}
	it, no := s.item(c, short)
	if no != nil {
		return s, it, api.Refuse(no.status, no.text)
	}
	return s, it, nil
}

// refusal is why a caller cannot have a backup.
type refusal struct {
	status int
	text   string
}

func (s server) item(c *api.Call, short string) (it item, no *refusal) {
	parts := strings.Split(c.Param("backupId"), "/")
	n := len(parts)
	if n < 4 {
		return it, &refusal{http.StatusBadRequest, short}
	}
	it = item{store: parts[0], ns: strings.Join(parts[1:n-3], "/"), kind: parts[n-3], id: parts[n-2], time: parts[n-1]}
	if ns := c.R.URL.Query().Get("ns"); ns != "" {
		it.ns = ns
	}
	if s.allowed != nil && !slices.Contains(s.allowed, tenant.Namespace{Datastore: it.store, Namespace: it.ns}) {
		return it, &refusal{http.StatusForbidden, "Backup not accessible for this tenant"}
	}
	if it.store == "." || it.store == ".." { // it would lead to another address
		return it, &refusal{http.StatusBadRequest, "Invalid datastore"}
	}
	return it, nil
}

// checkID refuses an id that was escaped twice.
func checkID(c *api.Call) error {
	if strings.Contains(c.Param("backupId"), "%") {
		return api.Refuse(http.StatusBadRequest, "Malformed backupId")
	}
	return nil
}

// query names the backup for the server. more are pairs of name and value.
func (it item) query(more ...string) string {
	form := proxmox.Form{{"backup-type", it.kind}, {"backup-id", it.id}}
	for i := 0; i < len(more); i += 2 {
		form.Add(more[i], more[i+1])
	}
	if it.ns != "" {
		form.Add("ns", it.ns)
	}
	return "?" + form.Encode()
}

// number is the time of the backup as Number reads it, null when it is none.
func (it item) number() any {
	n, ok := loose.Numeric(it.time)
	if !ok || math.IsInf(n, 0) {
		return nil
	}
	return n
}

// remove answers DELETE: it deletes a backup. The server itself refuses one that
// is protected.
func (a *area) remove(c *api.Call) error {
	s, it, err := openItem(c, "backup.delete", "Invalid backupId format")
	if err != nil {
		return err
	}
	at := "NaN"
	if n := it.number(); n != nil {
		at = loose.Text(n)
	}
	_, _, err = s.call(proxmox.Request{Method: http.MethodDelete, Path: datastore(it.store) + "/snapshots" + it.query("backup-time", at)})
	if err != nil {
		var refused *proxmox.StatusError
		if errors.As(err, &refused) {
			return api.Refuse(http.StatusInternalServerError, proxmox.PBSErrorText(err))
		}
		return err
	}
	a.kept.forget(s)
	return c.JSON(http.StatusOK, row{"success": true})
}

// verify has the server check a backup again.
func verify(c *api.Call) error {
	s, it, err := openItem(c, "vm.backup", "Invalid backupId format")
	if err != nil {
		return err
	}
	send := row{"backup-type": it.kind, "backup-id": it.id, "backup-time": it.number()}
	if it.ns != "" {
		send["ns"] = it.ns
	}
	v, ok, err := s.call(proxmox.Request{Method: http.MethodPost, Path: datastore(it.store) + "/verify", Body: send})
	if err != nil {
		return err
	}
	out := row{"success": true}
	if ok {
		out["data"] = v
	}
	return c.JSON(http.StatusOK, out)
}

// content lists the files of a backup, or a folder of one of its archives.
func content(c *api.Call) error {
	s, it, err := openItem(c, "backup.view", "Invalid backupId format. Expected: datastore/[namespace/]type/vmid/timestamp")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	snapshot := row{"datastore": it.store, "namespace": it.ns, "backupType": it.kind, "backupId": it.id, "backupTime": it.time}
	archive, path := q.Get("archive"), or(q.Get("filepath"), "/").(string)
	if archive == "" {
		rows, err := s.rows(datastore(it.store)+"/snapshots"+it.query(), true)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(rows, func(r row) bool { return loose.Text(r["backup-time"]) == it.time })
		if i < 0 {
			return api.Refuse(http.StatusNotFound, "Snapshot not found")
		}
		files := []row{}
		for _, f := range listOf(rows[i]["files"]) {
			files = append(files, showFile(f))
		}
		return c.JSON(http.StatusOK, data{row{"path": "/", "files": files, "snapshot": snapshot}})
	}

	in := path
	if in == "/" {
		in = ""
	}
	out := row{"path": path, "archive": archive, "files": []row{}, "snapshot": snapshot}
	// The server takes the path in base64. It starts with the archive.
	entries, err := s.rows(datastore(it.store)+"/catalog"+it.query("backup-time", it.time, "filepath", base64.StdEncoding.EncodeToString([]byte("/"+archive+in))), true)
	if err != nil {
		return c.JSON(http.StatusOK, row{"error": "Cannot browse archive: " + err.Error(), "data": out})
	}
	files := []row{}
	for _, e := range entries {
		files = append(files, showEntry(e, localeOf(c.R), zone(c.Kit)))
	}
	slices.SortStableFunc(files, func(a, b row) int {
		if folder := a["type"] == "directory"; folder != (b["type"] == "directory") {
			if folder {
				return -1
			}
			return 1
		}
		return loose.Compare(loose.Text(a["name"]), loose.Text(b["name"]))
	})
	out["files"] = files
	return c.JSON(http.StatusOK, data{out})
}

// showFile makes the answer for a file of a backup, which old servers give only
// as its name.
func showFile(f any) row {
	name, plain := f.(string)
	out := row{"size": 0, "sizeFormatted": "-"}
	if !plain {
		file, _ := f.(row)
		name = loose.Text(file["filename"])
		delete(out, "size")
		copyFields(out, file, "size", "size")
		out["sizeFormatted"] = formatBytes(number(file["size"]))
	}
	folder := strings.HasSuffix(name, ".pxar.didx")
	out["name"], out["type"], out["browsable"] = name, "file", folder
	if folder || strings.HasSuffix(name, ".img.fidx") {
		out["type"] = "archive"
	}
	return out
}

func showEntry(e row, locale string, zone *time.Location) row {
	kind := "file"
	switch {
	case e["type"] == "d" || e["leaf"] == false:
		kind = "directory"
	case e["type"] == "l":
		kind = "symlink"
	case e["type"] == "h":
		kind = "hardlink"
	}
	out := row{"type": kind, "size": or(e["size"], 0), "sizeFormatted": formatBytes(number(e["size"])), "mtimeFormatted": "-"}
	copyFields(out, e, "mtime", "mtime", "leaf", "leaf")
	if name := loose.Text(or(e["filename"], e["text"], e["name"], "")); name != "" {
		out["name"] = name
	}
	if at := number(e["mtime"]); at != 0 {
		out["mtimeFormatted"] = localTime(time.UnixMilli(int64(at*1000)).In(zone), locale)
	}
	return out
}

// plainText answers with a text, as Node does for a download.
func plainText(c *api.Call, status int, text string) error {
	c.W.Header().Set("Content-Type", "text/plain;charset=UTF-8")
	c.W.WriteHeader(status)
	_, _ = io.WriteString(c.W, text)
	return nil
}

// noDownload answers a download that failed. Refusals keep their form.
func noDownload(c *api.Call, err error) error {
	var refused *api.Refusal
	var kept *tenant.Refusal
	if errors.As(err, &refused) || errors.As(err, &kept) {
		return err
	}
	c.Log.Error("a download from a backup server failed", "connection", c.Param("id"), "error", err)
	return plainText(c, http.StatusInternalServerError, "PBS download failed")
}

const (
	waitDownload = 5 * time.Minute // for the start of a file
	mostError    = 1 << 20
)

// download sends one small file of a backup, such as the settings of a machine,
// as it arrives from the server.
func download(c *api.Call) error {
	s, err := openPart(c, "backup.view")
	if err != nil {
		return noDownload(c, err)
	}
	name := c.R.URL.Query().Get("file")
	if name == "" {
		return plainText(c, http.StatusBadRequest, "Missing file query param")
	}
	if !strings.HasSuffix(name, ".blob") { // the others only name the pieces of a disk
		return plainText(c, http.StatusBadRequest, "Only .blob files are downloadable; use the file restore for VM disks")
	}
	if err := checkID(c); err != nil {
		return err
	}
	it, no := s.item(c, "Invalid backupId format")
	if no != nil {
		return plainText(c, no.status, no.text)
	}
	ctx, cancel := context.WithCancel(c.Context())
	defer cancel()
	late := time.AfterFunc(waitDownload, cancel)
	address := strings.TrimSuffix(s.conn.BaseURL, "/") + "/api2/json" + datastore(it.store) + "/download-decoded" + it.query("backup-time", it.time, "file-name", name)
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return noDownload(c, err)
	}
	r.Header.Set("Authorization", "PBSAPIToken="+string(s.conn.Token))
	res, err := c.Proxmox.Transport(s.conn).RoundTrip(r)
	if err != nil {
		return noDownload(c, err)
	}
	defer res.Body.Close()
	late.Stop()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		text, _ := io.ReadAll(io.LimitReader(res.Body, mostError))
		start := []rune(string(text))
		return plainText(c, res.StatusCode, fmt.Sprintf("PBS %d: %s", res.StatusCode, string(start[:min(500, len(start))])))
	}
	h := c.W.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	h.Set("Cache-Control", "no-store")
	if res.ContentLength >= 0 {
		h.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	c.W.WriteHeader(http.StatusOK)
	if _, err := io.Copy(c.W, res.Body); err != nil {
		c.Log.Error("a download from a backup server broke off", "connection", s.conn.ID, "error", err)
		panic(http.ErrAbortHandler) // or half a file would look whole
	}
	return nil
}
